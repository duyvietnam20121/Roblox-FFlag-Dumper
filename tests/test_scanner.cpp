// Unit tests: the scanner against a synthetic "Roblox" living in fake memory. Runs on any OS.
//   g++ -std=c++17 -I RobloxFFlagDumper tests/test_scanner.cpp -o test_scanner && ./test_scanner
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "Memory.hpp"
#include "Output.hpp"
#include "Scanner.hpp"

namespace {

int failures = 0;
#define CHECK(condition)                                                                   \
    do {                                                                                   \
        if (!(condition)) {                                                                \
            std::cerr << __FILE__ << ':' << __LINE__ << ": CHECK failed: " #condition "\n"; \
            ++failures;                                                                    \
        }                                                                                  \
    } while (false)

class FakeMemory final : public Memory::Reader {
public:
    mutable std::size_t reads = 0;

    void Map(std::uintptr_t base, std::size_t size) { segments_[base].assign(size, 0); }

    template <typename T>
    void Put(std::uintptr_t address, const T& value) { PutBytes(address, &value, sizeof(T)); }

    void PutBytes(std::uintptr_t address, const void* data, std::size_t size) {
        std::uint8_t* target = At(address, size);
        if (!target) throw std::runtime_error("write outside fake memory");
        std::memcpy(target, data, size);
    }

    bool ReadBytes(std::uintptr_t address, void* buffer, std::size_t size) const override {
        ++reads;
        const std::uint8_t* source = const_cast<FakeMemory*>(this)->At(address, size);
        if (!source) return false;
        std::memcpy(buffer, source, size);
        return true;
    }

    std::vector<Memory::Region> ReadableRegions() const override {
        std::vector<Memory::Region> regions;
        for (const auto& [base, bytes] : segments_) regions.push_back({base, bytes.size()});
        return regions;
    }

private:
    std::uint8_t* At(std::uintptr_t address, std::size_t size) {
        auto it = segments_.upper_bound(address);
        if (it == segments_.begin()) return nullptr;
        --it;
        const std::size_t offset = address - it->first;
        if (offset > it->second.size() || size > it->second.size() - offset) return nullptr;
        return it->second.data() + offset;
    }
    std::map<std::uintptr_t, std::vector<std::uint8_t>> segments_;
};

struct Flag {
    std::string name;
    int value = 0;
    std::string text;  // non-empty: a string-stored flag
};

struct TargetOptions {
    std::uintptr_t dataRva = 0x7000000;
    std::uint32_t signature = 0x3F800000;
    bool mapBuilt = true;
    bool embeddedMap = false;
};

constexpr std::uintptr_t kBase = 0x140000000;
constexpr std::uintptr_t kHeap = 0x200000000;
constexpr std::uintptr_t kImageSize = 0x7100000;

std::vector<Flag> DefaultFlags() {
    return {{"BatchThumbnailMinWaitMs", 15, ""},
            {"StreamingSafeMemWatermarkMB", 100, ""},
            {"AnimationClipPlaybackFrozenCacheBytes", 16000000, ""},
            {"AECRingBufferSizeTenthsMs", 520, ""},
            {"DebugGraphicsPreferD3D11", 0, ""},
            {"SomeOtherInt", 777, ""},
            {"EnableLuaAccountSwitchRelease2", 0, "True"},
            {"SomeLayerName", 0, "Notifications.Push.NotificationPrompt"},
            {"ShortNumber", 0, "10000"}};
}

class Target {
public:
    FakeMemory memory;
    Memory::ModuleInfo module{kBase, kImageSize};
    std::map<std::string, std::uintptr_t> valueRva;

    explicit Target(const std::vector<Flag>& flags = DefaultFlags(), TargetOptions options = {}) {
        const std::uintptr_t data = kBase + options.dataRva;
        memory.Map(kBase, 0x3000);
        memory.Map(data, 0x10000);
        memory.Map(kHeap, 0x100000);
        WritePeHeader(options.dataRva);

        const std::uintptr_t sentinel = Allocate(0x60);
        std::vector<std::uintptr_t> nodes;
        std::uintptr_t nextValue = data + 0x8000;
        std::uintptr_t nextLiteral = data + 0xC000;

        for (const Flag& flag : flags) {
            const std::uintptr_t object = Allocate(0x40);
            const std::uintptr_t node = Allocate(0x60);
            nodes.push_back(node);
            memory.Put(object, std::uint64_t{kBase + 0x2000});  // "vtable"
            if (flag.text.empty()) {
                memory.Put(nextValue, flag.value);
                memory.Put(object + 0x20, std::uint64_t{nextValue});
                memory.PutBytes(nextLiteral, flag.name.data(), flag.name.size());
                memory.Put(object + 0x30, std::uint64_t{nextLiteral});
                memory.Put(object + 0x38, std::uint64_t{flag.name.size()});
                valueRva[flag.name] = nextValue - kBase;
                nextValue += 8;
                nextLiteral += 64;
            } else {
                WriteString(object + 0x20, flag.text);
            }
            WriteString(node + 0x10, flag.name);
            memory.Put(node + 0x30, std::uint64_t{object});
        }

        for (std::size_t i = 0; i < nodes.size(); ++i) {
            memory.Put(nodes[i], std::uint64_t{i + 1 < nodes.size() ? nodes[i + 1] : sentinel});
            memory.Put(nodes[i] + 8, std::uint64_t{i ? nodes[i - 1] : sentinel});
        }
        memory.Put(sentinel, std::uint64_t{nodes.front()});
        memory.Put(sentinel + 8, std::uint64_t{nodes.back()});

        if (!options.mapBuilt) return;  // strings exist, but no map object / global slot yet
        const std::uintptr_t map = options.embeddedMap ? data + 0x200 : Allocate(0x40);
        memory.Put(map, options.signature);
        memory.Put(map + 8, std::uint64_t{sentinel});
        memory.Put(map + 0x10, std::uint64_t{nodes.size()});
        if (!options.embeddedMap) memory.Put(data + 0x100, std::uint64_t{map});
    }

private:
    std::uintptr_t heapNext_ = kHeap + 0x40;

    std::uintptr_t Allocate(std::size_t size) {
        const std::uintptr_t address = heapNext_;
        heapNext_ += (size + 15) & ~std::size_t{15};
        return address;
    }

    void WriteString(std::uintptr_t at, const std::string& text) {
        std::uint64_t capacity = 15;
        if (text.size() > 15) {
            capacity = ((text.size() + 16) / 16) * 16 - 1;
            const std::uintptr_t buffer = Allocate(capacity + 1);
            memory.PutBytes(buffer, text.data(), text.size());
            memory.Put(at, std::uint64_t{buffer});
        } else {
            memory.PutBytes(at, text.data(), text.size());
        }
        memory.Put(at + 0x10, std::uint64_t{text.size()});
        memory.Put(at + 0x18, capacity);
    }

    void WritePeHeader(std::uintptr_t dataRva) {
        memory.Put(kBase, std::uint16_t{0x5A4D});
        memory.Put(kBase + 0x3C, std::int32_t{0x80});
        memory.Put(kBase + 0x80, std::uint32_t{0x4550});
        memory.Put(kBase + 0x86, std::uint16_t{1});     // NumberOfSections
        memory.Put(kBase + 0x94, std::uint16_t{0xF0});  // SizeOfOptionalHeader
        const std::uintptr_t section = kBase + 0x80 + 24 + 0xF0;
        memory.Put(section + 8, std::uint32_t{0x10000});
        memory.Put(section + 12, static_cast<std::uint32_t>(dataRva));
        memory.Put(section + 36, std::uint32_t{0xC0000040});  // data | read | write
    }
};

std::optional<Scanner::Layout> Find(const Memory::Reader& memory, const Memory::ModuleInfo& module,
                                    const Scanner::Config& config) {
    Scanner::LayoutFinder finder(memory, module, config);
    return finder.Find();
}

void FindsLayoutAndDumps() {
    Target t;
    const Scanner::Config config;
    const auto layout = Find(t.memory, t.module, config);
    CHECK(layout.has_value());
    if (!layout) return;
    CHECK(layout->mapGlobalRva == 0x7000100);
    CHECK(layout->valueGetSet == 0x30);
    CHECK(layout->flagToValue == 0x20);

    Scanner::Config dumpConfig = config;
    dumpConfig.collectSkipped = true;
    const auto dump = Scanner::DumpFlags(t.memory, t.module, *layout, dumpConfig);
    CHECK(dump.has_value());
    if (!dump) return;
    CHECK(dump->flags == decltype(dump->flags)(t.valueRva.begin(), t.valueRva.end()));
    CHECK(dump->stats.nodes == DefaultFlags().size());
    CHECK(dump->stats.stringValued == 3);
    CHECK(dump->stats.badPointer == 0);
    CHECK(dump->stats.badName == 0);
    CHECK(dump->skipped.size() == 3);
    CHECK(Scanner::Coverage(dump->stats) == 1.0);
}

void DefaultsTolerateTwoChangedValuesButNotThree() {
    for (const int changed : {1, 2, 3}) {
        auto flags = DefaultFlags();
        for (int i = 0; i < changed; ++i) flags[i].value += 1;
        Target t(flags);
        CHECK(Find(t.memory, t.module, Scanner::Config{}).has_value() == (changed <= 2));
    }
}

void UserAnchorsAreStrict() {
    Target t;
    Scanner::Config config;
    config.defaultAnchors = false;
    config.anchors = {{"BatchThumbnailMinWaitMs", 15}, {"StreamingSafeMemWatermarkMB", 101}};
    CHECK(!Find(t.memory, t.module, config));
    config.anchors[1].value = 100;
    CHECK(Find(t.memory, t.module, config).has_value());
}

void FallsBackToPeSections() {
    TargetOptions options;
    options.dataRva = 0x1000000;  // outside the legacy range
    Target t(DefaultFlags(), options);
    const auto layout = Find(t.memory, t.module, Scanner::Config{});
    CHECK(layout && layout->mapGlobalRva == 0x1000100);
}

void DiscoveryWorksWithoutSignature() {
    TargetOptions options;
    options.signature = 0;
    Target t(DefaultFlags(), options);
    Scanner::Config config;
    CHECK(!Find(t.memory, t.module, config));
    config.discover = true;
    const auto layout = Find(t.memory, t.module, config);
    CHECK(layout && layout->mapGlobalRva == 0x7000100 && !layout->mapEmbedded);
}

void DiscoveryFindsAnEmbeddedMap() {
    TargetOptions options;
    options.signature = 0;
    options.embeddedMap = true;
    Target t(DefaultFlags(), options);
    Scanner::Config config;
    config.discover = true;
    const auto layout = Find(t.memory, t.module, config);
    CHECK(layout && layout->mapEmbedded && layout->mapGlobalRva == 0x7000200);
}

void NothingIsFoundBeforeTheMapIsBuilt() {
    TargetOptions options;
    options.mapBuilt = false;
    Target t(DefaultFlags(), options);
    Scanner::Config config;
    config.discover = true;
    CHECK(!Find(t.memory, t.module, config));
}

void CachedReaderGivesSameResultWithFewerReads() {
    Target t;
    const Scanner::Config config;
    t.memory.reads = 0;
    const auto direct = Find(t.memory, t.module, config);
    const std::size_t directReads = t.memory.reads;

    Memory::CachedReader cached(t.memory);
    t.memory.reads = 0;
    const auto viaCache = Find(cached, t.module, config);
    CHECK(direct && viaCache && direct->mapGlobalRva == viaCache->mapGlobalRva);
    CHECK(t.memory.reads < directReads);
    std::cout << "underlying reads: direct " << directReads << ", cached " << t.memory.reads << '\n';

    std::uint64_t value = 0;
    CHECK(!cached.ReadBytes(kHeap + 0x100000 - 4, &value, 8));  // runs past the end of the region
    CHECK(!cached.ReadBytes(0x500000000, &value, 8));
    CHECK(cached.ReadBytes(kBase, &value, 2));
}

void InspectAcceptsPrefixedNames() {
    Target t;
    const Scanner::Config config;
    const auto layout = Find(t.memory, t.module, config);
    CHECK(layout.has_value());
    if (!layout) return;
    const auto report = Scanner::InspectFlag(t.memory, t.module, *layout, config, "FFlagDebugGraphicsPreferD3D11");
    CHECK(report && report->find("Classified as : dumped") != std::string::npos);
    CHECK(!Scanner::InspectFlag(t.memory, t.module, *layout, config, "DoesNotExist"));
}

std::string ReadFile(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream text;
    text << in.rdbuf();
    return text.str();
}

void WritesOutputFiles() {
    const auto dir = std::filesystem::temp_directory_path() / "fflag_dumper_tests";
    std::filesystem::create_directories(dir);
    Output::Meta meta;
    meta.process = "RobloxPlayerBeta.exe";
    meta.robloxVersion = "version-0123456789abcdef";
    meta.generatedAt = Output::Timestamp();
    Scanner::DumpResult dump;
    dump.flags = {{"Alpha", 0x1a2b}, {"1Weird-Name", 0x30}};
    const Scanner::Layout layout{0x83eba48, 0x30, 0x20, false};

    CHECK(Output::WriteJson(dir / "FFlags.json", meta, layout, dump));
    CHECK(Output::WriteJson(dir / "FFlags.json", meta, layout, dump));  // replaces the existing file
    CHECK(Output::WriteHeader(dir / "FFlags.hpp", meta, layout, dump));
    const std::string json = ReadFile(dir / "FFlags.json");
    const std::string header = ReadFile(dir / "FFlags.hpp");
    CHECK(json.find("\"Alpha\": \"0x1A2B\"") != std::string::npos);
    CHECK(header.rfind("// Generated by RobloxFFlagDumper | version-0123456789abcdef", 0) == 0);
    CHECK(header.find("Pointer = 0x83eba48;") != std::string::npos);
    CHECK(header.find("_1Weird_Name = 0x30;") != std::string::npos);
    CHECK(!std::filesystem::exists(dir / "FFlags.json.tmp"));
}

void UserAnchorsReplaceDefaultsAndRejectDuplicates() {
    Scanner::Config config;
    CHECK(!Scanner::AddUserAnchor(config, {"A", 1}));
    CHECK(!config.defaultAnchors && config.anchors.size() == 1);
    CHECK(Scanner::AddUserAnchor(config, {"A", 1}).has_value());
    for (const char* name : {"B", "C", "D"}) CHECK(!Scanner::AddUserAnchor(config, {name, 1}));
    CHECK(Scanner::AddUserAnchor(config, {"E", 1}).has_value());
    CHECK(config.anchors.size() == Scanner::kMaxAnchors);
}

void InspectStopsAtNodeLimit() {
    Target t;
    Scanner::Config config;
    const auto layout = Find(t.memory, t.module, config);
    CHECK(layout.has_value());
    if (!layout) return;
    config.maxListNodes = 2;
    CHECK(!Scanner::InspectFlag(t.memory, t.module, *layout, config, "SomeOtherInt"));
}

void JsonEscapeAlwaysProducesUtf8() {
    CHECK(Output::JsonEscape("a\"b\\c\n\x01") == "a\\\"b\\\\c\\n\\u0001");
    CHECK(Output::JsonEscape("Ti\xE1\xBA\xBFng \xF0\x9F\x98\x80") == "Ti\xE1\xBA\xBFng \xF0\x9F\x98\x80");
    CHECK(Output::JsonEscape("\xFF") == "\\u00FF");
    CHECK(Output::JsonEscape("\xE1\xBA") == "\\u00E1\\u00BA");                 // truncated
    CHECK(Output::JsonEscape("\xC0\xAF") == "\\u00C0\\u00AF");                 // overlong
    CHECK(Output::JsonEscape("\xED\xA0\x80") == "\\u00ED\\u00A0\\u0080");  // surrogate
}

void HeaderKeepsCollidingNames() {
    std::set<std::string> used;
    CHECK(Output::UniqueIdentifier("A-B", used) == "A_B");
    CHECK(Output::UniqueIdentifier("A.B", used) == "A_B_2");
    CHECK(Output::UniqueIdentifier("A_B_2", used) == "A_B_2_2");
}

}  // namespace

int main() {
    UserAnchorsReplaceDefaultsAndRejectDuplicates();
    InspectStopsAtNodeLimit();
    JsonEscapeAlwaysProducesUtf8();
    HeaderKeepsCollidingNames();
    FindsLayoutAndDumps();
    DefaultsTolerateTwoChangedValuesButNotThree();
    UserAnchorsAreStrict();
    FallsBackToPeSections();
    DiscoveryWorksWithoutSignature();
    DiscoveryFindsAnEmbeddedMap();
    NothingIsFoundBeforeTheMapIsBuilt();
    CachedReaderGivesSameResultWithFewerReads();
    InspectAcceptsPrefixedNames();
    WritesOutputFiles();
    std::cout << (failures ? "FAILED: " + std::to_string(failures) : std::string("all tests passed")) << '\n';
    return failures ? 1 : 0;
}
