#pragma once
// ---------------------------------------------------------------------------
// Output.hpp - serialises a DumpResult to FFlags.json / FFlags.hpp.
//
//  * JSON keeps the real flag names (properly escaped).
//  * The C++ header sanitises names into valid, unique identifiers and uses
//    `inline constexpr`, so it can be included from several TUs.
//  * Entries are sorted by name, so two dumps can be compared with a plain diff.
// ---------------------------------------------------------------------------

#include <cctype>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <system_error>
#include <utility>
#include <string_view>
#include <vector>

#include "Memory.hpp"
#include "Scanner.hpp"

namespace Output {

// Writes through "<path>.tmp" and renames it over `path`, so a crash never leaves a half-written file.
class AtomicFile {
public:
    explicit AtomicFile(std::filesystem::path path) : path_(std::move(path)), temp_(path_) {
        temp_ += ".tmp";
        stream_.open(temp_, std::ios::binary | std::ios::trunc);
    }
    ~AtomicFile() {
        if (!committed_) {
            stream_.close();
            std::error_code ignored;
            std::filesystem::remove(temp_, ignored);
        }
    }
    AtomicFile(const AtomicFile&) = delete;
    AtomicFile& operator=(const AtomicFile&) = delete;

    [[nodiscard]] std::ofstream& Stream() { return stream_; }

    [[nodiscard]] bool Commit() {
        stream_.close();
        if (stream_.fail()) return false;
        std::error_code error;
        std::filesystem::rename(temp_, path_, error);
        committed_ = !error;
        return committed_;
    }

private:
    std::filesystem::path path_;
    std::filesystem::path temp_;
    std::ofstream stream_;
    bool committed_ = false;
};

struct Meta {
    std::string process;
    std::string robloxVersion = "unknown";  // e.g. version-5a21b87bbc2641cf
    std::string generatedAt;                // "2026-11-03 05:06:00 UTC"
    std::size_t imageSize = 0;
};

// Current date/time in UTC, e.g. "2026-11-03 05:06:00 UTC".
[[nodiscard]] inline std::string Timestamp() {
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &now);
#else
    gmtime_r(&now, &utc);
#endif
    char text[32]{};
    std::strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S UTC", &utc);
    return text;
}

// Roblox installs every build into a folder named "version-<hash>", e.g.
// .../Versions/version-5a21b87bbc2641cf/RobloxPlayerBeta.exe -> "version-5a21b87bbc2641cf".
// Returns "unknown" when the exe does not live in such a folder.
[[nodiscard]] inline std::string RobloxVersionFromPath(const std::wstring& exePath) {
    constexpr std::string_view kPrefix = "version-";
    const std::string folder = std::filesystem::path(exePath).parent_path().filename().string();
    if (folder.size() > kPrefix.size() && folder.compare(0, kPrefix.size(), kPrefix) == 0) return folder;
    return "unknown";
}

[[nodiscard]] inline std::string JsonEscape(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    for (const unsigned char c : text) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char escaped[8];
                    std::snprintf(escaped, sizeof(escaped), "\\u%04X", c);
                    out += escaped;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

// Valid C++ identifier: non-alnum -> '_', never starts with a digit.
[[nodiscard]] inline std::string MakeIdentifier(const std::string& name) {
    std::string id = name;
    for (char& c : id) {
        if (!std::isalnum(static_cast<unsigned char>(c))) c = '_';
    }
    if (id.empty() || std::isdigit(static_cast<unsigned char>(id.front()))) id.insert(id.begin(), '_');
    return id;
}

// `values` (optional, --values): current int32 read at every flag's value address. Used to
// pick long-lived anchors by comparing several dumps (see pick_anchors.py).
[[nodiscard]] inline bool WriteJson(const std::filesystem::path& path, const Meta& meta,
                                    const Scanner::Layout& layout, const Scanner::DumpResult& dump,
                                    const std::map<std::string, int>* values = nullptr) {
    AtomicFile file(path);
    std::ofstream& out = file.Stream();
    if (!out) return false;

    out << "{\n"
        << "    \"Meta\": {\n"
        << "        \"Process\": \"" << JsonEscape(meta.process) << "\",\n"
        << "        \"RobloxVersion\": \"" << JsonEscape(meta.robloxVersion) << "\",\n"
        << "        \"GeneratedAt\": \"" << meta.generatedAt << "\",\n"
        << "        \"ImageSize\": \"" << Memory::ToHex(meta.imageSize) << "\",\n"
        << "        \"FlagCount\": " << dump.flags.size() << "\n"
        << "    },\n"
        << "    \"FFlagOffsets\": {\n"
        << "        \"FFlagList\": \"" << Memory::ToHex(layout.mapGlobalRva) << "\",\n"
        << "        \"ValueGetSet\": \"" << Memory::ToHex(layout.valueGetSet) << "\",\n"
        << "        \"FlagToValue\": \"" << Memory::ToHex(layout.flagToValue) << "\""
        << (layout.mapEmbedded ? ",\n        \"FFlagListEmbedded\": true" : "") << "\n"
        << "    },\n"
        << "    \"FFlags\": {\n";

    bool first = true;
    for (const auto& [name, rva] : dump.flags) {
        if (!first) out << ",\n";
        first = false;
        out << "        \"" << JsonEscape(name) << "\": \"" << Memory::ToHex(rva) << '"';
    }
    out << "\n    }";
    if (values) {
        out << ",\n    \"Values\": {\n";
        first = true;
        for (const auto& [name, value] : *values) {
            if (!first) out << ",\n";
            first = false;
            out << "        \"" << JsonEscape(name) << "\": " << value;
        }
        out << "\n    }";
    }
    out << "\n}\n";
    return file.Commit();
}

[[nodiscard]] inline bool WriteHeader(const std::filesystem::path& path, const Meta& meta,
                                      const Scanner::Layout& layout, const Scanner::DumpResult& dump) {
    AtomicFile file(path);
    std::ofstream& out = file.Stream();
    if (!out) return false;

    const auto hex = [](std::uintptr_t value) { return Memory::ToHex(value, /*upper=*/false); };

    out << "// Generated by RobloxFFlagDumper | " << meta.robloxVersion << " | " << meta.generatedAt << "\n"
        << "#pragma once\n"
        << "#include <cstdint>\n"
        << "#include <string_view>\n\n"
        << "namespace FFlagOffsets {\n"
        << "    inline constexpr std::string_view ClientVersion = \"" << JsonEscape(meta.robloxVersion) << "\";\n\n"
        << "    namespace FFlagList {\n"
        << "        inline constexpr std::uintptr_t Pointer = " << hex(layout.mapGlobalRva) << ";\n"
        << "        inline constexpr std::uintptr_t ToFlag = " << hex(layout.valueGetSet) << ";\n"
        << "        inline constexpr std::uintptr_t ToValue = " << hex(layout.flagToValue) << ";\n"
        << (layout.mapEmbedded ? "        inline constexpr bool Embedded = true;  // Pointer is the map object itself\n" : "")
        << "    }\n\n"
        << "    namespace FFlags {\n";

    std::set<std::string> usedIdentifiers;
    for (const auto& [name, rva] : dump.flags) {
        const std::string id = MakeIdentifier(name);
        if (!usedIdentifiers.insert(id).second) continue;  // sanitised name collided
        out << "        inline constexpr std::uintptr_t " << id << " = " << hex(rva) << ";\n";
    }
    out << "    }\n"
        << "}\n";
    return file.Commit();
}

// FFlagsSkipped.json: every node the dumper did not turn into an offset, one entry per line, with the raw
// data needed to understand why (see --dump-skipped).
[[nodiscard]] inline bool WriteSkipped(const std::filesystem::path& path, const Meta& meta,
                                       const std::vector<Scanner::SkippedFlag>& skipped) {
    AtomicFile file(path);
    std::ofstream& out = file.Stream();
    if (!out) return false;

    std::map<std::string, std::size_t> counts;
    for (const auto& entry : skipped) ++counts[Scanner::ToString(entry.status)];

    out << "{\n    \"Meta\": { \"RobloxVersion\": \"" << JsonEscape(meta.robloxVersion) << "\", \"GeneratedAt\": \""
        << meta.generatedAt << "\", \"Count\": " << skipped.size() << " },\n    \"Counts\": {";
    bool first = true;
    for (const auto& [reason, count] : counts) {
        out << (first ? " " : ", ") << '"' << reason << "\": " << count;
        first = false;
    }
    out << " },\n    \"Skipped\": [\n";

    first = true;
    for (const auto& e : skipped) {
        if (!first) out << ",\n";
        first = false;
        out << "        {\"Reason\": \"" << Scanner::ToString(e.status) << "\", \"Name\": \"" << JsonEscape(e.name)
            << "\", \"Node\": \"" << Memory::ToHex(e.node) << "\", \"Object\": \"" << Memory::ToHex(e.object)
            << "\", \"Pointer\": \"" << Memory::ToHex(e.valuePointer) << "\", \"Text\": \"" << JsonEscape(e.text)
            << "\", \"Vtable\": \"" << Memory::ToHex(e.vtableRva) << "\", \"Kind\": \"" << Memory::ToHex(e.kind)
            << "\", \"Raw\": \"" << e.raw << "\"}";
    }
    out << "\n    ]\n}\n";
    return file.Commit();
}

}  // namespace Output
