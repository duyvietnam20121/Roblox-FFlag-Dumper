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

// Length (2-4) of the valid UTF-8 multi-byte sequence starting at text[i], or 0 if there is none
// (stray or missing continuation byte, overlong form, surrogate, beyond U+10FFFF).
[[nodiscard]] inline std::size_t Utf8SequenceLength(std::string_view text, std::size_t i) {
    const auto byte = [&](std::size_t k) { return static_cast<unsigned char>(text[k]); };
    const unsigned char lead = byte(i);
    const std::size_t length = lead >= 0xC2 && lead <= 0xDF   ? 2
                               : lead >= 0xE0 && lead <= 0xEF ? 3
                               : lead >= 0xF0 && lead <= 0xF4 ? 4
                                                              : 0;
    if (length == 0 || text.size() - i < length) return 0;
    for (std::size_t k = 1; k < length; ++k) {
        if ((byte(i + k) & 0xC0) != 0x80) return 0;
    }
    const unsigned char second = byte(i + 1);
    if ((lead == 0xE0 && second < 0xA0) || (lead == 0xED && second > 0x9F) ||
        (lead == 0xF0 && second < 0x90) || (lead == 0xF4 && second > 0x8F))
        return 0;
    return length;
}

// Escapes `text` for a JSON string. The text comes from another process, so it may not be UTF-8:
// every invalid byte is written as \u00XX, which keeps the file valid and the byte value visible.
[[nodiscard]] inline std::string JsonEscape(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (c == '"') {
            out += "\\\"";
        } else if (c == '\\') {
            out += "\\\\";
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\r') {
            out += "\\r";
        } else if (c == '\t') {
            out += "\\t";
        } else if (c >= 0x20 && c < 0x80) {
            out += static_cast<char>(c);
        } else if (const std::size_t length = c >= 0x80 ? Utf8SequenceLength(text, i) : 0; length != 0) {
            out.append(text.substr(i, length));
            i += length - 1;
        } else {
            char escaped[8];
            std::snprintf(escaped, sizeof(escaped), "\\u%04X", static_cast<unsigned>(c));
            out += escaped;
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

// MakeIdentifier(name), with "_2", "_3"... appended until it is not in `used`; records the result.
[[nodiscard]] inline std::string UniqueIdentifier(const std::string& name, std::set<std::string>& used) {
    const std::string base = MakeIdentifier(name);
    std::string id = base;
    for (int suffix = 2; !used.insert(id).second; ++suffix) id = base + '_' + std::to_string(suffix);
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
        const std::string id = UniqueIdentifier(name, usedIdentifiers);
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
