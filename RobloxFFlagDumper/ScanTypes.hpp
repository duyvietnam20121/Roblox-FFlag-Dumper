#pragma once
// ---------------------------------------------------------------------------
// ScanTypes.hpp - configuration, layout, statistics and result types (plain data).
// ---------------------------------------------------------------------------

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>


namespace Scanner {

// --- Roblox-specific layout constants (x64) --------------------------------
inline constexpr std::uint32_t kLoadFactorSignature = 0x3F800000;   // float 1.0f (low dword; padding may be garbage)
inline constexpr std::uintptr_t kMapHeadOffset = 0x8;               // list sentinel
inline constexpr std::uintptr_t kMapSizeOffset = 0x10;             // element count (MSVC _List._Mysize)
inline constexpr std::uintptr_t kNodeNameOffset = 0x10;             // std::string in node
inline constexpr std::uintptr_t kMinMapPointer = 0x100000;
inline constexpr std::uintptr_t kMinValueRva = 0x10000;
inline constexpr std::size_t kPageSize = 0x1000;

inline constexpr std::size_t kMaxAnchors = 4;

// An integer flag with a known value, used as a landmark in the flag map.
struct Anchor {
    std::string name;
    int value = 0;
};

// How many anchors must read back their expected value.
//  * built-in defaults are "soft" (a Roblox update may change some): 2 of 3-4, 1 of 1-2
//  * user anchors are strict: all of 1-2, all but one of 3-4
[[nodiscard]] constexpr std::size_t RequiredMatches(std::size_t anchorCount, bool builtInDefaults = false) noexcept {
    if (builtInDefaults) return anchorCount >= 3 ? 2 : 1;
    return anchorCount <= 2 ? anchorCount : anchorCount - 1;
}

struct Config {
    // Landmarks (--anchor Name=Value, repeatable). Any of them can locate the layout;
    // at most kMaxAnchors; see RequiredMatches() for how many must match.
    // Defaults: stable across 4 Roblox versions (see tools/pick_anchors.py). The first two are also the
    // ones proven on real runs; the other two have rarer values.
    std::vector<Anchor> anchors = {{"BatchThumbnailMinWaitMs", 15},
                                   {"StreamingSafeMemWatermarkMB", 100},
                                   {"AnimationClipPlaybackFrozenCacheBytes", 16000000},
                                   {"AECRingBufferSizeTenthsMs", 520}};
    // True while the list above is the built-in default. Defaults are "soft": any of them can
    // locate the layout and only some must match (2 of 4, 1 of 2), so a Roblox update that changes
    // a default does not break the tool. Landmarks given with --anchor are strict (RequiredMatches).
    bool defaultAnchors = true;
    bool collectSkipped = false;                         // keep details of skipped entries (--dump-skipped)
    bool discover = false;                               // name-based fallback, slow (--discover)
    bool verify = true;                                  // --no-verify disables the checks
    double minCoverage = 0.5;                            // share of usable entries required
    double minUniqueRvas = 0.8;                          // share of distinct value addresses required
    std::uintptr_t legacyStart = 0x7000000;              // proven range from v1
    std::uintptr_t legacyEnd = 0x12000000;
    std::size_t chunkSize = 0x10000;                     // multiple of kPageSize
    std::size_t maxListNodes = 2'000'000;                // hard stop against cycles
    bool verbose = false;
};

// Adds a user landmark; the first one replaces the built-in defaults. A name may appear only once,
// otherwise one flag would count as several matches during verification.
// Returns the reason when the anchor is rejected.
[[nodiscard]] inline std::optional<std::string> AddUserAnchor(Config& config, Anchor anchor) {
    if (config.defaultAnchors) {
        config.anchors.clear();
        config.defaultAnchors = false;
    }
    for (const Anchor& existing : config.anchors) {
        if (existing.name == anchor.name) return "Duplicate --anchor name: " + anchor.name;
    }
    if (config.anchors.size() >= kMaxAnchors)
        return "At most " + std::to_string(kMaxAnchors) + " --anchor landmarks are supported";
    config.anchors.push_back(std::move(anchor));
    return std::nullopt;
}

struct Layout {
    std::uintptr_t mapGlobalRva = 0;  // RVA of the global slot holding the map pointer
                                      // (or of the map object itself when mapEmbedded)
    std::uintptr_t valueGetSet = 0;   // node offset -> ValueGetSet object
    std::uintptr_t flagToValue = 0;   // ValueGetSet offset -> pointer to the value
    bool mapEmbedded = false;         // true: the map object lives directly in the module's data
};

struct Range {
    std::uintptr_t start = 0;  // RVA
    std::uintptr_t end = 0;    // RVA (exclusive)
};

// What the name-based discovery fallback saw - printed when it fails, to tell *why*.
struct DiscoveryStats {
    bool attempted = false;
    std::size_t nameHits = 0;        // places where the landmark's name text exists
    std::size_t references = 0;      // pointers to that text
    std::size_t nodes = 0;           // ...that sit in a valid list node
    std::size_t circularLists = 0;   // ...whose list is circular and has a sentinel
    std::size_t mapObjects = 0;      // ...with a map object whose size field matches
    std::size_t probeFailed = 0;     // layouts whose landmark value could not be reached
    std::string firstReferenceDump;  // memory around the first reference (if no node matched)
};

struct DumpStats {
    std::size_t nodes = 0;
    std::size_t dumped = 0;
    std::size_t badName = 0;
    std::size_t badPointer = 0;
    std::size_t stringValued = 0;
    std::size_t duplicates = 0;
    bool truncated = false;  // hit Config::maxListNodes
};

// How the dumper classifies one list node.
enum class NodeStatus { Dumped, BadName, BadObject, StringStored, BadValuePointer };

[[nodiscard]] inline const char* ToString(NodeStatus status) noexcept {
    switch (status) {
        case NodeStatus::Dumped: return "dumped";
        case NodeStatus::BadName: return "bad-name";
        case NodeStatus::BadObject: return "bad-object";
        case NodeStatus::StringStored: return "string-stored";
        case NodeStatus::BadValuePointer: return "bad-value-pointer";
    }
    return "unknown";
}

// A node the dumper did not turn into an offset, with the raw data needed to understand why.
struct SkippedFlag {
    NodeStatus status = NodeStatus::BadName;
    std::string name;                // empty for bad-name
    std::uintptr_t node = 0;
    std::uintptr_t object = 0;       // node + ValueGetSet (0 if unreadable)
    std::uintptr_t valuePointer = 0; // 8 bytes at object + FlagToValue
    std::string text;                // std::string found at object + FlagToValue, if any
    std::string raw;                 // 32 raw bytes (hex) at object + FlagToValue (node + 0x10 for bad-name)
    std::uintptr_t vtableRva = 0;    // module RVA of the object's first qword (its class), 0 if not in the module
    std::uint64_t kind = 0;          // 8 bytes at object + 0x10 (type / size tag seen in --inspect)
};

struct DumpResult {
    std::map<std::string, std::uintptr_t> flags;  // name -> RVA, sorted => stable diffs
    std::vector<SkippedFlag> skipped;             // only filled with Config::collectSkipped
    DumpStats stats;
};

// What the scan saw - printed when no map is found, to tell *why*.
struct ScanStats {
    std::uint64_t bytesRead = 0;
    std::uint64_t bytesUnreadable = 0;
    std::uint64_t pointersTested = 0;  // distinct pointer-like values dereferenced
    std::uint64_t signatureHits = 0;   // ...whose target starts with 1.0f
};

// What the verification measured for the accepted layout (printed by main).
struct VerifyInfo {
    bool performed = false;
    double coverage = 0.0;                         // entries resolved into the module image
    double uniqueRvas = 0.0;                       // distinct value addresses / entries
    std::size_t walkedNodes = 0;                   // list nodes visited
    std::optional<std::uint64_t> declaredSize;     // element count stored in the map object
    std::size_t anchorsMatched = 0;
    std::size_t anchorsTotal = 0;
};

// Share of entries (with a valid name and non-string value) whose value pointer
// resolved into the module image. ~0 for a wrong layout, high for the right one.
[[nodiscard]] inline double Coverage(const DumpStats& s) {
    const std::size_t usable = s.dumped + s.duplicates + s.badPointer;
    return usable ? static_cast<double>(s.dumped + s.duplicates) / static_cast<double>(usable) : 0.0;
}

}  // namespace Scanner
