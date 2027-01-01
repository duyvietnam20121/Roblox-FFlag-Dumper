#pragma once
// ---------------------------------------------------------------------------
// LayoutFinder.hpp - locates the flag map, probes the node offsets and verifies them.
// ---------------------------------------------------------------------------

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

#include "FlagList.hpp"
#include "HexDump.hpp"
#include "MemoryScan.hpp"
#include "PeSections.hpp"

namespace Scanner {

struct Offsets {
    std::uintptr_t valueGetSet = 0;
    std::uintptr_t flagToValue = 0;
};

// Brute-forces the two offsets so that the node's value pointer leads to `expected`.
[[nodiscard]] inline std::optional<Offsets> ProbeOffsets(const Memory::Reader& process, std::uintptr_t node,
                                                         int expected) {
    for (std::uintptr_t getSet = 0x20; getSet <= 0x100; getSet += 8) {
        const auto object = process.Read<std::uintptr_t>(node + getSet);
        if (!object || !Memory::IsUserPointer(*object)) continue;

        for (std::uintptr_t toValue = 0; toValue < 0x300; toValue += 8) {
            const auto pointer = process.Read<std::uintptr_t>(*object + toValue);
            if (!pointer || !Memory::IsUserPointer(*pointer)) continue;

            const auto value = process.Read<int>(*pointer);
            if (value && *value == expected) return Offsets{getSet, toValue};
        }
    }
    return std::nullopt;
}

class LayoutFinder {
public:
    LayoutFinder(const Memory::Reader& process, const Memory::ModuleInfo& module, const Config& config)
        : process_(process), module_(module), config_(config) {}

    // What the name-based fallback saw (attempted == false if it never ran).
    [[nodiscard]] const DiscoveryStats& DiscoveryStatistics() const noexcept { return discovery_; }

    // Counters of the scan so far (see ScanStats).
    [[nodiscard]] const ScanStats& ScanStatistics() const noexcept { return scanStats_; }

    // Measurements of the last accepted layout (performed == false if verification was off).
    [[nodiscard]] const VerifyInfo& Verification() const noexcept { return info_; }

    // Why the last layout candidate was rejected (empty if none was reached).
    [[nodiscard]] const std::vector<std::string>& LastRejection() const noexcept { return report_; }

    [[nodiscard]] std::optional<Layout> Find() {
        // 1) The range that is known to work - fast path.
        const Range legacy{config_.legacyStart, std::min<std::uintptr_t>(config_.legacyEnd, module_.size)};
        if (legacy.start < legacy.end) {
            if (auto layout = ScanRange(legacy)) return layout;
        }

        // 2) Fallback: every writable data section of the image.
        if (config_.verbose) std::cout << "[scan] legacy range failed, trying PE data sections\n";
        const auto sections = ReadDataSections(process_, module_);
        if (config_.verbose) std::cout << "[scan] " << sections.size() << " writable data section(s) found\n";
        for (const Range& range : sections) {
            if (config_.verbose)
                std::cout << "[scan] section RVA " << Memory::ToHex(range.start) << " - " << Memory::ToHex(range.end) << '\n';
            if (auto layout = ScanRange(range)) return layout;
        }

        // 3) Signature-free fallback: locate the map through the landmark flags' names.
        if (config_.discover) return Discover();
        return std::nullopt;
    }

private:
    // ---- name-based discovery ------------------------------------------------------------
    // Needs no structure signature. Landmark name text -> pointer to it (node + 0x10) -> circular list
    // -> sentinel -> map object (sentinel at +0x08, element count at +0x10) -> global slot in the module.
    std::optional<Layout> Discover() {
        discovery_.attempted = true;
        std::cout << "Signature scan found nothing - searching the process memory by flag name (can take a while)...\n";

        const auto regions = process_.ReadableRegions();
        const auto moduleRegions = MemoryScan::Clip(regions, module_.base, module_.size);

        for (const Anchor& anchor : config_.anchors) {
            std::string pattern = anchor.name;
            pattern.push_back('\0');
            const auto texts = MemoryScan::FindBytes(process_, regions, pattern, 64);
            discovery_.nameHits += texts.size();
            if (config_.verbose)
                std::cout << "[discover] '" << anchor.name << "': " << texts.size() << " text hit(s)\n";

            // Candidate nodes: names >= 16 chars live on the heap (node+0x10 points to the text),
            // shorter names are stored inline at node+0x10.
            std::vector<std::uintptr_t> nodes;
            if (anchor.name.size() < 16) {
                for (const auto text : texts)
                    if (text >= kNodeNameOffset) nodes.push_back(text - kNodeNameOffset);
            } else {
                const auto refs = MemoryScan::FindPointers(process_, regions, texts, 256);
                discovery_.references += refs.size();
                if (discovery_.firstReferenceDump.empty() && !refs.empty() && refs.front().first >= 0x40)
                    discovery_.firstReferenceDump = HexDump(process_, refs.front().first - 0x40, 0xA0);
                for (const auto& ref : refs)
                    if (ref.first >= kNodeNameOffset) nodes.push_back(ref.first - kNodeNameOffset);
            }

            for (const std::uintptr_t node : nodes) {
                if (auto layout = DiscoverFromNode(node, anchor, regions, moduleRegions)) return layout;
            }
        }
        return std::nullopt;
    }

    std::optional<Layout> DiscoverFromNode(std::uintptr_t node, const Anchor& anchor,
                                           const std::vector<Memory::Region>& regions,
                                           const std::vector<Memory::Region>& moduleRegions) {
        // 1) the node must really carry the landmark's name
        const auto name = process_.ReadMsvcString(node + kNodeNameOffset);
        if (!name || *name != anchor.name) return std::nullopt;
        ++discovery_.nodes;

        // 2) walk the circular list; nodes without a valid name are sentinel candidates
        std::vector<std::uintptr_t> sentinels;
        std::size_t length = 0;
        std::uintptr_t current = node;
        do {
            const auto next = process_.Read<std::uintptr_t>(current);
            if (!next || !Memory::IsUserPointer(*next) || ++length > config_.maxListNodes) return std::nullopt;
            if (sentinels.size() < 4 && !process_.ReadMsvcString(*next + kNodeNameOffset)) sentinels.push_back(*next);
            current = *next;
        } while (current != node);
        if (sentinels.empty()) return std::nullopt;
        ++discovery_.circularLists;

        // 3) the map object stores the sentinel at +0x08 and the element count at +0x10
        const auto probe = ProbeOffsets(process_, node, anchor.value);
        for (const std::uintptr_t sentinel : sentinels) {
            for (const auto& head : MemoryScan::FindPointers(process_, regions, {sentinel}, 64)) {
                if (head.first < kMapHeadOffset) continue;
                const std::uintptr_t mapObject = head.first - kMapHeadOffset;
                const auto declared = process_.Read<std::uint64_t>(mapObject + kMapSizeOffset);
                if (!declared || *declared != length - 1) continue;
                ++discovery_.mapObjects;
                if (!probe) {
                    ++discovery_.probeFailed;
                    continue;
                }

                // 4a) a global slot in the module points at the map object
                for (const auto& slot : MemoryScan::FindPointers(process_, moduleRegions, {mapObject}, 8)) {
                    const Layout layout{slot.first - module_.base, probe->valueGetSet, probe->flagToValue, false};
                    if (config_.verbose)
                        std::cout << "[discover] map via slot RVA " << Memory::ToHex(layout.mapGlobalRva) << '\n';
                    if (Verify(layout)) return layout;
                }
                // 4b) the map object itself lies inside the module (no pointer to it)
                if (mapObject >= module_.base && mapObject < module_.base + module_.size) {
                    const Layout layout{mapObject - module_.base, probe->valueGetSet, probe->flagToValue, true};
                    if (config_.verbose)
                        std::cout << "[discover] map embedded at RVA " << Memory::ToHex(layout.mapGlobalRva) << '\n';
                    if (Verify(layout)) return layout;
                }
            }
        }
        return std::nullopt;
    }

    std::optional<Layout> ScanRange(const Range& range) {
        const std::size_t chunk = std::max<std::size_t>(config_.chunkSize & ~std::size_t{7}, kPageSize);
        std::vector<std::uintptr_t> buffer(chunk / sizeof(std::uintptr_t));

        for (std::uintptr_t offset = range.start; offset < range.end; offset += chunk) {
            const std::size_t bytes =
                static_cast<std::size_t>(std::min<std::uintptr_t>(chunk, range.end - offset)) & ~std::size_t{7};
            if (bytes == 0) break;

            if (process_.ReadBytes(module_.base + offset, buffer.data(), bytes)) {
                scanStats_.bytesRead += bytes;
                if (auto layout = ScanBlock(buffer.data(), bytes / sizeof(std::uintptr_t), offset)) return layout;
                continue;
            }

            // The chunk contains unreadable pages: retry page by page.
            for (std::size_t page = 0; page < bytes; page += kPageSize) {
                const std::size_t n = std::min(kPageSize, bytes - page);
                if (!process_.ReadBytes(module_.base + offset + page, buffer.data(), n)) {
                    scanStats_.bytesUnreadable += n;
                    continue;
                }
                scanStats_.bytesRead += n;
                if (auto layout = ScanBlock(buffer.data(), n / sizeof(std::uintptr_t), offset + page))
                    return layout;
            }
        }
        return std::nullopt;
    }

    std::optional<Layout> ScanBlock(const std::uintptr_t* slots, std::size_t count, std::uintptr_t blockRva) {
        for (std::size_t i = 0; i < count; ++i) {
            const std::uintptr_t candidate = slots[i];
            if (candidate < kMinMapPointer || !Memory::IsUserPointer(candidate) || (candidate & 3)) continue;
            if (!checked_.insert(candidate).second) continue;  // already validated
            ++scanStats_.pointersTested;

            const auto signature = process_.Read<std::uint32_t>(candidate);
            if (!signature || *signature != kLoadFactorSignature) continue;
            ++scanStats_.signatureHits;

            const std::uintptr_t slotRva = blockRva + i * sizeof(std::uintptr_t);
            if (config_.verbose) std::cout << "[scan] map candidate, slot RVA " << Memory::ToHex(slotRva) << '\n';

            if (auto layout = TryCandidate(candidate, slotRva)) return layout;
        }
        return std::nullopt;
    }

    std::optional<Layout> TryCandidate(std::uintptr_t mapObject, std::uintptr_t slotRva) {
        const auto head = process_.Read<std::uintptr_t>(mapObject + kMapHeadOffset);
        if (!head || !Memory::IsUserPointer(*head)) {
            if (config_.verbose) std::cout << "[scan]   list head invalid\n";
            return std::nullopt;
        }
        const auto first = process_.Read<std::uintptr_t>(*head);
        if (!first || !Memory::IsUserPointer(*first)) {
            if (config_.verbose) std::cout << "[scan]   first node invalid\n";
            return std::nullopt;
        }

        // The list is circular: it ends when we are back at the sentinel.
        std::uintptr_t node = *first;
        for (std::size_t n = 0; n < config_.maxListNodes && Memory::IsUserPointer(node) && node != *head; ++n) {
            const auto name = process_.ReadMsvcString(node + kNodeNameOffset);
            if (name) {
                for (const Anchor& anchor : config_.anchors) {
                    if (*name != anchor.name) continue;
                    if (const auto layout = ProbeAnchor(node, slotRva, anchor.value)) {
                        if (Verify(*layout)) return layout;
                        if (config_.verbose)
                            std::cout << "[scan]   layout from anchor '" << anchor.name << "' rejected\n";
                    } else if (config_.verbose) {
                        std::cout << "[scan]   anchor '" << anchor.name << "' found but value offsets not matched\n";
                    }
                }
            }
            const auto next = process_.Read<std::uintptr_t>(node);
            if (!next || *next == node) break;
            node = *next;
        }
        return std::nullopt;
    }

    // Landmark node -> Layout (offsets come from ProbeOffsets).
    std::optional<Layout> ProbeAnchor(std::uintptr_t node, std::uintptr_t slotRva, int expected) const {
        if (const auto offsets = ProbeOffsets(process_, node, expected))
            return Layout{slotRva, offsets->valueGetSet, offsets->flagToValue, false};
        return std::nullopt;
    }

    // Second opinion on a layout found with one anchor. The outcome is recorded in
    // report_ (always, not only with --verbose) so a failed run can explain itself.
    bool Verify(const Layout& layout) {
        if (!config_.verify) return true;
        report_.clear();
        VerifyInfo info;

        const auto dump = DumpFlags(process_, module_, layout, config_);
        if (!dump) {
            Note("could not walk the flag list with this layout");
            return false;
        }

        const double coverage = Coverage(dump->stats);
        Note("coverage " + std::to_string(static_cast<int>(coverage * 100)) + "% (" +
             std::to_string(dump->stats.dumped) + " flags)");
        if (dump->flags.empty() || coverage < config_.minCoverage) {
            Note("rejected: coverage too low");
            return false;
        }
        info.coverage = coverage;
        info.walkedNodes = dump->stats.nodes;

        // Every flag owns its storage: a wrong layout tends to funnel many entries to one address.
        std::unordered_set<std::uintptr_t> addresses;
        for (const auto& entry : dump->flags) addresses.insert(entry.second);
        info.uniqueRvas = static_cast<double>(addresses.size()) / static_cast<double>(dump->flags.size());
        Note("unique value addresses " + std::to_string(static_cast<int>(info.uniqueRvas * 100)) + "%");
        if (info.uniqueRvas < config_.minUniqueRvas) {
            Note("rejected: too many entries share one value address");
            return false;
        }

        // The map object stores its own element count: compare it with what we walked (soft check).
        if (const auto mapObject = ResolveMapObject(process_, module_, layout))
            info.declaredSize = process_.Read<std::uint64_t>(*mapObject + kMapSizeOffset);
        if (info.declaredSize) {
            Note("list size field " + std::to_string(*info.declaredSize) + ", walked " +
                 std::to_string(info.walkedNodes) +
                 (*info.declaredSize == info.walkedNodes ? " (match)" : " (differs - warning only)"));
        }

        if (!config_.anchors.empty()) {
            std::size_t matches = 0;
            for (const Anchor& anchor : config_.anchors) {
                const auto it = dump->flags.find(anchor.name);
                if (it == dump->flags.end()) {
                    Note("anchor " + anchor.name + ": not found in the dump");
                    continue;
                }
                const auto value = process_.Read<int>(module_.base + it->second);
                Note("anchor " + anchor.name + ": expected " + std::to_string(anchor.value) + ", read " +
                     (value ? std::to_string(*value) : std::string("(unreadable)")));
                if (value && *value == anchor.value) ++matches;
            }
            const std::size_t required = RequiredMatches(config_.anchors.size(), config_.defaultAnchors);
            Note("anchors matched " + std::to_string(matches) + "/" + std::to_string(config_.anchors.size()) +
                 " (need " + std::to_string(required) + ")");
            if (matches < required) return false;
            info.anchorsMatched = matches;
            info.anchorsTotal = config_.anchors.size();
        }
        info.performed = true;
        info_ = info;
        return true;
    }

    void Note(const std::string& line) {
        report_.push_back(line);
        if (config_.verbose) std::cout << "[verify] " << line << '\n';
    }

    const Memory::Reader& process_;
    const Memory::ModuleInfo& module_;
    const Config& config_;
    std::unordered_set<std::uintptr_t> checked_;
    std::vector<std::string> report_;
    VerifyInfo info_;
    ScanStats scanStats_;
    DiscoveryStats discovery_;
};

}  // namespace Scanner
