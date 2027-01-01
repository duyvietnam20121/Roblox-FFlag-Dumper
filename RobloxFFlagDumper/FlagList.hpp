#pragma once
// ---------------------------------------------------------------------------
// FlagList.hpp - walks the flag map's linked list and classifies every node.
// ---------------------------------------------------------------------------

#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include "HexDump.hpp"
#include "Memory.hpp"
#include "ScanTypes.hpp"

namespace Scanner {

// Address of the map object for a layout (direct, or through the global slot).
[[nodiscard]] inline std::optional<std::uintptr_t> ResolveMapObject(const Memory::Reader& process,
                                                                    const Memory::ModuleInfo& module,
                                                                    const Layout& layout) {
    if (layout.mapEmbedded) return module.base + layout.mapGlobalRva;
    return process.Read<std::uintptr_t>(module.base + layout.mapGlobalRva);
}

struct NodeInfo {
    NodeStatus status = NodeStatus::BadName;
    std::string name;
    std::uintptr_t object = 0;        // node + ValueGetSet
    std::uintptr_t valuePointer = 0;  // 8 bytes at object + FlagToValue
    std::string text;                 // std::string at object + FlagToValue, if it looks like one
    std::uintptr_t rva = 0;           // value address relative to the module (Dumped only)
};

// The single place that decides what a list node is (shared by the dump and --inspect).
[[nodiscard]] inline NodeInfo ClassifyNode(const Memory::Reader& process, const Memory::ModuleInfo& module,
                                           const Layout& layout, std::uintptr_t node) {
    NodeInfo info;

    const auto name = process.ReadMsvcString(node + kNodeNameOffset);
    if (!name) return info;  // BadName
    info.name = *name;

    const auto object = process.Read<std::uintptr_t>(node + layout.valueGetSet);
    if (!object || !Memory::IsUserPointer(*object)) {
        info.status = NodeStatus::BadObject;
        return info;
    }
    info.object = *object;

    if (const auto text = process.ReadMsvcString(*object + layout.flagToValue)) info.text = *text;
    if (const auto pointer = process.Read<std::uintptr_t>(*object + layout.flagToValue)) info.valuePointer = *pointer;

    // Flags that only exist as text (remote / dynamic flags) keep their value as a std::string inside the
    // object, at object + FlagToValue: the value lives on the heap, so there is no module offset to record.
    if (process.LooksLikeMsvcString(*object + layout.flagToValue)) {
        info.status = NodeStatus::StringStored;
        return info;
    }

    // The value must live inside the module image, otherwise the RVA is meaningless.
    if (info.valuePointer < module.base || info.valuePointer - module.base >= module.size ||
        info.valuePointer - module.base < kMinValueRva) {
        info.status = NodeStatus::BadValuePointer;
        return info;
    }

    info.status = NodeStatus::Dumped;
    info.rva = info.valuePointer - module.base;
    return info;
}

// Walks the flag list and collects name -> RVA for every usable entry.
[[nodiscard]] inline std::optional<DumpResult> DumpFlags(const Memory::Reader& process,
                                                         const Memory::ModuleInfo& module,
                                                         const Layout& layout, const Config& config) {
    const auto mapObject = ResolveMapObject(process, module, layout);
    if (!mapObject || !Memory::IsUserPointer(*mapObject)) return std::nullopt;

    const auto head = process.Read<std::uintptr_t>(*mapObject + kMapHeadOffset);
    if (!head || !Memory::IsUserPointer(*head)) return std::nullopt;

    const auto first = process.Read<std::uintptr_t>(*head);
    if (!first) return std::nullopt;

    DumpResult result;
    DumpStats& stats = result.stats;

    std::uintptr_t node = *first;
    while (Memory::IsUserPointer(node) && node != *head) {
        if (stats.nodes >= config.maxListNodes) {
            stats.truncated = true;
            break;
        }
        ++stats.nodes;

        // Read the successor first, then classify.
        const auto next = process.Read<std::uintptr_t>(node);
        const NodeInfo info = ClassifyNode(process, module, layout, node);

        switch (info.status) {
            case NodeStatus::Dumped:
                if (result.flags.emplace(info.name, info.rva).second) ++stats.dumped;
                else ++stats.duplicates;
                break;
            case NodeStatus::BadName: ++stats.badName; break;
            case NodeStatus::BadObject:
            case NodeStatus::BadValuePointer: ++stats.badPointer; break;
            case NodeStatus::StringStored: ++stats.stringValued; break;
        }

        if (info.status != NodeStatus::Dumped && config.collectSkipped) {
            SkippedFlag entry;
            entry.status = info.status;
            entry.name = info.name;
            entry.node = node;
            entry.object = info.object;
            entry.valuePointer = info.valuePointer;
            entry.text = info.text;
            if (info.object) {
                if (const auto vtable = process.Read<std::uintptr_t>(info.object);
                    vtable && *vtable >= module.base && *vtable < module.base + module.size)
                    entry.vtableRva = *vtable - module.base;
                entry.kind = process.Read<std::uint64_t>(info.object + 0x10).value_or(0);
            }
            entry.raw = info.status == NodeStatus::BadName ? HexBytes(process, node + kNodeNameOffset, 32)
                        : info.object ? HexBytes(process, info.object + layout.flagToValue, 32)
                                      : std::string();
            result.skipped.push_back(std::move(entry));
        }

        if (!next || *next == node) break;
        node = *next;
    }
    return result;
}

}  // namespace Scanner
