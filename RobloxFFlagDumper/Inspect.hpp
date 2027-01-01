#pragma once
// ---------------------------------------------------------------------------
// Inspect.hpp - --inspect: detailed report about a single flag.
// ---------------------------------------------------------------------------

#include <algorithm>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "FlagList.hpp"
#include "HexDump.hpp"

namespace Scanner {

// Node of the first flag whose name is one of `names`, or nullopt (end of list, unreadable
// memory or node limit reached).
[[nodiscard]] inline std::optional<std::uintptr_t> FindNode(const Memory::Reader& process,
                                                            const Memory::ModuleInfo& module,
                                                            const Layout& layout, const Config& config,
                                                            const std::vector<std::string>& names) {
    const auto mapObject = ResolveMapObject(process, module, layout);
    if (!mapObject) return std::nullopt;
    const auto head = process.Read<std::uintptr_t>(*mapObject + kMapHeadOffset);
    if (!head) return std::nullopt;

    auto node = process.Read<std::uintptr_t>(*head);
    for (std::size_t visited = 0; visited < config.maxListNodes; ++visited) {
        if (!node || !Memory::IsUserPointer(*node) || *node == *head) break;
        const auto name = process.ReadMsvcString(*node + kNodeNameOffset);
        if (name && std::find(names.begin(), names.end(), *name) != names.end()) return *node;
        const auto next = process.Read<std::uintptr_t>(*node);
        if (!next || *next == *node) break;
        node = next;
    }
    return std::nullopt;
}

// --inspect: a human-readable report about one flag's node and value object.
// Accepts the name with or without its type prefix (FFlag, DFInt, ...).
[[nodiscard]] inline std::optional<std::string> InspectFlag(const Memory::Reader& process,
                                                            const Memory::ModuleInfo& module,
                                                            const Layout& layout, const Config& config,
                                                            const std::string& wanted) {
    static const char* const kPrefixes[] = {"DFFlag", "DFInt", "DFString", "DFLog", "SFFlag", "FFlag",
                                            "FInt",   "FString", "FLog"};
    std::vector<std::string> names{wanted};
    for (const char* prefix : kPrefixes) {
        const std::string_view p(prefix);
        if (wanted.size() > p.size() && wanted.compare(0, p.size(), p) == 0) names.push_back(wanted.substr(p.size()));
    }

    const auto node = FindNode(process, module, layout, config, names);
    if (!node) return std::nullopt;

    const NodeInfo info = ClassifyNode(process, module, layout, *node);
    const auto where = [&](std::uintptr_t address) {
        if (address >= module.base && address < module.base + module.size)
            return Memory::ToHex(address) + " (module RVA " + Memory::ToHex(address - module.base) + ")";
        return Memory::ToHex(address);
    };
    // Qwords inside [address, address + size) that point into the module, with the bytes they point at.
    const auto modulePointers = [&](std::uintptr_t address, std::size_t size) {
        std::string out;
        for (std::size_t off = 0; off + 8 <= size; off += 8) {
            const auto value = process.Read<std::uintptr_t>(address + off);
            if (value && *value >= module.base && *value < module.base + module.size)
                out += "  +" + Memory::ToHex(off) + " -> RVA " + Memory::ToHex(*value - module.base) + ", bytes there: " +
                       HexBytes(process, *value, 8) + "\n";
        }
        return out.empty() ? std::string("  (none)\n") : out;
    };

    std::ostringstream r;
    r << "Flag          : " << info.name << "  (searched as " << wanted << ")\n"
      << "Classified as : " << ToString(info.status) << '\n'
      << "Node          : " << where(*node) << '\n'
      << "Node bytes (+0x00, 0x60):\n" << HexDump(process, *node, 0x60)
      << "Node fields pointing into the module:\n" << modulePointers(*node, 0x60);
    if (info.object) {
        r << "ValueGetSet   : " << where(info.object) << "  (node + " << Memory::ToHex(layout.valueGetSet) << ")\n"
          << "Object bytes (+0x00, 0x100):\n" << HexDump(process, info.object, 0x100)
          << "Object fields pointing into the module:\n" << modulePointers(info.object, 0x100)
          << "At object + " << Memory::ToHex(layout.flagToValue) << " (FlagToValue):\n"
          << "  raw 32 bytes : " << HexBytes(process, info.object + layout.flagToValue, 32) << '\n'
          << "  as pointer   : " << where(info.valuePointer) << '\n'
          << "  as std::string: " << (info.text.empty() ? std::string("(not a valid string)") : "\"" + info.text + "\"") << '\n';
        if (Memory::IsUserPointer(info.valuePointer)) {
            r << "  target bytes : " << HexBytes(process, info.valuePointer, 32) << '\n';
            if (const auto i32 = process.Read<std::int32_t>(info.valuePointer)) r << "  int32 there  : " << *i32 << '\n';
            if (const auto i8 = process.Read<std::uint8_t>(info.valuePointer)) r << "  uint8 there  : " << static_cast<int>(*i8) << '\n';
        }
    } else {
        r << "(no valid ValueGetSet object at node + " << Memory::ToHex(layout.valueGetSet) << ")\n";
    }
    return r.str();
}

}  // namespace Scanner
