#pragma once
// ---------------------------------------------------------------------------
// PeSections.hpp - finds the writable data sections of the target's PE image.
// ---------------------------------------------------------------------------

#include <cstdint>
#include <vector>

#include "Memory.hpp"
#include "ScanTypes.hpp"

namespace Scanner {

// Writable, non-executable PE sections (.data & friends) as RVA ranges.
// Parsed by offset so this header needs no Windows types.
[[nodiscard]] inline std::vector<Range> ReadDataSections(const Memory::Reader& process,
                                                         const Memory::ModuleInfo& module) {
    constexpr std::uint16_t kDosMagic = 0x5A4D;     // "MZ"
    constexpr std::uint32_t kPeSignature = 0x4550;  // "PE"
    constexpr std::uint32_t kExecute = 0x20000000, kWrite = 0x80000000;
    constexpr std::size_t kSectionHeaderSize = 40;

    std::vector<Range> ranges;
    const auto magic = process.Read<std::uint16_t>(module.base);
    const auto lfanew = process.Read<std::int32_t>(module.base + 0x3C);
    if (!magic || *magic != kDosMagic || !lfanew || *lfanew <= 0 || *lfanew > 0x1000) return ranges;

    const std::uintptr_t nt = module.base + static_cast<std::uintptr_t>(*lfanew);
    const auto signature = process.Read<std::uint32_t>(nt);
    const auto count = process.Read<std::uint16_t>(nt + 6);
    const auto optionalSize = process.Read<std::uint16_t>(nt + 20);
    if (!signature || *signature != kPeSignature || !count || !optionalSize) return ranges;

    const std::uintptr_t table = nt + 24 + *optionalSize;
    for (std::uint16_t i = 0; i < *count && i < 96; ++i) {
        const std::uintptr_t section = table + i * kSectionHeaderSize;
        const auto virtualSize = process.Read<std::uint32_t>(section + 8);
        const auto address = process.Read<std::uint32_t>(section + 12);
        const auto rawSize = process.Read<std::uint32_t>(section + 16);
        const auto flags = process.Read<std::uint32_t>(section + 36);
        if (!virtualSize || !address || !rawSize || !flags) break;

        if ((*flags & kWrite) && !(*flags & kExecute)) {
            const std::uintptr_t size = *virtualSize ? *virtualSize : *rawSize;
            ranges.push_back({*address, *address + size});
        }
    }
    return ranges;
}

}  // namespace Scanner
