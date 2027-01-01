#pragma once
// ---------------------------------------------------------------------------
// HexDump.hpp - raw memory formatting for diagnostics.
// ---------------------------------------------------------------------------

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "Memory.hpp"

namespace Scanner {

// Hex dump of `size` bytes at `address` (16 per line), for diagnostics.
[[nodiscard]] inline std::string HexDump(const Memory::Reader& process, std::uintptr_t address, std::size_t size) {
    std::vector<std::uint8_t> bytes(size);
    if (!process.ReadBytes(address, bytes.data(), size)) return "  (unreadable)\n";
    std::string out;
    char line[16];
    for (std::size_t i = 0; i < size; i += 16) {
        out += "  " + Memory::ToHex(address + i) + ":";
        for (std::size_t j = i; j < std::min(size, i + 16); ++j) {
            std::snprintf(line, sizeof(line), " %02x", bytes[j]);
            out += line;
        }
        out += '\n';
    }
    return out;
}

// "00 1f ..." for `size` bytes at `address`, or "(unreadable)".
[[nodiscard]] inline std::string HexBytes(const Memory::Reader& process, std::uintptr_t address, std::size_t size) {
    std::vector<std::uint8_t> bytes(size);
    if (!process.ReadBytes(address, bytes.data(), size)) return "(unreadable)";
    std::string out;
    char item[8];
    for (std::size_t i = 0; i < size; ++i) {
        std::snprintf(item, sizeof(item), i ? " %02x" : "%02x", bytes[i]);
        out += item;
    }
    return out;
}

}  // namespace Scanner
