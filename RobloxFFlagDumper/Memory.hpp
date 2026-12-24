#pragma once
// ---------------------------------------------------------------------------
// Memory.hpp - portable, read-only view of a target's memory.
//
// No Windows headers here: the scanner only needs `Reader`, so it can be unit
// tested on any OS with fake memory (tests/test_scanner.cpp). The real process
// implementation lives in Process.hpp.
//  * Every read returns std::optional / bool - a failed read is never a value.
// ---------------------------------------------------------------------------

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <optional>
#include <sstream>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <vector>

namespace Memory {

inline constexpr std::uintptr_t kMinUserPointer = 0x10000;
inline constexpr std::uintptr_t kMaxUserPointer = 0x00007FFFFFFFFFFFull;

// True when `p` looks like a canonical user-mode x64 pointer.
[[nodiscard]] constexpr bool IsUserPointer(std::uintptr_t p) noexcept {
    return p >= kMinUserPointer && p <= kMaxUserPointer;
}

// "0x1A2B" (or "0x1a2b" with upper = false) without touching std::cout's sticky flags.
[[nodiscard]] inline std::string ToHex(std::uintptr_t value, bool upper = true) {
    std::ostringstream ss;
    ss << "0x" << (upper ? std::uppercase : std::nouppercase) << std::hex << value;
    return ss.str();
}

struct ModuleInfo {
    std::uintptr_t base = 0;
    std::size_t size = 0;  // SizeOfImage
};

// A committed, readable block of the target's address space.
struct Region {
    std::uintptr_t base = 0;
    std::size_t size = 0;
};

class Reader {
public:
    virtual ~Reader() = default;

    // Reads exactly `size` bytes or fails.
    [[nodiscard]] virtual bool ReadBytes(std::uintptr_t address, void* buffer, std::size_t size) const = 0;
    // Every committed, readable region (heap, stacks, images, ...).
    [[nodiscard]] virtual std::vector<Region> ReadableRegions() const = 0;

    template <typename T>
    [[nodiscard]] std::optional<T> Read(std::uintptr_t address) const {
        static_assert(std::is_trivially_copyable_v<T>, "Read<T> needs a trivially copyable type");
        T value{};
        if (ReadBytes(address, &value, sizeof(T))) return value;
        return std::nullopt;
    }

    // True when the 32 bytes at `address` have the shape of an MSVC x64 std::string: size <= capacity and a
    // capacity of 15 (inline) or of the form 16k-1 (heap), at most 1 MB. Unlike ReadMsvcString this accepts
    // empty and very long strings, and does not follow the heap pointer.
    [[nodiscard]] bool LooksLikeMsvcString(std::uintptr_t address) const {
        struct Header {
            std::uint64_t size;
            std::uint64_t capacity;
        } header{};
        if (!ReadBytes(address + 0x10, &header, sizeof(header))) return false;
        return header.size <= header.capacity && header.capacity >= 15 && header.capacity <= (1u << 20) &&
               (header.capacity & 0xF) == 0xF;
    }

    // Reads an MSVC x64 std::string located at `address`.
    //
    // Layout: +0x00 inline buffer / heap pointer, +0x10 size, +0x18 capacity.
    //  * capacity <= 15  -> text is stored inline (SSO) at +0x00
    //  * capacity >= 16  -> +0x00 is a heap pointer
    // `size` gives the exact length (no over-reading up to capacity, no
    // "cut at first NUL" guessing) and `size <= capacity` is a strong sanity
    // check that rejects random memory. Returns nullopt for anything that does
    // not look like a sane, non-empty string without embedded NULs.
    [[nodiscard]] std::optional<std::string> ReadMsvcString(std::uintptr_t address) const {
        constexpr std::uint64_t kMaxLength = 1000;
        constexpr std::uint64_t kMaxCapacity = 1u << 20;
        constexpr std::uint64_t kSsoCapacity = 15;

        struct Header {
            std::uint64_t size;
            std::uint64_t capacity;
        } header{};
        if (!ReadBytes(address + 0x10, &header, sizeof(header))) return std::nullopt;

        if (header.size == 0 || header.size > kMaxLength || header.size > header.capacity ||
            header.capacity > kMaxCapacity)
            return std::nullopt;

        std::uintptr_t data = address;
        if (header.capacity > kSsoCapacity) {
            const auto pointer = Read<std::uintptr_t>(address);
            if (!pointer || !IsUserPointer(*pointer)) return std::nullopt;
            data = *pointer;
        }

        std::string text(static_cast<std::size_t>(header.size), '\0');
        if (!ReadBytes(data, text.data(), text.size())) return std::nullopt;
        if (text.find('\0') != std::string::npos) return std::nullopt;
        return text;
    }
};

// Page cache in front of another reader. The scanner makes hundreds of thousands of tiny reads that are
// clustered on the heap; serving them from 4 KB pages saves most of the system calls. The snapshot may
// go stale, so call Clear() before looking again (e.g. between --wait attempts).
class CachedReader final : public Reader {
public:
    static constexpr std::size_t kPage = 0x1000;

    explicit CachedReader(const Reader& inner, std::size_t maxPages = 32768) : inner_(inner), maxPages_(maxPages) {}

    [[nodiscard]] bool ReadBytes(std::uintptr_t address, void* buffer, std::size_t size) const override {
        if (size > kPage) return inner_.ReadBytes(address, buffer, size);  // bulk reads are already efficient

        auto* out = static_cast<std::uint8_t*>(buffer);
        while (size > 0) {
            const std::uintptr_t base = address & ~static_cast<std::uintptr_t>(kPage - 1);
            const std::size_t offset = static_cast<std::size_t>(address - base);
            const std::size_t n = std::min(size, kPage - offset);
            const std::vector<std::uint8_t>& page = Page(base);
            if (page.empty()) return false;  // protection is per page: nothing in it is readable
            std::memcpy(out, page.data() + offset, n);
            out += n;
            address += n;
            size -= n;
        }
        return true;
    }

    [[nodiscard]] std::vector<Region> ReadableRegions() const override { return inner_.ReadableRegions(); }

    void Clear() noexcept { pages_.clear(); }

private:
    const std::vector<std::uint8_t>& Page(std::uintptr_t base) const {
        if (const auto it = pages_.find(base); it != pages_.end()) return it->second;
        if (pages_.size() >= maxPages_) pages_.clear();
        std::vector<std::uint8_t> bytes(kPage);
        if (!inner_.ReadBytes(base, bytes.data(), kPage)) bytes.clear();
        return pages_.emplace(base, std::move(bytes)).first->second;
    }

    const Reader& inner_;
    std::size_t maxPages_;
    mutable std::unordered_map<std::uintptr_t, std::vector<std::uint8_t>> pages_;
};

}  // namespace Memory
