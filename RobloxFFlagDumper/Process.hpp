#pragma once
// ---------------------------------------------------------------------------
// Process.hpp - Memory::Reader for a live Windows process (RAII handle).
// Only PROCESS_VM_READ | PROCESS_QUERY_INFORMATION is requested: the dumper never writes.
// ---------------------------------------------------------------------------

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <Windows.h>
#include <TlHelp32.h>

#include <string_view>

#include "Memory.hpp"

namespace Memory {

// Case-insensitive lookup of a process id by executable name. 0 = not found.
[[nodiscard]] inline DWORD FindProcessId(std::wstring_view exeName) {
    const std::wstring wanted(exeName);
    const HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    DWORD pid = 0;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap, &entry)) {
        do {
            if (_wcsicmp(wanted.c_str(), entry.szExeFile) == 0) {
                pid = entry.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &entry));
    }
    CloseHandle(snap);
    return pid;
}

class Process final : public Reader {
public:
    Process() = default;
    ~Process() { Detach(); }
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;

    bool Attach(DWORD pid) {
        Detach();
        handle_ = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!handle_) return false;
        pid_ = pid;
        return true;
    }

    void Detach() noexcept {
        if (handle_) CloseHandle(handle_);
        handle_ = nullptr;
        pid_ = 0;
    }

    [[nodiscard]] DWORD Pid() const noexcept { return pid_; }

    // Reads exactly `size` bytes or fails.
    [[nodiscard]] bool ReadBytes(std::uintptr_t address, void* buffer, std::size_t size) const override {
        if (!handle_) return false;
        SIZE_T read = 0;
        return ReadProcessMemory(handle_, reinterpret_cast<LPCVOID>(address), buffer, size, &read) &&
               read == size;
    }

    // Every committed, readable region of the target (heap, stacks, images, ...).
    [[nodiscard]] std::vector<Region> ReadableRegions() const override {
        constexpr DWORD kReadable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                                    PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        std::vector<Region> regions;
        if (!handle_) return regions;

        std::uintptr_t address = 0;
        MEMORY_BASIC_INFORMATION info{};
        while (address <= kMaxUserPointer &&
               VirtualQueryEx(handle_, reinterpret_cast<LPCVOID>(address), &info, sizeof(info)) == sizeof(info)) {
            const auto base = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
            if (info.State == MEM_COMMIT && (info.Protect & kReadable) && !(info.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
                regions.push_back({base, static_cast<std::size_t>(info.RegionSize)});
            const std::uintptr_t next = base + info.RegionSize;
            if (next <= address) break;
            address = next;
        }
        return regions;
    }

    // Module (e.g. the main exe) base address and image size.
    [[nodiscard]] std::optional<ModuleInfo> FindModule(std::wstring_view moduleName) const {
        HANDLE snap = INVALID_HANDLE_VALUE;
        // ERROR_BAD_LENGTH happens while the target is still loading modules.
        for (int attempt = 0; attempt < 5; ++attempt) {
            snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_);
            if (snap != INVALID_HANDLE_VALUE || GetLastError() != ERROR_BAD_LENGTH) break;
        }
        if (snap == INVALID_HANDLE_VALUE) return std::nullopt;

        const std::wstring wanted(moduleName);
        std::optional<ModuleInfo> result;
        MODULEENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (Module32FirstW(snap, &entry)) {
            do {
                if (_wcsicmp(wanted.c_str(), entry.szModule) == 0) {
                    result = ModuleInfo{reinterpret_cast<std::uintptr_t>(entry.modBaseAddr),
                                        static_cast<std::size_t>(entry.modBaseSize)};
                    break;
                }
            } while (Module32NextW(snap, &entry));
        }
        CloseHandle(snap);
        return result;
    }

    // Full path of the target's executable (used to read its file version).
    [[nodiscard]] std::optional<std::wstring> ImagePath() const {
        if (!handle_) return std::nullopt;
        std::wstring buffer(MAX_PATH * 4, L'\0');
        DWORD length = static_cast<DWORD>(buffer.size());
        if (!QueryFullProcessImageNameW(handle_, 0, buffer.data(), &length)) return std::nullopt;
        buffer.resize(length);
        return buffer;
    }

private:
    HANDLE handle_ = nullptr;
    DWORD pid_ = 0;
};

}  // namespace Memory
