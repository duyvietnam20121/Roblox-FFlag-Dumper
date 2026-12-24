# Roblox FFlag Dumper

Dumps the FFlag layout and offsets of a **running** Roblox client without any hardcoded offsets:

- the structure offsets (`Pointer`, `ToFlag`, `ToValue`), calibrated automatically from landmark flags
- every dumpable FFlag as an RVA, written to `FFlags.json` and `FFlags.hpp`

The tool is **read-only**: it opens the process with `PROCESS_VM_READ | PROCESS_QUERY_INFORMATION` only.

## Build

Visual Studio 2022 (toolset v143): open `RobloxFFlagDumper.sln`, choose `Release | x64` (or `ARM64`) and build.
C++17 is required. Win32 is not supported - the target process is 64-bit. Release builds link the C runtime
statically, so the exe runs without the Visual C++ Redistributable.

The binary ends up in `x64\Release\RobloxFFlagDumper.exe` (or `ARM64\Release\`). Run it from that folder, or
with its full path - `.\RobloxFFlagDumper.exe` only works when the exe is in the current directory.

GitHub Actions (`.github/workflows/build.yml`) builds x64 and ARM64 on every push / pull request and attaches
`RobloxFFlagDumper-x64.exe` and `RobloxFFlagDumper-ARM64.exe` to a release when you push a `v*` tag.

## Usage

Start Roblox first, then:

```
RobloxFFlagDumper [--out <dir>] [--process <exe>] [--anchor Name=Value]...
                  [--values] [--dump-skipped] [--inspect <FlagName>] [--no-verify] [--discover]
                  [--wait <seconds>] [--verbose] [--no-pause] [--help]
```

| Option | Meaning |
| --- | --- |
| `--out <dir>` | Output directory (default: current directory) |
| `--process <exe>` | Target process (default `RobloxPlayerBeta.exe`) |
| `--anchor Name=Value` | Landmark: an **integer** flag with a known value. Repeatable, **max 4** (`--anchor2` is an alias). See [Landmarks](#landmarks). |
| `--values` | Also store each flag's current int value in `FFlags.json` (`Values` block) - input for `pick_anchors.py` |
| `--dump-skipped` | Also write `FFlagsSkipped.json`: every node that was **not** turned into an offset (reason, node/object addresses, raw bytes), see [Skipped flags](#skipped-flags) |
| `--inspect <FlagName>` | Print (and save to `Inspect_<FlagName>.txt`) a hex report of one flag's node and value object. The `F` / `DF` / `FInt`... prefix is optional |
| `--wait <seconds>` | If the map is not found, retry every 3 s for that long. Use it when running right after launching Roblox (the flag map is built while the client starts) |
| `--discover` | If the normal scan finds nothing, also search **all** process memory by flag name (slow, see [How it works](#how-it-works)). Off by default |
| `--no-verify` | Skip layout verification |
| `--verbose` | Print scanning and verification details |
| `--no-pause` | Do not wait for Enter at the end (scripts / CI) |
| `--help` | Show the option list |

Exit codes: `0` ok, `1` cannot attach, `2` map not found, `3` dump/IO failure, `64` bad usage.

## Landmarks

A landmark is an integer flag whose value you know. The tool finds the flag map by looking for it and
learns the two structure offsets from where its value lives.

- **Defaults:** `BatchThumbnailMinWaitMs=15`, `StreamingSafeMemWatermarkMB=100`,
  `AnimationClipPlaybackFrozenCacheBytes=16000000` and `AECRingBufferSizeTenthsMs=520` - all four kept their value
  across 4 Roblox versions (checked with `tools/pick_anchors.py`). Any of them can locate the layout and 2 of the 4 must
  read back their value, so one or two changed defaults do not break the tool.
- **Your own:** the first `--anchor` replaces the defaults, and your landmarks are checked strictly: with 1-2
  landmarks all must read back their value, with 3-4 one may differ.
- Only integer flags work. Bool / `u8` flags occupy 1 byte (a 4-byte read picks up neighbouring bytes, e.g.
  `GfxClustersFull` reads as `768`) and string flags are not numbers at all. Values `0` / `1` are too common.
- Names in the map have no `F` / `DF` / `FInt` prefix: pass `BatchThumbnailMinWaitMs`, not `FIntBatchThumbnailMinWaitMs`.

## How it works

1. Scan the image's data (`0x7000000-0x12000000` first, then every writable non-executable PE section) for a
   pointer to an `unordered_map` object (first qword `0x3F800000` = load factor `1.0f`).
2. Walk its node list; at a node named like a landmark, brute-force the two offsets that lead from the node to
   the landmark's value.
3. **Optional - name-based discovery** (`--discover`; only if steps 1-2 find nothing, e.g. after Roblox changed the map's
   internal layout): search the process memory for the landmark's name, follow the pointer to its list node,
   walk the circular list to the sentinel, find the map object (sentinel at `+0x08`, element count at `+0x10`
   must equal the list length) and the global slot in the module that points at it. If the map object lies
   directly in the module, `Embedded = true` is written to the output. This pass reads all readable memory of
   the process, so it takes tens of seconds to minutes. It is off by default so a failed run ends in seconds.
4. **Verify** the layout (below). A rejected layout makes the scan continue with other candidates.
5. Walk the whole circular list again and keep every entry whose value pointer lies inside the module image.

### Verification

The accepted layout must pass all of these (disable with `--no-verify`):

| Check | What it catches |
| --- | --- |
| **Coverage** >= 50% | Among static (non string-stored) entries, a wrong layout resolves almost no value pointers into the module image, a right one resolves nearly all. |
| **Unique addresses** >= 80% | Every flag owns its storage; a wrong layout tends to point many entries at one address. |
| **Landmarks** | They must read back their expected value (see [Landmarks](#landmarks)). |
| **List size** (reported, soft) | Nodes walked vs. the element count stored in the map object itself. A mismatch is shown as a warning. |

The summary is printed after every run, for example:

```
Verification: coverage 93% | unique addresses 100% | list size 4521 vs walked 4521 (match) | landmarks 2/2
```

When a layout is rejected the tool says why, including the value it actually read for each landmark:

```
A map was found but its layout was rejected:
  - anchor BatchThumbnailMinWaitMs: expected 15, read 15
  - anchor StreamingSafeMemWatermarkMB: expected 100, read 150
  - anchors matched 1/2 (need 2)
```

If no map is found at all, the tool prints a scan summary (bytes read, pointers tested, signature hits) and the
statistics of the name-based search, which tell whether memory was unreadable or the structure changed.

The thresholds (50% / 80%) are empirical; if a correct layout is rejected, run with `--verbose` and
`--no-verify` and compare.

### Running right after Roblox starts

The flag map is built while the client starts. If you run the dumper too early it finds no map, even though the same
build worked a minute later (the scan summary shows `0 targets start with 1.0f` and `0 valid node(s)`). Wait until the
menu or a game is fully loaded, or use `--wait 30` to let the dumper retry (every 3 s) until the map exists. `--wait N` is only an upper limit: the dumper stops as soon as the map is found.

## Skipped flags

The flag map holds two kinds of entries:

| Kind | Where the value lives | In `FFlags.json`? |
| --- | --- | --- |
| **Static flags** | a variable in the module's data section (the value pointer leads into the module image) | yes - its RVA is the offset |
| **String-stored flags** (remote / dynamic flags such as `EnableLuaAccountSwitchRelease2`) | a `std::string` inside a heap object (`"True"`, `"False"`, `"10000"`, a layer name, ...) | no - the address changes on every run, so there is no module offset to record |

On `version-4ea8e85481e34f46` that was 15290 static flags and 19055 string-stored flags (34345 nodes in total).
Nodes are reported with one of these reasons:

| Reason | Meaning |
| --- | --- |
| `string-stored` | the value is a `std::string` at `object + ToValue` (text kept in the `Text` field of `FFlagsSkipped.json`) |
| `bad-value-pointer` | the value pointer does not lead into the module image and is not a string either |
| `bad-object` | the node has no readable value object |
| `bad-name` | the node's name is not a valid string |

`--dump-skipped` lists them all with raw data, and `--inspect DebugGraphicsPreferD3D11` shows one flag in detail
(node bytes, value-object bytes, every field that points into the module and the bytes it points at). Very long
string values (over 1000 characters) are listed without `Text`.

## Picking long-lived landmarks

A landmark only helps if its value survives Roblox updates. To find out which ones do:

1. For each Roblox version run `RobloxFFlagDumper --values --out dumps\<version>`.
2. With 2+ dumps from different versions: `python tools/pick_anchors.py dumps/*/FFlags.json`
3. Paste the suggested `--anchor Name=Value` arguments into the dumper.

The script keeps flags that have the same value in every dump (`--min-versions N` relaxes this), skips `0` / `1` / `-1`
and prefers uncommon values, since the offset probe matches by value.

## Output

`FFlags.json`:

| Block | Content |
| --- | --- |
| `Meta` | `Process`, `RobloxVersion` (e.g. `version-5a21b87bbc2641cf`, taken from the install folder name), `GeneratedAt` (UTC date/time), `ImageSize`, `FlagCount` |
| `FFlagOffsets` | `FFlagList`, `ValueGetSet`, `FlagToValue` (+ `FFlagListEmbedded: true` when the map object itself lies in the module) |
| `FFlags` | flag name -> RVA, sorted by name so two dumps can be compared with a plain `diff` |
| `Values` | only with `--values`: flag name -> current int value |

`FFlags.hpp` starts with a comment line (version and UTC date/time) and uses `inline constexpr`, so it can be
included from several translation units:

```cpp
// Generated by RobloxFFlagDumper | version-5a21b87bbc2641cf | 2026-11-03 05:06:00 UTC
#pragma once
#include <cstdint>
#include <string_view>

namespace FFlagOffsets {
    inline constexpr std::string_view ClientVersion = "version-5a21b87bbc2641cf";

    namespace FFlagList {
        inline constexpr std::uintptr_t Pointer = 0x83eba48;  // JSON: FFlagList
        inline constexpr std::uintptr_t ToFlag = 0x30;        // JSON: ValueGetSet
        inline constexpr std::uintptr_t ToValue = 0x20;       // JSON: FlagToValue
    }

    namespace FFlags {
        inline constexpr std::uintptr_t SomeFlagName = 0x7fdce50;
        // ...
    }
}
```

Flag names that are not valid C++ identifiers are sanitised (non-alphanumerics become `_`, a leading digit gets
a `_` prefix); the JSON keeps the real names.

## Comparing two dumps

```
python tools/diff_dumps.py dumps/<old>/FFlags.json dumps/<new>/FFlags.json
```

Lists changed structure offsets, added and removed flags and (with `--values` dumps) changed values.

## Tests

The scanner only depends on `Memory::Reader`, so it is tested on any OS against a synthetic target in fake memory:

```
g++ -std=c++17 -I RobloxFFlagDumper tests/test_scanner.cpp -o test_scanner && ./test_scanner
python -m unittest discover tests
```

These tests check the scanning logic. They cannot tell whether Roblox changed its layout - only a real run can.

## Project layout

```
RobloxFFlagDumper.sln
RobloxFFlagDumper/
    main.cpp        CLI, orchestration, exit codes
    Memory.hpp      portable Reader interface, page cache, MSVC std::string reader
    Process.hpp     Reader for a live Windows process (read-only)
    MemoryScan.hpp  byte / pointer searches over process memory (--discover)
    Scanner.hpp     layout finder, verification, flag dump, inspect
    Output.hpp      FFlags.json / FFlags.hpp writers (atomic), version and timestamp
tests/              test_scanner.cpp, test_tools.py
tools/              pick_anchors.py, diff_dumps.py
.github/workflows/build.yml
```

## Disclaimer

This repository is intended solely for educational and research purposes. Users are responsible for
ensuring compliance with all applicable laws and terms of service.
