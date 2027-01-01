#pragma once
// ---------------------------------------------------------------------------
// Scanner.hpp - umbrella header: locates Roblox's FFlag hash-map and dumps it.
//
// Pseudocode
//   FindLayout():
//     for range in [legacy .data range, every writable non-exec PE section]:
//       for each 8-byte slot in range:
//         p = *slot                       -> must look like a (4-byte aligned) user pointer
//         if low dword of *p != 0x3F800000 (1.0f) -> not an unordered_map object, skip
//         head  = *(p + 8)                -> list sentinel
//         node  = *head                   -> first element
//         walk the list; every node whose name is one of the anchors ("BatchThumbnailMinWaitMs", ...)
//         brute-force the two offsets so that  **(node+A + B) == that anchor's value
//         -> Layout{ slotRva, A (ValueGetSet), B (FlagToValue) }
//         VERIFY the layout before accepting it (see LayoutFinder::Verify):
//           a) coverage: walk the whole list with it; a wrong layout resolves almost
//              no value pointers into the module image, a right one resolves most
//           b) unique addresses: every flag has its own storage, so (almost) no two entries
//              may resolve to the same value address
//           c) list size: nodes walked vs. the map's own element count (reported, soft)
//           d) anchors: RequiredMatches(#anchors) of them must read back their expected value
//
//   DumpFlags(layout):
//     walk the circular list, for every node: name, value-pointer
//     keep only pointers that land inside the module image -> RVA
// ---------------------------------------------------------------------------

#include "FlagList.hpp"
#include "Inspect.hpp"
#include "LayoutFinder.hpp"
#include "ScanTypes.hpp"
