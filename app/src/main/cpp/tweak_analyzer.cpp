#include "tweak_analyzer.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <sstream>
#include <unordered_map>

#include "libapp_analyzer.h"

namespace bigfolder {

namespace {

constexpr uint32_t kInsnNop = 0xd503201fu;
constexpr uint32_t kInsnRet = 0xd65f03c0u;
constexpr uint32_t kInsnDartPrologue0 = 0xa9bf79fdu;  // stp x29, x30, [x15, #-0x10]!
constexpr uint32_t kInsnDartPrologue1 = 0xaa0f03fdu;  // mov x29, x15

struct SegView {
    const uint8_t* base = nullptr;
    size_t max_size = 0;
    std::vector<ElfSegment> segs;

    bool IsReadable(uint64_t va, size_t len) const {
        if (!base || len == 0 || va + len < va) return false;
        if (segs.empty()) {
            return va + len <= max_size;
        }
        for (const auto& s : segs) {
            if (!s.readable) continue;
            const uint64_t end = s.vaddr + s.filesz;
            if (va >= s.vaddr && va + len <= end && va + len <= max_size) {
                return true;
            }
        }
        return false;
    }

    bool ReadU32(uint64_t va, uint32_t* out) const {
        if ((va & 3u) != 0 || !IsReadable(va, 4)) return false;
        std::memcpy(out, base + va, 4);
        return true;
    }
};

inline uint32_t EncodeAddXImm12(uint32_t rd, uint32_t rn, uint32_t imm12) {
    return 0x91000000u | ((imm12 & 0xfffu) << 10) | ((rn & 0x1fu) << 5) | (rd & 0x1fu);
}

inline uint32_t EncodeDartBool(const DartEnv& env, uint32_t rd, bool value) {
    return EncodeAddXImm12(rd, env.null_reg, value ? env.true_off : env.false_off);
}

bool DecodeBranchBL(uint64_t pc, uint32_t insn, uint64_t* target_out) {
    if ((insn & 0xfc000000u) != 0x94000000u) return false;
    int32_t imm26 = static_cast<int32_t>(insn & 0x03ffffffu);
    if (imm26 & 0x02000000) imm26 -= 0x04000000;
    int64_t tgt = static_cast<int64_t>(pc) + (static_cast<int64_t>(imm26) << 2);
    if (tgt < 0) return false;
    *target_out = static_cast<uint64_t>(tgt);
    return true;
}

bool DecodeAnyPcRelBranch(uint64_t pc, uint32_t insn, uint64_t* target_out) {
    // B / BL
    if ((insn & 0x7c000000u) == 0x14000000u) {
        int32_t imm26 = static_cast<int32_t>(insn & 0x03ffffffu);
        if (imm26 & 0x02000000) imm26 -= 0x04000000;
        int64_t tgt = static_cast<int64_t>(pc) + (static_cast<int64_t>(imm26) << 2);
        if (tgt < 0) return false;
        *target_out = static_cast<uint64_t>(tgt);
        return true;
    }
    // B.cond
    if ((insn & 0xff000010u) == 0x54000000u) {
        int32_t imm19 = static_cast<int32_t>((insn >> 5) & 0x7ffffu);
        if (imm19 & 0x40000) imm19 -= 0x80000;
        int64_t tgt = static_cast<int64_t>(pc) + (static_cast<int64_t>(imm19) << 2);
        if (tgt < 0) return false;
        *target_out = static_cast<uint64_t>(tgt);
        return true;
    }
    // CBZ / CBNZ
    if ((insn & 0x7e000000u) == 0x34000000u) {
        int32_t imm19 = static_cast<int32_t>((insn >> 5) & 0x7ffffu);
        if (imm19 & 0x40000) imm19 -= 0x80000;
        int64_t tgt = static_cast<int64_t>(pc) + (static_cast<int64_t>(imm19) << 2);
        if (tgt < 0) return false;
        *target_out = static_cast<uint64_t>(tgt);
        return true;
    }
    // TBZ / TBNZ
    if ((insn & 0x7e000000u) == 0x36000000u) {
        int32_t imm14 = static_cast<int32_t>((insn >> 5) & 0x3fffu);
        if (imm14 & 0x2000) imm14 -= 0x4000;
        int64_t tgt = static_cast<int64_t>(pc) + (static_cast<int64_t>(imm14) << 2);
        if (tgt < 0) return false;
        *target_out = static_cast<uint64_t>(tgt);
        return true;
    }
    return false;
}

bool HasInternalBranchIntoRange(
    const SegView& view,
    uint64_t fn_va,
    uint64_t fn_size,
    uint64_t range_start,
    uint64_t range_end) {
    const uint64_t fn_end = fn_va + fn_size;
    for (uint64_t q = fn_va; q + 4 <= fn_end; q += 4) {
        uint32_t w = 0;
        if (!view.ReadU32(q, &w)) break;
        uint64_t tgt = 0;
        if (DecodeAnyPcRelBranch(q, w, &tgt) && tgt >= range_start && tgt < range_end) {
            return true;
        }
    }
    return false;
}

bool IsTbzOrTbnz(uint32_t insn, bool* is_tbnz_out, uint32_t* reg_out, uint32_t* bit_out, uint64_t pc, uint64_t* target_out) {
    if ((insn & 0x7e000000u) != 0x36000000u) return false;
    const bool is_tbnz = (insn & 0x01000000u) != 0;
    const uint32_t bit = (((insn >> 26) & 0x20u) | ((insn >> 19) & 0x1fu));
    const uint32_t reg = insn & 0x1fu;
    int32_t imm14 = static_cast<int32_t>((insn >> 5) & 0x3fffu);
    if (imm14 & 0x2000) imm14 -= 0x4000;
    int64_t tgt = static_cast<int64_t>(pc) + (static_cast<int64_t>(imm14) << 2);
    if (tgt < 0) return false;
    if (is_tbnz_out) *is_tbnz_out = is_tbnz;
    if (reg_out) *reg_out = reg;
    if (bit_out) *bit_out = bit;
    if (target_out) *target_out = static_cast<uint64_t>(tgt);
    return true;
}

bool DecodeLdurW(uint32_t insn, uint32_t* rt_out, uint32_t* rn_out, int32_t* imm9_out) {
    // ldur wT, [xN, #simm9]: 0xb8400000 mask 0xffe00c00
    if ((insn & 0xffe00c00u) != 0xb8400000u) return false;
    int32_t imm9 = static_cast<int32_t>((insn >> 12) & 0x1ffu);
    if (imm9 & 0x100) imm9 -= 0x200;
    if (rt_out) *rt_out = insn & 0x1fu;
    if (rn_out) *rn_out = (insn >> 5) & 0x1fu;
    if (imm9_out) *imm9_out = imm9;
    return true;
}

bool DecodeLdurX(uint32_t insn, uint32_t* rt_out, uint32_t* rn_out, int32_t* imm9_out) {
    // ldur xT, [xN, #simm9]: 0xf8400000 mask 0xffe00c00
    if ((insn & 0xffe00c00u) != 0xf8400000u) return false;
    int32_t imm9 = static_cast<int32_t>((insn >> 12) & 0x1ffu);
    if (imm9 & 0x100) imm9 -= 0x200;
    if (rt_out) *rt_out = insn & 0x1fu;
    if (rn_out) *rn_out = (insn >> 5) & 0x1fu;
    if (imm9_out) *imm9_out = imm9;
    return true;
}

bool DecodeSturX(uint32_t insn, uint32_t* rt_out, uint32_t* rn_out, int32_t* imm9_out) {
    // stur xT, [xN, #simm9]: 0xf8000000 mask 0xffe00c00
    if ((insn & 0xffe00c00u) != 0xf8000000u) return false;
    int32_t imm9 = static_cast<int32_t>((insn >> 12) & 0x1ffu);
    if (imm9 & 0x100) imm9 -= 0x200;
    if (rt_out) *rt_out = insn & 0x1fu;
    if (rn_out) *rn_out = (insn >> 5) & 0x1fu;
    if (imm9_out) *imm9_out = imm9;
    return true;
}

bool DecodeLdurD(uint32_t insn, uint32_t* dt_out, uint32_t* rn_out, int32_t* imm9_out) {
    // ldur dT, [xN, #simm9]: 0xfc400000 mask 0xffe00c00
    if ((insn & 0xffe00c00u) != 0xfc400000u) return false;
    int32_t imm9 = static_cast<int32_t>((insn >> 12) & 0x1ffu);
    if (imm9 & 0x100) imm9 -= 0x200;
    if (dt_out) *dt_out = insn & 0x1fu;
    if (rn_out) *rn_out = (insn >> 5) & 0x1fu;
    if (imm9_out) *imm9_out = imm9;
    return true;
}

bool DecodeSturD(uint32_t insn, uint32_t* dt_out, uint32_t* rn_out, int32_t* imm9_out) {
    // stur dT, [xN, #simm9]: 0xfc000000 mask 0xffe00c00
    if ((insn & 0xffe00c00u) != 0xfc000000u) return false;
    int32_t imm9 = static_cast<int32_t>((insn >> 12) & 0x1ffu);
    if (imm9 & 0x100) imm9 -= 0x200;
    if (dt_out) *dt_out = insn & 0x1fu;
    if (rn_out) *rn_out = (insn >> 5) & 0x1fu;
    if (imm9_out) *imm9_out = imm9;
    return true;
}

inline uint32_t EncodeFmovDZero(uint32_t dt) {
    // fmov dT, xzr (double +0.0)
    return 0x9e6703e0u | (dt & 0x1fu);
}

bool DecodeEorBoolNeg(uint32_t insn, uint32_t expected_bit, uint32_t* rd_out, uint32_t* rn_out) {
    // 64-bit EOR (immediate) with single bit set:
    // N=1 (bit 22), imms=0 (bits 15:10), immr = (64 - bit) & 63 (bits 21:16), opcode = 0xd2400000
    if ((insn & 0xffc0fc00u) != 0xd2400000u) return false;
    const uint32_t immr = (insn >> 16) & 0x3fu;
    const uint32_t bit = (64u - immr) & 0x3fu;
    if (bit != expected_bit) return false;
    if (rd_out) *rd_out = insn & 0x1fu;
    if (rn_out) *rn_out = (insn >> 5) & 0x1fu;
    return true;
}

bool DecodeMovRegX(uint32_t insn, uint32_t* rd_out, uint32_t* rm_out) {
    // mov xD, xM == orr xD, xzr, xM: (insn & 0xffe0ffe0) == 0xaa0003e0
    if ((insn & 0xffe0ffe0u) != 0xaa0003e0u) return false;
    if (rd_out) *rd_out = insn & 0x1fu;
    if (rm_out) *rm_out = (insn >> 16) & 0x1fu;
    return true;
}

bool DecodeDecompressPtr(uint32_t insn, uint32_t* rd_out, uint32_t* rn_out) {
    // add xD, xN, x28, lsl #32 -> 0x8b1c8000 (mask 0xfffffc00)
    // Allow any heap base reg >= x24 just in case, with shift lsl #32 (imm6=32, shift=00 -> bits[15:10]=0x20, bits[23:22]=0)
    if ((insn & 0xffe0fc00u) != 0x8b008000u) return false;
    const uint32_t rm = (insn >> 16) & 0x1fu;
    if (rm < 24u || rm == 31u) return false;
    if (rd_out) *rd_out = insn & 0x1fu;
    if (rn_out) *rn_out = (insn >> 5) & 0x1fu;
    return true;
}

bool LookupSym(const SymbolMap& syms, const char* name, SymbolInfo* out) {
    auto it = syms.find(name);
    if (it == syms.end() || it->second.addr == 0 || it->second.size == 0) return false;
    *out = it->second;
    return true;
}

bool AddCodePatchUnique(std::vector<CodePatch>* list, const CodePatch& p) {
    for (const auto& existing : *list) {
        if (existing.va == p.va) {
            return existing.replacement == p.replacement;
        }
    }
    list->push_back(p);
    return true;
}

// Conservative check that `x0` returned by a `bl` at `bl_va` is dead/ignored by the caller.
bool IsReturnValueX0UnusedAfterBl(const SegView& view, uint64_t bl_va) {
    for (uint64_t step = 1; step <= 6; ++step) {
        uint32_t w = 0;
        if (!view.ReadU32(bl_va + step * 4, &w)) return false;

        // Another direct `bl` in Dart AOT clobbers x0 without consuming x0.
        if ((w & 0xfc000000u) == 0x94000000u) return true;

        // Any return or branch that might observe x0 -> stop conservatively.
        if (w == kInsnRet) return false;
        if ((w & 0x7e000000u) == 0x34000000u || (w & 0x7e000000u) == 0x36000000u) {
            // cbz/cbnz/tbz/tbnz: if testing x0/w0, x0 is used!
            if ((w & 0x1fu) == 0u) return false;
            return false;
        }
        if ((w & 0xfc000000u) == 0x14000000u || (w & 0xff000010u) == 0x54000000u) {
            return false;
        }

        // mov xD, xM (orr xD, xzr, xM)
        uint32_t rd = 0, rm = 0;
        if (DecodeMovRegX(w, &rd, &rm)) {
            if (rm == 0u) return false;  // reads x0!
            if (rd == 0u) return true;   // overwrites x0 without reading it!
            continue;
        }

        // add/sub (immediate) 64-bit or 32-bit
        if ((w & 0x1f800000u) == 0x11000000u) {
            const uint32_t rn = (w >> 5) & 0x1fu;
            const uint32_t d = w & 0x1fu;
            const bool sets_flags = (w & 0x20000000u) != 0;
            if (rn == 0u) return false;  // reads x0 (including cmp x0, #imm)
            if (!sets_flags && d == 0u) return true;  // overwrites x0
            continue;
        }

        // ldur xT/wT, [xN, #simm9]
        uint32_t rt = 0, rn = 0;
        int32_t imm9 = 0;
        if (DecodeLdurX(w, &rt, &rn, &imm9) || DecodeLdurW(w, &rt, &rn, &imm9)) {
            if (rn == 0u) return false;  // dereferences x0
            if (rt == 0u) return true;   // overwrites x0
            continue;
        }

        // ldr xT/wT, [xN, #uimm12]
        if ((w & 0xbfc00000u) == 0xb9400000u) {
            const uint32_t t = w & 0x1fu;
            const uint32_t n = (w >> 5) & 0x1fu;
            if (n == 0u) return false;
            if (t == 0u) return true;
            continue;
        }

        // movz xD/wD, #imm16
        if ((w & 0x7fe00000u) == 0x52800000u) {
            if ((w & 0x1fu) == 0u) return true;
            continue;
        }

        // stur xT/wT, [xN, #simm9] or str xT/wT, [xN, #uimm]
        if ((w & 0xffe00c00u) == 0xf8000000u || (w & 0xffe00c00u) == 0xb8000000u ||
            (w & 0xbfc00000u) == 0xb9000000u) {
            const uint32_t t = w & 0x1fu;
            const uint32_t n = (w >> 5) & 0x1fu;
            if (t == 0u || n == 0u) return false;
            continue;
        }

        // Any other instruction -> bail conservatively.
        return false;
    }
    return false;
}

// Probes Dart boolean representation and `isPad` field offset from known symbols.
DartEnv ProbeDartEnv(const SegView& view, const SymbolMap& syms) {
    DartEnv env {};

    // 1. Verify bool_bit & true/false offsets from FolderHelper.supportCornerDrag or DeviceLevelUtils.useWallpaperAnim.
    uint32_t detected_bit = 4;
    bool bit_confirmed = false;
    const char* probe_bool_fns[] = {
        "FolderHelper.supportCornerDrag",
        "DeviceLevelUtils.useWallpaperAnim",
    };
    for (const char* name : probe_bool_fns) {
        SymbolInfo sym {};
        if (!LookupSym(syms, name, &sym)) continue;
        for (uint64_t p = sym.addr; p + 4 <= sym.addr + sym.size; p += 4) {
            uint32_t w = 0;
            if (!view.ReadU32(p, &w)) break;
            // EOR xD, xN, #(1 << b) where N=1, imms=0
            if ((w & 0xffc0fc00u) == 0xd2400000u) {
                const uint32_t immr = (w >> 16) & 0x3fu;
                const uint32_t b = (64u - immr) & 0x3fu;
                if (b >= 3 && b <= 8) {
                    detected_bit = b;
                    bit_confirmed = true;
                    break;
                }
            }
        }
        if (bit_confirmed) break;
    }
    env.bool_bit = detected_bit;

    // Verify false_off / true_off from `add x0, x22, #off` (e.g. 0x30 / 0x20) in supportCornerDrag / isValid.
    const uint32_t flip_mask = 1u << env.bool_bit;
    SymbolInfo sym_valid {};
    if (LookupSym(syms, "ValidShareAppShortcutMenu.isValid", &sym_valid)) {
        uint32_t found_a = 0, found_b = 0;
        for (uint64_t p = sym_valid.addr; p + 4 <= sym_valid.addr + sym_valid.size; p += 4) {
            uint32_t w = 0;
            if (!view.ReadU32(p, &w)) break;
            if ((w & 0xff8003e0u) == (0x91000000u | (env.null_reg << 5))) {
                const uint32_t imm12 = (w >> 10) & 0xfffu;
                if (imm12 >= 0x10 && imm12 <= 0x100) {
                    if (found_a == 0) found_a = imm12;
                    else if ((found_a ^ imm12) == flip_mask) {
                        found_b = imm12;
                        break;
                    }
                }
            }
        }
        if (found_a != 0 && found_b != 0) {
            // Dart true has bool_bit == 0 (0x20), false has bool_bit == 1 (0x30).
            if ((found_a & flip_mask) == 0) {
                env.true_off = found_a;
                env.false_off = found_b;
            } else {
                env.true_off = found_b;
                env.false_off = found_a;
            }
        }
    }

    // 2. Dynamically detect `isPad` field offset from `_isPadDevice` (primary) or `FolderHelper.supportCornerDrag` (fallback).
    SymbolInfo sym_is_pad {};
    if (LookupSym(syms, "_isPadDevice", &sym_is_pad)) {
        // Pattern: ldur wR, [x0, #imm9]; add xR, xR, x28, lsl #32; mov x0, xR; mov x15, x29; ldp ...; ret
        for (uint64_t p = sym_is_pad.addr; p + 20 <= sym_is_pad.addr + sym_is_pad.size; p += 4) {
            uint32_t w0 = 0, w1 = 0, w2 = 0, w3 = 0, w4 = 0, w5 = 0;
            if (!view.ReadU32(p, &w0) || !view.ReadU32(p + 4, &w1) ||
                !view.ReadU32(p + 8, &w2) || !view.ReadU32(p + 12, &w3) ||
                !view.ReadU32(p + 16, &w4)) {
                break;
            }
            uint32_t rt = 0, rn = 0, d1 = 0, n1 = 0, d2 = 0, m2 = 0;
            int32_t imm9 = 0;
            if (DecodeLdurW(w0, &rt, &rn, &imm9) && imm9 > 0 &&
                DecodeDecompressPtr(w1, &d1, &n1) && d1 == rt && n1 == rt) {
                // Either `mov x0, xR` then epilogue, or already rt == 0 then epilogue.
                const bool moved_to_x0 = DecodeMovRegX(w2, &d2, &m2) && d2 == 0 && m2 == rt;
                const uint64_t epi_va = moved_to_x0 ? (p + 12) : (p + 8);
                if (epi_va + 12 <= sym_is_pad.addr + sym_is_pad.size &&
                    view.ReadU32(epi_va + 8, &w5) && w5 == kInsnRet) {
                    env.is_pad_offset = imm9;
                    break;
                }
            }
        }
    }

    if (env.is_pad_offset == 0) {
        SymbolInfo sym_cd {};
        if (LookupSym(syms, "FolderHelper.supportCornerDrag", &sym_cd)) {
            for (uint64_t p = sym_cd.addr; p + 12 <= sym_cd.addr + sym_cd.size; p += 4) {
                uint32_t w0 = 0, w1 = 0, w2 = 0;
                if (!view.ReadU32(p, &w0) || !view.ReadU32(p + 4, &w1) || !view.ReadU32(p + 8, &w2)) {
                    break;
                }
                uint32_t rt = 0, rn = 0, d1 = 0, n1 = 0, d2 = 0, n2 = 0;
                int32_t imm9 = 0;
                if (DecodeLdurW(w0, &rt, &rn, &imm9) && imm9 > 0 &&
                    DecodeDecompressPtr(w1, &d1, &n1) && d1 == rt && n1 == rt &&
                    DecodeEorBoolNeg(w2, env.bool_bit, &d2, &n2) && n2 == rt) {
                    env.is_pad_offset = imm9;
                    break;
                }
            }
        }
    }

    env.valid = (env.true_off != 0 && env.false_off != 0 && (env.true_off ^ env.false_off) == flip_mask);
    return env;
}

// ---- Feature 1: Disable partial wallpaper zoom ----
void PlanWallpaperZoom(
    const SegView& view,
    const SymbolMap& syms,
    const DartEnv& env,
    TweakPlan* out) {
    out->wallpaper_zoom.requested = true;
    int added = 0;
    int callers_scene = 0;
    int callers_utils = 0;
    int blur_scale_patches = 0;
    bool patched_switch = false;

    // 1a. DeviceLevelUtils.useWallpaperAnim -> return Dart false (add x0, x22, #false_off; ret)
    SymbolInfo sym_use {};
    if (LookupSym(syms, "DeviceLevelUtils.useWallpaperAnim", &sym_use) && sym_use.size >= 24) {
        uint32_t w0 = 0, w1 = 0;
        if (view.ReadU32(sym_use.addr, &w0) && view.ReadU32(sym_use.addr + 4, &w1) &&
            w0 == kInsnDartPrologue0 && w1 == kInsnDartPrologue1 &&
            !HasInternalBranchIntoRange(view, sym_use.addr, sym_use.size, sym_use.addr + 4, sym_use.addr + 8)) {
            if (AddCodePatchUnique(&out->code_patches, CodePatch{
                    sym_use.addr, w0, EncodeDartBool(env, 0, false),
                    TweakFeature::kWallpaperZoom, "wallpaper_zoom:useWallpaperAnim_0"}) &&
                AddCodePatchUnique(&out->code_patches, CodePatch{
                    sym_use.addr + 4, w1, kInsnRet,
                    TweakFeature::kWallpaperZoom, "wallpaper_zoom:useWallpaperAnim_ret"})) {
                patched_switch = true;
                added += 2;
            }
        }
    }

    // 1b & 1c. NOP safe `bl` call sites to WallpaperSceneAnimator._sendCommand and WallpaperUtils.sendWallpaperCommand.
    SymbolInfo sym_scene {}, sym_utils {};
    const bool has_scene = LookupSym(syms, "WallpaperSceneAnimator._sendCommand", &sym_scene) && sym_scene.size >= 8;
    const bool has_utils = LookupSym(syms, "WallpaperUtils.sendWallpaperCommand", &sym_utils) && sym_utils.size >= 8;

    if (has_scene || has_utils) {
        auto scan_range = [&](uint64_t start_va, uint64_t end_va) {
            const uint64_t aligned_start = (start_va + 3u) & ~3ull;
            for (uint64_t va = aligned_start; va + 4 <= end_va; va += 4) {
                uint32_t w = 0;
                if (!view.ReadU32(va, &w)) break;
                uint64_t tgt = 0;
                if (!DecodeBranchBL(va, w, &tgt)) continue;
                if (has_scene && tgt == sym_scene.addr) {
                    if (IsReturnValueX0UnusedAfterBl(view, va)) {
                        if (AddCodePatchUnique(&out->code_patches, CodePatch{
                                va, w, kInsnNop,
                                TweakFeature::kWallpaperZoom, "wallpaper_zoom:scene_sendCommand"})) {
                            ++callers_scene;
                            ++added;
                        }
                    }
                } else if (has_utils && tgt == sym_utils.addr) {
                    if (IsReturnValueX0UnusedAfterBl(view, va)) {
                        if (AddCodePatchUnique(&out->code_patches, CodePatch{
                                va, w, kInsnNop,
                                TweakFeature::kWallpaperZoom, "wallpaper_zoom:utils_sendCommand"})) {
                            ++callers_utils;
                            ++added;
                        }
                    }
                }
            }
        };

        if (!view.segs.empty()) {
            for (const auto& s : view.segs) {
                if (s.readable && s.executable && s.filesz >= 4) {
                    scan_range(s.vaddr, s.vaddr + s.filesz);
                }
            }
        } else {
            scan_range(0, view.max_size);
        }
    }

    // 1d. LauncherBlurGetxController.blurScaleRatio= -> clamp incoming scale delta to 0.0
    //     by replacing reload(s) of the spilled `d0` parameter (`ldur dT, [x29, #slot]`) with `fmov dT, xzr`.
    SymbolInfo sym_blur_scale {};
    if (LookupSym(syms, "LauncherBlurGetxController.blurScaleRatio=", &sym_blur_scale) &&
        sym_blur_scale.size >= 8 && sym_blur_scale.size <= 0x180) {
        int spill_hits = 0;
        uint64_t spill_va = 0;
        int32_t spill_imm9 = 0;
        const uint64_t fn_end = sym_blur_scale.addr + sym_blur_scale.size;
        for (uint64_t p = sym_blur_scale.addr; p + 4 <= fn_end; p += 4) {
            uint32_t w = 0;
            if (!view.ReadU32(p, &w)) break;
            uint32_t dt = 0, rn = 0;
            int32_t imm9 = 0;
            if (DecodeSturD(w, &dt, &rn, &imm9) && dt == 0u && rn == 29u) {
                ++spill_hits;
                spill_va = p;
                spill_imm9 = imm9;
            }
        }
        if (spill_hits == 1 && spill_va <= sym_blur_scale.addr + 0x20) {
            for (uint64_t p = spill_va + 4; p + 4 <= fn_end; p += 4) {
                uint32_t w = 0;
                if (!view.ReadU32(p, &w)) break;
                uint32_t dt = 0, rn = 0;
                int32_t imm9 = 0;
                if (DecodeLdurD(w, &dt, &rn, &imm9) && rn == 29u && imm9 == spill_imm9) {
                    if (AddCodePatchUnique(&out->code_patches, CodePatch{
                            p, w, EncodeFmovDZero(dt),
                            TweakFeature::kWallpaperZoom, "wallpaper_zoom:blurScaleRatio_zero"})) {
                        ++blur_scale_patches;
                        ++added;
                    }
                }
            }
        }
    }

    out->wallpaper_zoom.patch_count = added;
    out->wallpaper_zoom.ok = patched_switch || callers_scene > 0 || callers_utils > 0 || blur_scale_patches > 0;
    std::ostringstream oss;
    oss << "useWallpaperAnim=" << (patched_switch ? 1 : 0)
        << ",scene_callers=" << callers_scene
        << ",utils_callers=" << callers_utils
        << ",blurScale=" << blur_scale_patches;
    out->wallpaper_zoom.detail = oss.str();
}

// ---- Feature 2: Shortcut menu Share App ----
void PlanShareMenu(
    const SegView& view,
    const SymbolMap& syms,
    const DartEnv& env,
    TweakPlan* out) {
    out->share_menu.requested = true;

    SymbolInfo sym_valid {}, sym_click {}, sym_pref {};
    if (!LookupSym(syms, "ValidShareAppShortcutMenu.isValid", &sym_valid) ||
        !LookupSym(syms, "ValidShareAppShortcutMenu.onItemClick", &sym_click) ||
        !LookupSym(syms, "PreferenceUtils.getBoolean", &sym_pref)) {
        out->share_menu.detail = "missing_symbols";
        return;
    }

    // 2a. Find the LAST `add x0, x22, #false_off` (or `#true_off`) immediately followed by `b <async_ret>` in isValid.
    const uint32_t dart_false_x0 = EncodeDartBool(env, 0, false);
    const uint32_t dart_true_x0 = EncodeDartBool(env, 0, true);
    uint64_t valid_patch_va = 0;
    uint32_t valid_orig = 0;
    for (uint64_t p = sym_valid.addr; p + 8 <= sym_valid.addr + sym_valid.size; p += 4) {
        uint32_t w0 = 0, w1 = 0;
        if (!view.ReadU32(p, &w0) || !view.ReadU32(p + 4, &w1)) break;
        if ((w0 == dart_false_x0 || w0 == dart_true_x0) && ((w1 >> 26) == 0x5u)) {
            valid_patch_va = p;
            valid_orig = w0;
        }
    }
    if (valid_patch_va == 0) {
        out->share_menu.detail = "isValid_return_not_found";
        return;
    }

    // 2b. Find all `tbnz w?, #bool_bit, target` gates in onItemClick; require >= 2 and verify
    // `bl PreferenceUtils.getBoolean` within [gate1 + 4, gate1 + 0x24].
    std::vector<uint64_t> click_gates;
    for (uint64_t p = sym_click.addr; p + 4 <= sym_click.addr + sym_click.size; p += 4) {
        uint32_t w = 0;
        if (!view.ReadU32(p, &w)) break;
        bool is_tbnz = false;
        uint32_t reg = 0, bit = 0;
        uint64_t tgt = 0;
        if (IsTbzOrTbnz(w, &is_tbnz, &reg, &bit, p, &tgt) && is_tbnz && bit == env.bool_bit) {
            click_gates.push_back(p);
        }
    }
    if (click_gates.size() < 2) {
        out->share_menu.detail = "onItemClick_gates_lt_2";
        return;
    }
    const uint64_t gate0 = click_gates[0];
    const uint64_t gate1 = click_gates[1];
    bool found_get_bool = false;
    for (uint64_t q = gate1 + 4; q + 4 <= sym_click.addr + sym_click.size && q <= gate1 + 0x24; q += 4) {
        uint32_t qw = 0;
        uint64_t tgt = 0;
        if (view.ReadU32(q, &qw) && DecodeBranchBL(q, qw, &tgt) && tgt == sym_pref.addr) {
            found_get_bool = true;
            break;
        }
    }
    if (!found_get_bool) {
        out->share_menu.detail = "onItemClick_getBoolean_not_found";
        return;
    }
    if (HasInternalBranchIntoRange(view, sym_click.addr, sym_click.size, gate0, gate0 + 4)) {
        out->share_menu.detail = "onItemClick_gate0_branch_target";
        return;
    }
    uint32_t gate0_orig = 0, gate0_branch = 0;
    if (!view.ReadU32(gate0, &gate0_orig) ||
        !EncodeUnconditionalBranch(gate0, gate1 + 4, &gate0_branch)) {
        out->share_menu.detail = "onItemClick_branch_encode_failed";
        return;
    }

    // 2c. Locate async continuation right after onItemClick (scanning up to +16B for Dart prologue).
    uint64_t cont_va = 0;
    const uint64_t click_end = sym_click.addr + sym_click.size;
    for (uint64_t probe = click_end; probe <= click_end + 16; probe += 4) {
        uint32_t pw = 0;
        if (view.ReadU32(probe, &pw) && pw == kInsnDartPrologue0) {
            cont_va = probe;
            break;
        }
    }
    if (cont_va == 0) {
        out->share_menu.detail = "continuation_prologue_not_found";
        return;
    }
    uint64_t disc_gate_va = 0;
    uint32_t disc_gate_orig = 0;
    for (uint64_t p = cont_va; p + 4 <= cont_va + 0x100; p += 4) {
        uint32_t w = 0;
        if (!view.ReadU32(p, &w)) break;
        bool is_tbnz = false;
        uint32_t reg = 0, bit = 0;
        uint64_t tgt = 0;
        if (IsTbzOrTbnz(w, &is_tbnz, &reg, &bit, p, &tgt) && is_tbnz && bit == env.bool_bit &&
            tgt > p && tgt <= cont_va + 0x100) {
            disc_gate_va = p;
            disc_gate_orig = w;
            break;
        }
    }
    if (disc_gate_va == 0) {
        out->share_menu.detail = "disclaimer_gate_not_found";
        return;
    }

    // Optional cross-check: if shareApk symbol exists, confirm continuation calls it before disclaimer branch.
    SymbolInfo sym_share_apk {};
    if (LookupSym(syms, "ValidShareAppShortcutMenu.shareApk", &sym_share_apk)) {
        bool calls_share_apk = false;
        for (uint64_t p = disc_gate_va + 4; p + 4 <= cont_va + 0x100; p += 4) {
            uint32_t w = 0;
            uint64_t tgt = 0;
            if (view.ReadU32(p, &w) && DecodeBranchBL(p, w, &tgt) && tgt == sym_share_apk.addr) {
                calls_share_apk = true;
                break;
            }
        }
        if (!calls_share_apk) {
            out->share_menu.detail = "continuation_missing_shareApk_call";
            return;
        }
    }

    // 2d. Locate unique `"android.intent.action.SEND"` (26 bytes) in readable non-exec `.rodata`.
    constexpr size_t kActionLen = sizeof(kOriginalSendAction) - 1;
    std::vector<uint64_t> action_hits;
    auto scan_rodata = [&](uint64_t start_va, uint64_t end_va) {
        if (end_va <= start_va || end_va - start_va < kActionLen || end_va > view.max_size) return;
        const uint8_t* ptr = view.base + start_va;
        const size_t span = static_cast<size_t>(end_va - start_va);
        size_t pos = 0;
        while (pos + kActionLen <= span) {
            const void* found = std::memchr(ptr + pos, kOriginalSendAction[0], span - pos - kActionLen + 1);
            if (!found) break;
            const size_t off = static_cast<size_t>(static_cast<const uint8_t*>(found) - ptr);
            if (std::memcmp(ptr + off, kOriginalSendAction, kActionLen) == 0) {
                action_hits.push_back(start_va + off);
            }
            pos = off + 1;
        }
    };

    if (!view.segs.empty()) {
        for (const auto& s : view.segs) {
            if (s.readable && !s.executable && !s.writable && s.filesz >= kActionLen) {
                scan_rodata(s.vaddr, s.vaddr + s.filesz);
            }
        }
    } else {
        scan_rodata(0, view.max_size);
    }

    if (action_hits.size() != 1) {
        std::ostringstream oss;
        oss << "send_action_hits=" << action_hits.size();
        out->share_menu.detail = oss.str();
        return;
    }

    // Commit all 4 patches atomically into the plan (all-or-nothing for ShareMenu!).
    int added = 0;
    if (valid_orig != dart_true_x0) {
        if (!AddCodePatchUnique(&out->code_patches, CodePatch{
                valid_patch_va, valid_orig, dart_true_x0,
                TweakFeature::kShareMenu, "share_menu:isValid_true"})) {
            out->share_menu.detail = "conflict_isValid";
            return;
        }
        ++added;
    }
    if (!AddCodePatchUnique(&out->code_patches, CodePatch{
            gate0, gate0_orig, gate0_branch,
            TweakFeature::kShareMenu, "share_menu:onItemClick_skip_gates"})) {
        out->share_menu.detail = "conflict_onItemClick";
        return;
    }
    ++added;
    if (!AddCodePatchUnique(&out->code_patches, CodePatch{
            disc_gate_va, disc_gate_orig, kInsnNop,
            TweakFeature::kShareMenu, "share_menu:skip_disclaimer"})) {
        out->share_menu.detail = "conflict_disclaimer";
        return;
    }
    ++added;

    out->rodata_patches.push_back(RodataPatch{
        action_hits[0],
        std::string(kOriginalSendAction, kActionLen),
        std::string(kBridgeShareAction, kActionLen),
        TweakFeature::kShareMenu,
        "share_menu:bridge_action_string",
    });
    ++added;

    out->share_menu.patch_count = added;
    out->share_menu.ok = true;
    out->share_menu.detail = "ok(isValid+click+disclaimer+action)";
}

// Helper for Feature 3: detects if BOTH arms of an `isPad` branch are pure FP/double constant
// loads with no calls, no integer `movz`, and no Dart boolean materializations (e.g. Pad modal width).
bool IsPureFpConstantGate(const SegView& view, const DartEnv& env, uint64_t branch_va, uint64_t target_va, uint64_t fn_end) {
    auto arm_is_pure_fp_load = [&](uint64_t start_va, uint64_t stop_va, uint64_t* merge_va_out) -> bool {
        bool has_fp_load = false;
        int insn_count = 0;
        for (uint64_t p = start_va; p + 4 <= stop_va && insn_count < 8; p += 4, ++insn_count) {
            uint32_t w = 0;
            if (!view.ReadU32(p, &w)) break;
            if (w == kInsnRet) {
                break;
            }
            // Unconditional `b <merge>` ends the short arm and reveals the merge point.
            if ((w & 0xfc000000u) == 0x14000000u) {
                uint64_t merge_tgt = 0;
                if (merge_va_out && DecodeAnyPcRelBranch(p, w, &merge_tgt)) {
                    *merge_va_out = merge_tgt;
                }
                break;
            }
            // Any BL/BLR, movz, or Dart bool add x?, x22, #imm -> NOT a pure FP constant arm.
            if ((w & 0xfc000000u) == 0x94000000u || (w & 0xfffffc1fu) == 0xd63f0000u) return false;
            if ((w & 0x7fe00000u) == 0x52800000u) return false;
            if ((w & 0xff8003e0u) == (0x91000000u | (env.null_reg << 5))) return false;
            // LDR dT, [xN, #uimm] (0xfd400000) or LDUR dT (0xfc400000) or FMOV (0x1e601000)
            if ((w & 0xffc00000u) == 0xfd400000u ||
                (w & 0xffe00c00u) == 0xfc400000u ||
                (w & 0xffe01c00u) == 0x1e601000u) {
                has_fp_load = true;
            }
        }
        return has_fp_load;
    };

    const uint64_t fall_stop = (target_va > branch_va + 4 && target_va < fn_end) ? target_va : fn_end;
    uint64_t merge_va = 0;
    if (!arm_is_pure_fp_load(branch_va + 4, fall_stop, &merge_va)) {
        return false;
    }
    const uint64_t target_stop = (merge_va > target_va && merge_va <= fn_end) ? merge_va : fn_end;
    return arm_is_pure_fp_load(target_va, target_stop, nullptr);
}

// ---- Feature 3: Force BigFolder 7-layout system on Pad ----
void PlanPadBigFolder(
    const SegView& view,
    const SymbolMap& syms,
    const DartEnv& env,
    TweakPlan* out) {
    out->pad_big_folder.requested = true;
    if (env.is_pad_offset <= 0) {
        out->pad_big_folder.detail = "isPad_offset_not_found";
        return;
    }

    // Curated folder layout & geometry functions where Pad falls back to restricted layouts / hardcoded 2x2.
    static constexpr const char* kPadBigFolderFunctions[] = {
        "FolderHelper.supportCornerDrag",
        "FolderSheetGetXController.onInit",
        "_FolderSheetState._buildPreviewAndSelector",
        "FolderSheetGetXController._scrollToSelectedFolderType",
        "FolderIconConvertSizeUtil.getFolderSpanXFromType",
        "FolderIconConvertSizeUtil.getFolderSpanYFromType",
        "BigFolderCommonStrategy.calItemSize",
        "FolderLayoutStrategy.calItemSize",
        "GridController.launcherBigFolderIconWidth",
        "GridController.launcherBigFolderIconHeight",
        "GridController.launcherBigFolderIconHeightWithTopPadding",
    };

    int patched_fns = 0;
    int total_patches = 0;
    bool support_corner_ok = false;
    bool sheet_init_ok = false;

    for (const char* fn_name : kPadBigFolderFunctions) {
        SymbolInfo sym {};
        if (!LookupSym(syms, fn_name, &sym) || sym.size < 12) continue;

        // Forward taint tracking of `isPad` (registers + [x29, #simm9] frame spill slots).
        // State: 0 = untainted, +1 = tainted with isPad (positive), -1 = tainted with !isPad (negated).
        std::array<int8_t, 32> reg_taint {};
        std::unordered_map<int32_t, int8_t> slot_taint;
        int fn_patches = 0;
        const uint64_t fn_end = sym.addr + sym.size;

        for (uint64_t p = sym.addr; p + 4 <= fn_end; p += 4) {
            uint32_t w = 0;
            if (!view.ReadU32(p, &w)) break;

            uint32_t rt = 0, rn = 0, rd = 0, rm = 0;
            int32_t imm9 = 0;

            // 1. Source: ldur wT, [xN, #is_pad_offset]
            if (DecodeLdurW(w, &rt, &rn, &imm9)) {
                if (imm9 == env.is_pad_offset) {
                    reg_taint[rt] = +1;
                } else {
                    reg_taint[rt] = 0;
                }
                continue;
            }

            // 2. Pointer decompression: add xD, xN, x28, lsl #32
            if (DecodeDecompressPtr(w, &rd, &rn)) {
                reg_taint[rd] = reg_taint[rn];
                continue;
            }

            // 3. Register move: mov xD, xM
            if (DecodeMovRegX(w, &rd, &rm)) {
                reg_taint[rd] = reg_taint[rm];
                continue;
            }

            // 4. Stack spill / reload via frame pointer x29
            if (DecodeSturX(w, &rt, &rn, &imm9)) {
                if (rn == 29u) {
                    if (reg_taint[rt] != 0) {
                        slot_taint[imm9] = reg_taint[rt];
                    } else {
                        slot_taint.erase(imm9);
                    }
                }
                continue;
            }
            if (DecodeLdurX(w, &rt, &rn, &imm9)) {
                if (rn == 29u) {
                    auto it = slot_taint.find(imm9);
                    reg_taint[rt] = (it != slot_taint.end()) ? it->second : 0;
                } else {
                    reg_taint[rt] = 0;
                }
                continue;
            }

            // 5. Boolean negation sink: eor xD, xN, #(1 << bool_bit) on positive isPad -> pin to Dart `true` (!isPad == true).
            if (DecodeEorBoolNeg(w, env.bool_bit, &rd, &rn)) {
                if (reg_taint[rn] == +1) {
                    const uint32_t repl = EncodeDartBool(env, rd, true);
                    if (AddCodePatchUnique(&out->code_patches, CodePatch{
                            p, w, repl,
                            TweakFeature::kPadBigFolder, "pad_big_folder:not_isPad_true"})) {
                        ++fn_patches;
                    }
                    // Result is now pinned to true; do not also patch a subsequent branch on this negated register.
                    reg_taint[rd] = 0;
                } else {
                    reg_taint[rd] = 0;
                }
                continue;
            }

            // 6. Branch gate sink: tbz / tbnz wR, #bool_bit, target on positive `isPad`!
            //    Force `isPad == false` (Dart false has bool_bit == 1):
            //    - tbnz (branch when bit==1, i.e., !isPad) -> unconditional `b target`
            //    - tbz  (branch when bit==0, i.e., isPad)  -> `nop`
            bool is_tbnz = false;
            uint32_t reg = 0, bit = 0;
            uint64_t tgt = 0;
            if (IsTbzOrTbnz(w, &is_tbnz, &reg, &bit, p, &tgt)) {
                if (bit == env.bool_bit && reg_taint[reg] == +1) {
                    if (!IsPureFpConstantGate(view, env, p, tgt, fn_end)) {
                        uint32_t repl = 0;
                        bool can_patch = false;
                        if (is_tbnz) {
                            can_patch = EncodeUnconditionalBranch(p, tgt, &repl);
                        } else {
                            repl = kInsnNop;
                            can_patch = true;
                        }
                        if (can_patch && AddCodePatchUnique(&out->code_patches, CodePatch{
                                p, w, repl,
                                TweakFeature::kPadBigFolder, "pad_big_folder:force_phone_branch"})) {
                            ++fn_patches;
                        }
                    }
                }
                continue;
            }

            // 7. Function call clobbers caller-saved registers x0..x18 (stack slots remain valid!).
            if ((w & 0xfc000000u) == 0x94000000u || (w & 0xfffffc1fu) == 0xd63f0000u) {
                for (int r = 0; r <= 18; ++r) reg_taint[r] = 0;
                continue;
            }

            // 8. Broad invalidation of general-purpose destination registers written by any
            //    other AArch64 data-processing or load instruction so stale taint never leaks.
            const uint32_t op0 = (w >> 25) & 0xfu;
            const uint32_t d = w & 0x1fu;
            if ((op0 & 0x5u) == 0x4u) {
                // Loads & stores: clear destination(s) on load instructions (excluding stores/FP).
                const bool is_simd_fp = ((w >> 26) & 1u) != 0;
                if (!is_simd_fp) {
                    if ((w & 0x3a400000u) == 0x28400000u) {
                        // ldp / ldpsw
                        const uint32_t rt2 = (w >> 10) & 0x1fu;
                        if (d < 31u) reg_taint[d] = 0;
                        if (rt2 < 31u) reg_taint[rt2] = 0;
                    } else if ((w & 0x3b000000u) == 0x18000000u ||  // ldr (literal)
                               ((w & 0x3a000000u) == 0x38000000u && ((w >> 22) & 0x3u) != 0u)) {
                        // ldr / ldur / ldrb / ldrh / ldrsw (opc != 00 -> load, not store)
                        if (d < 31u) reg_taint[d] = 0;
                    }
                }
            } else if ((op0 & 0xeu) == 0x8u || (op0 & 0x7u) == 0x5u) {
                // Data processing immediate (100x) and data processing register (x101):
                // includes add/sub (imm/reg), logical (imm/reg), movz/movn/movk, adr/adrp,
                // bitfield (ubfm/sbfm/bfm), csel/csinc/csinv/csneg, madd/msub, etc.
                // Exclude pure flag-setting compares (`Rd == 31` -> xzr/wzr).
                if (d < 31u) {
                    reg_taint[d] = 0;
                }
            }
        }

        if (fn_patches > 0) {
            ++patched_fns;
            total_patches += fn_patches;
            if (std::strcmp(fn_name, "FolderHelper.supportCornerDrag") == 0) support_corner_ok = true;
            if (std::strcmp(fn_name, "FolderSheetGetXController.onInit") == 0) sheet_init_ok = true;
        }
    }

    out->pad_big_folder.patch_count = total_patches;
    out->pad_big_folder.ok = (total_patches > 0 && support_corner_ok && sheet_init_ok);
    std::ostringstream oss;
    oss << "isPad_off=0x" << std::hex << env.is_pad_offset << std::dec
        << ",fns=" << patched_fns << "/11,patches=" << total_patches;
    out->pad_big_folder.detail = oss.str();
}

// ---- Feature 4: Disable folder bottom-right corner drag resize ----
void PlanNoFolderCornerDrag(
    const SegView& view,
    const SymbolMap& syms,
    const DartEnv& env,
    TweakPlan* out) {
    out->no_corner_drag.requested = true;

    SymbolInfo sym_wf {}, sym_cd {};
    if (!LookupSym(syms, "WidgetFactory.buildWidget", &sym_wf) ||
        !LookupSym(syms, "FolderHelper.supportCornerDrag", &sym_cd)) {
        out->no_corner_drag.detail = "missing_symbols";
        return;
    }

    const uint64_t wf_end = sym_wf.addr + sym_wf.size;
    std::vector<uint64_t> hits;
    std::vector<uint32_t> origs;

    // Primary anchor: `bl FolderHelper.supportCornerDrag` -> `tbz w0, #bool_bit, <wrap_check>` ->
    // `ldur xR, [x29, #simm9]` + `tbnz wR, #bool_bit, <corner_wrap_target>`.
    for (uint64_t p = sym_wf.addr; p + 12 <= wf_end; p += 4) {
        uint32_t w = 0;
        uint64_t bl_tgt = 0;
        if (!view.ReadU32(p, &w) || !DecodeBranchBL(p, w, &bl_tgt) || bl_tgt != sym_cd.addr) {
            continue;
        }
        uint32_t w_next = 0;
        bool is_tbnz = false;
        uint32_t reg = 0, bit = 0;
        uint64_t wrap_check_va = 0;
        if (!view.ReadU32(p + 4, &w_next) ||
            !IsTbzOrTbnz(w_next, &is_tbnz, &reg, &bit, p + 4, &wrap_check_va) ||
            is_tbnz || reg != 0u || bit != env.bool_bit ||
            wrap_check_va <= p + 4 || wrap_check_va + 8 > wf_end) {
            continue;
        }
        for (uint64_t q = wrap_check_va; q + 8 <= wf_end && q <= wrap_check_va + 16; q += 4) {
            uint32_t wl = 0, wt = 0;
            uint32_t lrt = 0, lrn = 0;
            int32_t limm9 = 0;
            bool t_is_tbnz = false;
            uint32_t treg = 0, tbit = 0;
            uint64_t corner_tgt = 0;
            if (view.ReadU32(q, &wl) && view.ReadU32(q + 4, &wt) &&
                DecodeLdurX(wl, &lrt, &lrn, &limm9) && lrn == 29u &&
                IsTbzOrTbnz(wt, &t_is_tbnz, &treg, &tbit, q + 4, &corner_tgt) &&
                t_is_tbnz && treg == lrt && tbit == env.bool_bit &&
                corner_tgt > q + 4 && corner_tgt < wf_end) {
                hits.push_back(q + 4);
                origs.push_back(wt);
                break;
            }
        }
    }

    if (hits.size() != 1) {
        std::ostringstream oss;
        oss << "corner_wrap_gate_hits=" << hits.size();
        out->no_corner_drag.detail = oss.str();
        return;
    }

    if (AddCodePatchUnique(&out->code_patches, CodePatch{
            hits[0], origs[0], kInsnNop,
            TweakFeature::kNoCornerDrag, "no_corner_drag:skip_wrapper"})) {
        out->no_corner_drag.patch_count = 1;
        out->no_corner_drag.ok = true;
        out->no_corner_drag.detail = "ok(WidgetFactory.buildWidget)";
    }
}

// ---- Feature 5: Custom folder columns per row (1..16) ----
void PlanFolderColumns(
    const SegView& view,
    const SymbolMap& syms,
    int32_t cols,
    TweakPlan* out) {
    out->folder_columns.requested = true;
    const int32_t clamped = std::clamp(cols, 1, 16);

    SymbolInfo sym_init {};
    if (!LookupSym(syms, "GridController.init", &sym_init) || sym_init.size < 16) {
        out->folder_columns.detail = "missing_GridController.init";
        return;
    }

    // 5a. Locate unique `movz xD, #smi` (even immediate in [2..32]) followed within 1..5 insns
    //     by `str xD, [xB, #uimm12*8]` (unsigned 64-bit store of folderColumnCount static field).
    const uint64_t init_end = sym_init.addr + sym_init.size;
    struct ColWriteSite {
        uint64_t mov_va = 0;
        uint32_t mov_orig = 0;
        uint32_t rd = 0;
        uint64_t str_va = 0;
    };
    std::vector<ColWriteSite> writes;

    for (uint64_t p = sym_init.addr; p + 8 <= init_end; p += 4) {
        uint32_t w = 0;
        if (!view.ReadU32(p, &w)) break;
        // movz xD, #imm16 (shift 0): (w & 0xffe00000) == 0xd2800000
        if ((w & 0xffe00000u) != 0xd2800000u) continue;
        const uint32_t imm16 = (w >> 5) & 0xffffu;
        const uint32_t rd = w & 0x1fu;
        // Must be a Dart SMI representing 1..16 columns (even value in 2..32).
        if ((imm16 & 1u) != 0 || imm16 < 2u || imm16 > 32u || rd >= 31u) continue;

        for (uint64_t q = p + 4; q + 4 <= init_end && q <= p + 20; q += 4) {
            uint32_t sw = 0;
            if (!view.ReadU32(q, &sw)) break;
            // str xT, [xN, #uimm12*8]: (sw & 0xffc00000) == 0xf9000000
            if ((sw & 0xffc00000u) == 0xf9000000u && (sw & 0x1fu) == rd) {
                writes.push_back(ColWriteSite{p, w, rd, q});
                break;
            }
        }
    }

    if (writes.size() != 1) {
        std::ostringstream oss;
        oss << "col_write_hits=" << writes.size();
        out->folder_columns.detail = oss.str();
        return;
    }

    const ColWriteSite& site = writes[0];
    int added = 0;
    const uint32_t new_mov = 0xd2800000u | (static_cast<uint32_t>(clamped * 2) << 5) | site.rd;
    if (site.mov_orig != new_mov) {
        if (AddCodePatchUnique(&out->code_patches, CodePatch{
                site.mov_va, site.mov_orig, new_mov,
                TweakFeature::kFolderColumns, "folder_columns:movz_smi"})) {
            ++added;
        }
    }

    // 5b. Scan backward up to 28 insns from `str_va` for device gate `b.cond (str_va + 4)`
    //     and redirect it to `mov_va` so all form factors write the custom column count while
    //     keeping Pad initialization intact.
    bool gate_retargeted = false;
    const uint64_t skip_target = site.str_va + 4;
    for (int back = 1; back <= 28; ++back) {
        if (site.str_va < sym_init.addr + static_cast<uint64_t>(back) * 4) break;
        const uint64_t q = site.str_va - static_cast<uint64_t>(back) * 4;
        uint32_t bw = 0;
        if (!view.ReadU32(q, &bw)) break;
        if ((bw & 0xff000010u) != 0x54000000u) continue;
        int32_t imm19 = static_cast<int32_t>((bw >> 5) & 0x7ffffu);
        if (imm19 & 0x40000) imm19 -= 0x80000;
        const uint64_t tgt = static_cast<uint64_t>(static_cast<int64_t>(q) + (static_cast<int64_t>(imm19) << 2));
        if (tgt == skip_target && site.mov_va > q) {
            const int64_t diff = static_cast<int64_t>(site.mov_va) - static_cast<int64_t>(q);
            const int64_t new_imm19 = diff >> 2;
            if ((diff & 3) == 0 && new_imm19 >= -(1 << 18) && new_imm19 < (1 << 18)) {
                const uint32_t new_bcond =
                    (bw & 0xff00001fu) | ((static_cast<uint32_t>(new_imm19) & 0x7ffffu) << 5);
                if (bw != new_bcond && AddCodePatchUnique(&out->code_patches, CodePatch{
                        q, bw, new_bcond,
                        TweakFeature::kFolderColumns, "folder_columns:redirect_device_gate"})) {
                    ++added;
                    gate_retargeted = true;
                }
            }
            break;
        }
    }

    // 5c. Optional square-icon fix in FolderIconGetxController.folderIconSize when cols != 4:
    //     find the two `bl <same_helper>; ldur d0, [x0, #off]` pairs and align height's offset to width's.
    bool square_fixed = false;
    if (clamped != 4) {
        SymbolInfo sym_icon_sz {};
        if (LookupSym(syms, "FolderIconGetxController.folderIconSize", &sym_icon_sz) && sym_icon_sz.size >= 32) {
            struct BasePair {
                uint64_t bl_target = 0;
                uint64_t ldur_va = 0;
                uint32_t ldur_orig = 0;
                int32_t imm9 = 0;
            };
            std::vector<BasePair> pairs;
            const uint64_t sz_end = sym_icon_sz.addr + sym_icon_sz.size;
            for (uint64_t p = sym_icon_sz.addr; p + 8 <= sz_end; p += 4) {
                uint32_t w0 = 0, w1 = 0;
                uint64_t bl_tgt = 0;
                uint32_t dt = 0, rn = 0;
                int32_t imm9 = 0;
                if (view.ReadU32(p, &w0) && view.ReadU32(p + 4, &w1) &&
                    DecodeBranchBL(p, w0, &bl_tgt) &&
                    DecodeLdurD(w1, &dt, &rn, &imm9) && dt == 0u && rn == 0u && imm9 > 0) {
                    pairs.push_back(BasePair{bl_tgt, p + 4, w1, imm9});
                }
            }
            if (pairs.size() == 2 &&
                pairs[0].bl_target == pairs[1].bl_target &&
                pairs[0].imm9 != pairs[1].imm9 &&
                pairs[0].imm9 >= 0 && pairs[0].imm9 < 256) {
                const uint32_t new_ldur =
                    (pairs[1].ldur_orig & 0xffe00fffu) |
                    ((static_cast<uint32_t>(pairs[0].imm9) & 0x1ffu) << 12);
                if (AddCodePatchUnique(&out->code_patches, CodePatch{
                        pairs[1].ldur_va, pairs[1].ldur_orig, new_ldur,
                        TweakFeature::kFolderColumns, "folder_columns:square_icon_fix"})) {
                    ++added;
                    square_fixed = true;
                }
            }
        }
    }

    out->folder_columns.patch_count = added;
    // Note: when cols == 4 on Pad, mov_orig is already `mov x0, #8`, so even if only the device
    // gate was retargeted (or already matching), the site was verified successfully.
    out->folder_columns.ok = true;
    std::ostringstream oss;
    oss << "cols=" << clamped
        << ",gate=" << (gate_retargeted ? 1 : 0)
        << ",square_fix=" << (square_fixed ? 1 : 0);
    out->folder_columns.detail = oss.str();
}

}  // namespace

const std::unordered_set<std::string>& RequiredTweakSymbols() {
    static const std::unordered_set<std::string> kSyms = {
        // Environment probe
        "_isPadDevice",
        // 1. Wallpaper zoom
        "DeviceLevelUtils.useWallpaperAnim",
        "WallpaperSceneAnimator._sendCommand",
        "WallpaperUtils.sendWallpaperCommand",
        "LauncherBlurGetxController.blurScaleRatio=",
        // 2. Share menu
        "ValidShareAppShortcutMenu.isValid",
        "ValidShareAppShortcutMenu.onItemClick",
        "ValidShareAppShortcutMenu.shareApk",
        "PreferenceUtils.getBoolean",
        // 3. Force Pad BigFolder 7 layouts
        "FolderHelper.supportCornerDrag",
        "FolderSheetGetXController.onInit",
        "_FolderSheetState._buildPreviewAndSelector",
        "FolderSheetGetXController._scrollToSelectedFolderType",
        "FolderIconConvertSizeUtil.getFolderSpanXFromType",
        "FolderIconConvertSizeUtil.getFolderSpanYFromType",
        "BigFolderCommonStrategy.calItemSize",
        "FolderLayoutStrategy.calItemSize",
        "GridController.launcherBigFolderIconWidth",
        "GridController.launcherBigFolderIconHeight",
        "GridController.launcherBigFolderIconHeightWithTopPadding",
        // 4. Disable folder corner drag resize
        "WidgetFactory.buildWidget",
        // 5. Custom folder columns
        "GridController.init",
        "FolderIconGetxController.folderIconSize",
    };
    return kSyms;
}

bool BuildTweakPlan(
    const uint8_t* elf_base,
    size_t elf_mapped_size,
    const std::vector<ElfSegment>& segments,
    const SymbolMap& syms,
    const BigFolderConfig& cfg,
    TweakPlan* out) {
    if (!elf_base || !out) return false;
    *out = TweakPlan{};
    if (!cfg.enabled) {
        return true;
    }

    SegView view {};
    view.base = elf_base;
    view.max_size = elf_mapped_size;
    if (!segments.empty()) {
        view.segs = segments;
    } else {
        ParseElfLoadSegments(elf_base, elf_mapped_size, &view.segs);
    }

    out->env = ProbeDartEnv(view, syms);
    if (!out->env.valid) {
        return false;
    }

    if (cfg.disable_wallpaper_zoom) {
        PlanWallpaperZoom(view, syms, out->env, out);
    }
    if (cfg.enable_share_menu) {
        PlanShareMenu(view, syms, out->env, out);
    }
    if (cfg.force_pad_big_folder) {
        PlanPadBigFolder(view, syms, out->env, out);
    }
    if (cfg.disable_folder_corner_drag) {
        PlanNoFolderCornerDrag(view, syms, out->env, out);
    }
    if (cfg.enable_folder_columns) {
        PlanFolderColumns(view, syms, cfg.folder_columns, out);
    }

    return true;
}

}  // namespace bigfolder
