#include "libapp_analyzer.h"

#include <algorithm>
#include <cstring>
#include <sstream>

namespace bigfolder {

namespace {

constexpr uint32_t kInsnLdrX30Dispatch = 0xf87e7abeu;  // ldr x30, [x21, x30, lsl #3]
constexpr uint32_t kInsnBlrX30 = 0xd63f03c0u;          // blr x30
constexpr uint32_t kInsnReturnDartFalse = 0x9100c2c0u; // add x0, x22, #0x30

struct CodeView {
    const uint8_t* elf_base = nullptr;
    size_t elf_size = 0;
    uint64_t override_va = 0;
    const uint8_t* override_bytes = nullptr;
    size_t override_size = 0;

    bool ReadU32(uint64_t va, uint32_t* out) const {
        if ((va & 3u) != 0) return false;
        if (override_bytes && va >= override_va &&
            va - override_va + 4 <= override_size) {
            std::memcpy(out, override_bytes + (va - override_va), 4);
            return true;
        }
        if (va + 4 > elf_size) return false;
        std::memcpy(out, elf_base + va, 4);
        return true;
    }
};

bool DecodeDispatchOffset(const CodeView& view, uint64_t ldr_va, int32_t* delta_out) {
    uint32_t prev = 0;
    if (ldr_va < 4 || !view.ReadU32(ldr_va - 4, &prev)) return false;

    // sub x30, xN, #imm12
    if ((prev & 0xffc0001fu) == 0xd100001eu) {
        *delta_out = -static_cast<int32_t>((prev >> 10) & 0xfffu);
        return true;
    }
    // sub x30, xN, #imm12, lsl #12
    if ((prev & 0xffc0001fu) == 0xd140001eu) {
        *delta_out = -static_cast<int32_t>(((prev >> 10) & 0xfffu) << 12);
        return true;
    }
    // add x30, xN, #imm12
    if ((prev & 0xffc0001fu) == 0x9100001eu) {
        *delta_out = static_cast<int32_t>((prev >> 10) & 0xfffu);
        return true;
    }
    // add x30, xN, #imm12, lsl #12
    if ((prev & 0xffc0001fu) == 0x9140001eu) {
        *delta_out = static_cast<int32_t>(((prev >> 10) & 0xfffu) << 12);
        return true;
    }
    // add x30, xN, xM (unshifted register)
    if ((prev & 0xffe0fc1fu) == 0x8b00001eu) {
        const uint32_t rm = (prev >> 16) & 0x1fu;
        uint32_t p2 = 0;
        if (ldr_va < 8 || !view.ReadU32(ldr_va - 8, &p2)) return false;
        // mov xM, #imm16
        if ((p2 & 0xffe0001fu) == (0xd2800000u | rm)) {
            *delta_out = static_cast<int32_t>((p2 >> 5) & 0xffffu);
            return true;
        }
        // movk xM, #hi16, lsl #16 preceded by mov xM, #lo16
        if ((p2 & 0xffe0001fu) == (0xf2a00000u | rm)) {
            uint32_t p3 = 0;
            if (ldr_va >= 12 && view.ReadU32(ldr_va - 12, &p3) &&
                (p3 & 0xffe0001fu) == (0xd2800000u | rm)) {
                uint32_t lo = (p3 >> 5) & 0xffffu;
                uint32_t hi = (p2 >> 5) & 0xffffu;
                *delta_out = static_cast<int32_t>(lo | (hi << 16));
                return true;
            }
        }
    }
    return false;
}

struct DispatchCall {
    uint64_t ldr_va = 0;
    int32_t delta = 0;
};

std::vector<DispatchCall> FindDispatchCalls(
    const CodeView& view,
    uint64_t fn_va,
    uint64_t fn_size) {
    std::vector<DispatchCall> calls;
    for (uint64_t va = fn_va + 4; va + 8 <= fn_va + fn_size; va += 4) {
        uint32_t w = 0, next = 0;
        if (!view.ReadU32(va, &w) || !view.ReadU32(va + 4, &next)) break;
        if (w == kInsnLdrX30Dispatch && next == kInsnBlrX30) {
            int32_t delta = 0;
            if (DecodeDispatchOffset(view, va, &delta)) {
                calls.push_back(DispatchCall{va, delta});
            }
        }
    }
    return calls;
}

bool DecodeBranchTargetBL(uint64_t pc, uint32_t insn, uint64_t* target_out) {
    if ((insn & 0xfc000000u) != 0x94000000u) return false;
    int32_t imm26 = static_cast<int32_t>(insn & 0x03ffffffu);
    if (imm26 & 0x02000000) imm26 -= 0x04000000;
    int64_t tgt = static_cast<int64_t>(pc) + (static_cast<int64_t>(imm26) << 2);
    if (tgt < 0) return false;
    *target_out = static_cast<uint64_t>(tgt);
    return true;
}

bool DecodeBCondTarget(uint64_t pc, uint32_t insn, uint32_t cond_expected, uint64_t* target_out) {
    if ((insn & 0xff00001fu) != (0x54000000u | (cond_expected & 0xfu))) return false;
    int32_t imm19 = static_cast<int32_t>((insn >> 5) & 0x7ffffu);
    if (imm19 & 0x40000) imm19 -= 0x80000;
    int64_t tgt = static_cast<int64_t>(pc) + (static_cast<int64_t>(imm19) << 2);
    if (tgt < 0) return false;
    *target_out = static_cast<uint64_t>(tgt);
    return true;
}

bool IsCmpXImm12(uint32_t insn, uint32_t expected_imm) {
    // Mask out Rn (bits [9:5]); keep opcode [31:22], imm12 [21:10], and Rd=xzr [4:0].
    return (insn & 0xfffffc1fu) == (0xf100001fu | ((expected_imm & 0xfffu) << 10));
}

bool IsCmpW0Imm12(uint32_t insn, uint32_t expected_imm) {
    return insn == EncodeCmpW0Imm12(expected_imm);
}

bool DecodeAnyPcRelBranchTarget(uint64_t pc, uint32_t insn, uint64_t* target_out) {
    // B / BL: imm26 << 2
    if ((insn & 0x7c000000u) == 0x14000000u) {
        int32_t imm26 = static_cast<int32_t>(insn & 0x03ffffffu);
        if (imm26 & 0x02000000) imm26 -= 0x04000000;
        int64_t tgt = static_cast<int64_t>(pc) + (static_cast<int64_t>(imm26) << 2);
        if (tgt < 0) return false;
        *target_out = static_cast<uint64_t>(tgt);
        return true;
    }
    // B.cond: imm19 << 2
    if ((insn & 0xff000010u) == 0x54000000u) {
        int32_t imm19 = static_cast<int32_t>((insn >> 5) & 0x7ffffu);
        if (imm19 & 0x40000) imm19 -= 0x80000;
        int64_t tgt = static_cast<int64_t>(pc) + (static_cast<int64_t>(imm19) << 2);
        if (tgt < 0) return false;
        *target_out = static_cast<uint64_t>(tgt);
        return true;
    }
    // CBZ / CBNZ: imm19 << 2
    if ((insn & 0x7e000000u) == 0x34000000u) {
        int32_t imm19 = static_cast<int32_t>((insn >> 5) & 0x7ffffu);
        if (imm19 & 0x40000) imm19 -= 0x80000;
        int64_t tgt = static_cast<int64_t>(pc) + (static_cast<int64_t>(imm19) << 2);
        if (tgt < 0) return false;
        *target_out = static_cast<uint64_t>(tgt);
        return true;
    }
    // TBZ / TBNZ: imm14 << 2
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
    const CodeView& view,
    uint64_t fn_va,
    uint64_t fn_size,
    uint64_t range_start,
    uint64_t range_end) {
    const uint64_t fn_end = fn_va + fn_size;
    for (uint64_t q = fn_va; q + 4 <= fn_end; q += 4) {
        uint32_t w = 0;
        if (!view.ReadU32(q, &w)) break;
        uint64_t tgt = 0;
        if (DecodeAnyPcRelBranchTarget(q, w, &tgt) && tgt >= range_start && tgt < range_end) {
            return true;
        }
    }
    return false;
}

// Matches the 4-instruction sequence:
//   [p +  0]: cmp xN, #0x33     (1x2)
//   [p +  4]: b.eq p + 16       (body3)
//   [p +  8]: cmp xN, #0x34     (2x1, same register xN)
//   [p + 12]: b.ne exit_va
// and verifies no branch inside [fn_va, fn_va + fn_size) jumps into [p + 4, p + 16).
bool MatchType33_34Block(
    const CodeView& view,
    uint64_t fn_va,
    uint64_t fn_size,
    uint64_t p,
    Type33_34Block* block_out,
    uint64_t* bne_va_out = nullptr,
    uint32_t* bne_orig_out = nullptr,
    uint64_t* exit_va_out = nullptr) {
    const uint64_t fn_end = fn_va + fn_size;
    if (p + 16 > fn_end) return false;

    uint32_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
    if (!view.ReadU32(p, &w0) ||
        !view.ReadU32(p + 4, &w1) ||
        !view.ReadU32(p + 8, &w2) ||
        !view.ReadU32(p + 12, &w3)) {
        return false;
    }

    if (!IsCmpXImm12(w0, 0x33) || !IsCmpXImm12(w2, 0x34)) return false;
    const uint32_t rn0 = (w0 >> 5) & 0x1fu;
    const uint32_t rn2 = (w2 >> 5) & 0x1fu;
    if (rn0 != rn2) return false;

    uint64_t body3_va = 0;
    if (!DecodeBCondTarget(p + 4, w1, 0x0 /* eq */, &body3_va) || body3_va != p + 16) {
        return false;
    }

    uint64_t exit_va = 0;
    if (!DecodeBCondTarget(p + 12, w3, 0x1 /* ne */, &exit_va) || exit_va <= p + 12 || exit_va >= fn_end) {
        return false;
    }

    if (HasInternalBranchIntoRange(view, fn_va, fn_size, p + 4, p + 16)) {
        return false;
    }

    if (block_out) {
        block_out->block_va = p;
        block_out->orig_cmp33 = w0;
        block_out->orig_beq33 = w1;
        block_out->orig_cmp34 = w2;
    }
    if (bne_va_out) *bne_va_out = p + 12;
    if (bne_orig_out) *bne_orig_out = w3;
    if (exit_va_out) *exit_va_out = exit_va;
    return true;
}

bool LookupRequiredSym(const SymbolMap& syms, const char* name, SymbolInfo* out, std::string* err) {
    auto it = syms.find(name);
    if (it == syms.end() || it->second.addr == 0 || it->second.size == 0) {
        if (err) *err = std::string("Missing required symbol: ") + name;
        return false;
    }
    *out = it->second;
    return true;
}

uint64_t LookupOptionalSymAddr(const SymbolMap& syms, const char* name) {
    auto it = syms.find(name);
    return (it != syms.end()) ? it->second.addr : 0;
}

}  // namespace

const std::unordered_set<std::string>& RequiredLibAppSymbols() {
    static const std::unordered_set<std::string> kSyms = {
        "FolderLayoutStrategy.getFolderLayoutStrategy",
        "BigFolderCommonStrategy.calItemSize",
        "BigFolderCommonStrategy._calItemSizeByWidth",
        "BigFolderCommonStrategy.setPreviewItemInfos",
        "FolderAnimController.isFolder2x2_4Mapping",
        "FolderAnimController.isFolder1x2Or2x1Mapping",
        "FolderAnimController.isBigFolderExactlyFull",
        "FolderAnimController._initIconLoc",
        "FolderLayout2x2Grid4.itemsMaxCount",
        "FolderLayout2x2Grid9.itemsMaxCount",
        "FolderLayout4x2Grid10.itemsMaxCount",
        "FolderLayout4x2Grid18.itemsMaxCount",
        "FolderLayout2x1.itemsMaxCount",
        "FolderLayout2x2Grid4.largeItemMergeEdgePercent",
        "FolderLayout2x2Grid9.largeItemMergeEdgePercent",
        "FolderLayout4x2Grid10.largeItemMergeEdgePercent",
        "FolderLayout4x2Grid18.largeItemMergeEdgePercent",
        "FolderLayout2x1Grid10.largeItemMergeEdgePercent",
        "FolderLayout2x1Grid18.largeItemMergeEdgePercent",
        "FolderLayout2x1.largeItemMergeEdgePercent",
        "FolderLayout1x2.largeItemMergeEdgePercent",
    };
    return kSyms;
}

uint32_t EncodeCmpW0Imm12(uint32_t imm12) {
    return 0x7100001fu | ((imm12 & 0xfffu) << 10);
}

uint32_t EncodeMovXRegImm16(uint32_t rd, uint16_t imm16) {
    return 0xd2800000u | (static_cast<uint32_t>(imm16) << 5) | (rd & 0x1fu);
}

uint32_t EncodeCmpXRegImm12(uint32_t rn, uint32_t imm12) {
    return 0xf100001fu | ((imm12 & 0xfffu) << 10) | ((rn & 0x1fu) << 5);
}

bool EncodeUnconditionalBranch(uint64_t from_va, uint64_t to_va, uint32_t* insn_out) {
    int64_t diff = static_cast<int64_t>(to_va) - static_cast<int64_t>(from_va);
    if ((diff & 3) != 0) return false;
    int64_t imm26 = diff >> 2;
    if (imm26 < -(1 << 25) || imm26 >= (1 << 25)) return false;
    *insn_out = 0x14000000u | (static_cast<uint32_t>(imm26) & 0x03ffffffu);
    return true;
}

bool EncodeBCondEq(uint64_t from_va, uint64_t to_va, uint32_t* insn_out) {
    int64_t diff = static_cast<int64_t>(to_va) - static_cast<int64_t>(from_va);
    if ((diff & 3) != 0) return false;
    int64_t imm19 = diff >> 2;
    if (imm19 < -(1 << 18) || imm19 >= (1 << 18)) return false;
    *insn_out = 0x54000000u | ((static_cast<uint32_t>(imm19) & 0x7ffffu) << 5) | 0x0u;
    return true;
}

bool AnalyzeLibApp(
    const uint8_t* elf_base,
    size_t elf_mapped_size,
    const SymbolMap& syms,
    AnalyzedLibApp* out,
    std::string* err,
    const uint8_t* clean_cal_item_bytes,
    size_t clean_cal_item_size) {
    *out = AnalyzedLibApp{};

    SymbolInfo sym_get_strategy {}, sym_cal_item {}, sym_cal_width {}, sym_set_preview {};
    if (!LookupRequiredSym(syms, "FolderLayoutStrategy.getFolderLayoutStrategy", &sym_get_strategy, err) ||
        !LookupRequiredSym(syms, "BigFolderCommonStrategy.calItemSize", &sym_cal_item, err) ||
        !LookupRequiredSym(syms, "BigFolderCommonStrategy._calItemSizeByWidth", &sym_cal_width, err) ||
        !LookupRequiredSym(syms, "BigFolderCommonStrategy.setPreviewItemInfos", &sym_set_preview, err)) {
        return false;
    }

    if (sym_get_strategy.size < 16) {
        if (err) *err = "getFolderLayoutStrategy too small for trampoline";
        return false;
    }

    CodeView view {};
    view.elf_base = elf_base;
    view.elf_size = elf_mapped_size;
    if (clean_cal_item_bytes && clean_cal_item_size >= sym_cal_item.size) {
        view.override_va = sym_cal_item.addr;
        view.override_bytes = clean_cal_item_bytes;
        view.override_size = clean_cal_item_size;
    }

    out->get_strategy_va = sym_get_strategy.addr;
    out->get_strategy_size = sym_get_strategy.size;

    // 1. Collect known getter VAs for runtime CID identification & sanity verification.
    out->getters.items_max_2x2_grid4 = LookupOptionalSymAddr(syms, "FolderLayout2x2Grid4.itemsMaxCount");
    out->getters.items_max_2x2_grid9 = LookupOptionalSymAddr(syms, "FolderLayout2x2Grid9.itemsMaxCount");
    out->getters.items_max_4x2_grid10 = LookupOptionalSymAddr(syms, "FolderLayout4x2Grid10.itemsMaxCount");
    out->getters.items_max_4x2_grid18 = LookupOptionalSymAddr(syms, "FolderLayout4x2Grid18.itemsMaxCount");
    out->getters.items_max_2x1 = LookupOptionalSymAddr(syms, "FolderLayout2x1.itemsMaxCount");

    out->getters.edge_2x2_grid4 = LookupOptionalSymAddr(syms, "FolderLayout2x2Grid4.largeItemMergeEdgePercent");
    out->getters.edge_2x2_grid9 = LookupOptionalSymAddr(syms, "FolderLayout2x2Grid9.largeItemMergeEdgePercent");
    out->getters.edge_4x2_grid10 = LookupOptionalSymAddr(syms, "FolderLayout4x2Grid10.largeItemMergeEdgePercent");
    out->getters.edge_4x2_grid18 = LookupOptionalSymAddr(syms, "FolderLayout4x2Grid18.largeItemMergeEdgePercent");
    out->getters.edge_2x1_grid10 = LookupOptionalSymAddr(syms, "FolderLayout2x1Grid10.largeItemMergeEdgePercent");
    out->getters.edge_2x1_grid18 = LookupOptionalSymAddr(syms, "FolderLayout2x1Grid18.largeItemMergeEdgePercent");
    out->getters.edge_2x1 = LookupOptionalSymAddr(syms, "FolderLayout2x1.largeItemMergeEdgePercent");
    out->getters.edge_1x2 = LookupOptionalSymAddr(syms, "FolderLayout1x2.largeItemMergeEdgePercent");

    // 2. Extract all FolderLayout* subclass CIDs allocated inside getFolderLayoutStrategy.
    for (uint64_t va = sym_get_strategy.addr; va + 4 <= sym_get_strategy.addr + sym_get_strategy.size; va += 4) {
        uint32_t w = 0;
        uint64_t tgt = 0;
        if (!view.ReadU32(va, &w) || !DecodeBranchTargetBL(va, w, &tgt)) continue;
        uint32_t w0 = 0, w1 = 0, w2 = 0;
        if (!view.ReadU32(tgt, &w0) ||
            !view.ReadU32(tgt + 4, &w1) ||
            !view.ReadU32(tgt + 8, &w2)) {
            continue;
        }
        // Allocation stub pattern: mov x2, #lo16; movk x2, #hi16, lsl #16; b AllocateObject
        if ((w0 & 0xffe0001fu) == 0xd2800002u &&
            (w1 & 0xffe0001fu) == 0xf2a00002u &&
            (w2 & 0xfc000000u) == 0x14000000u) {
            uint32_t tag = ((w0 >> 5) & 0xffffu) | (((w1 >> 5) & 0xffffu) << 16);
            uint32_t cid = (tag >> 12) & 0xfffffu;
            if (cid != 0 &&
                std::find(out->candidate_cids.begin(), out->candidate_cids.end(), cid) == out->candidate_cids.end()) {
                out->candidate_cids.push_back(cid);
            }
        }
    }
    if (out->candidate_cids.size() < 5) {
        if (err) *err = "Too few FolderLayout CIDs extracted from getFolderLayoutStrategy";
        return false;
    }

    // 3. Extract selector offsets from BigFolderCommonStrategy.calItemSize:
    //    - 1st dispatch followed by `sub x?, x0, #1` -> columnCount
    //    - 2nd dispatch followed by `sub x?, x0, #1` -> rowCount
    //    - last dispatch (followed by fmul within 12 insns) -> smallItemMergeInnerPercent
    {
        auto calls = FindDispatchCalls(view, sym_cal_item.addr, sym_cal_item.size);
        int sub1_hits = 0;
        for (const auto& c : calls) {
            uint32_t after_blr = 0;
            if (view.ReadU32(c.ldr_va + 8, &after_blr) &&
                (after_blr & 0xffffffe0u) == 0xd1000400u) {  // sub x?, x0, #1
                if (sub1_hits == 0) {
                    out->selectors.column_count = c.delta;
                } else if (sub1_hits == 1) {
                    out->selectors.row_count = c.delta;
                }
                ++sub1_hits;
            }
        }
        if (!calls.empty()) {
            const auto& last = calls.back();
            bool has_fmul = false;
            for (uint64_t p = last.ldr_va + 8; p + 4 <= sym_cal_item.addr + sym_cal_item.size && p <= last.ldr_va + 48; p += 4) {
                uint32_t w = 0;
                if (view.ReadU32(p, &w) && (w & 0xffe0fc00u) == 0x1e600800u) {
                    has_fmul = true;
                    break;
                }
            }
            if (has_fmul) {
                out->selectors.small_item_merge_inner_percent = last.delta;
            }
        }
    }

    // 4. Extract selector offsets from BigFolderCommonStrategy._calItemSizeByWidth:
    //    - 1st dispatch -> largeItemMergeEdgePercent
    //    - 2nd dispatch -> largeItemMergeInnerPercent
    {
        auto calls = FindDispatchCalls(view, sym_cal_width.addr, sym_cal_width.size);
        if (calls.size() >= 2) {
            out->selectors.large_item_merge_edge_percent = calls[0].delta;
            out->selectors.large_item_merge_inner_percent = calls[1].delta;
        }
    }

    // 5. Extract selector offsets from BigFolderCommonStrategy.setPreviewItemInfos:
    //    - 1st dispatch -> itemsMaxCount
    //    - 2nd dispatch -> largeIconNum
    //    - first distinct dispatch after those, followed by sdiv within 6 insns -> iconColumCount
    {
        auto calls = FindDispatchCalls(view, sym_set_preview.addr, sym_set_preview.size);
        if (calls.size() >= 3) {
            out->selectors.items_max_count = calls[0].delta;
            out->selectors.large_icon_num = calls[1].delta;
            for (size_t i = 2; i < calls.size(); ++i) {
                if (calls[i].delta == out->selectors.items_max_count ||
                    calls[i].delta == out->selectors.large_icon_num) {
                    continue;
                }
                bool has_sdiv = false;
                for (uint64_t p = calls[i].ldr_va + 8;
                     p + 4 <= sym_set_preview.addr + sym_set_preview.size && p <= calls[i].ldr_va + 32;
                     p += 4) {
                    uint32_t w = 0;
                    if (view.ReadU32(p, &w) && (w & 0xffe0fc00u) == 0x9ac00c00u) {
                        has_sdiv = true;
                        break;
                    }
                }
                if (has_sdiv) {
                    out->selectors.icon_column_count = calls[i].delta;
                    break;
                }
            }
        }
    }

    if (!out->selectors.has_all()) {
        if (err) {
            std::ostringstream oss;
            oss << "Failed to resolve all 8 selector offsets (col=" << out->selectors.column_count
                << " row=" << out->selectors.row_count
                << " iconCol=" << out->selectors.icon_column_count
                << " large=" << out->selectors.large_icon_num
                << " max=" << out->selectors.items_max_count
                << " edge=" << out->selectors.large_item_merge_edge_percent
                << " inner=" << out->selectors.large_item_merge_inner_percent
                << " small=" << out->selectors.small_item_merge_inner_percent << ")";
            *err = oss.str();
        }
        return false;
    }

    // 6. Locate optional animation patch sites (non-fatal if absent on future versions).
    if (auto it = syms.find("FolderAnimController.isFolder2x2_4Mapping");
        it != syms.end() && it->second.size >= 8) {
        uint32_t w0 = 0, w1 = 0;
        if (view.ReadU32(it->second.addr, &w0) &&
            view.ReadU32(it->second.addr + 4, &w1)) {
            bool has_cmp_15 = false;
            for (uint64_t p = it->second.addr; p + 4 <= it->second.addr + it->second.size; p += 4) {
                uint32_t w = 0;
                if (view.ReadU32(p, &w) && IsCmpXImm12(w, 0x15)) {
                    has_cmp_15 = true;
                    break;
                }
            }
            if (has_cmp_15) {
                out->anim.is_2x2_4_mapping_va = it->second.addr;
                out->anim.is_2x2_4_mapping_orig0 = w0;
                out->anim.is_2x2_4_mapping_orig1 = w1;
            }
        }
    }

    if (auto it = syms.find("FolderAnimController.isFolder1x2Or2x1Mapping");
        it != syms.end() && it->second.size >= 16) {
        const uint64_t end = it->second.addr + it->second.size;
        for (uint64_t p = it->second.addr; p + 16 <= end; p += 4) {
            uint64_t bne_va = 0;
            uint32_t bne_orig = 0;
            uint64_t exit_va = 0;
            if (MatchType33_34Block(
                    view,
                    it->second.addr,
                    it->second.size,
                    p,
                    nullptr,
                    &bne_va,
                    &bne_orig,
                    &exit_va)) {
                uint32_t exit_w = 0;
                if (view.ReadU32(exit_va, &exit_w) && exit_w == kInsnReturnDartFalse) {
                    out->anim.is_1x2_2x1_mapping_bne34_va = bne_va;
                    out->anim.is_1x2_2x1_mapping_bne34_orig = bne_orig;
                    out->anim.is_1x2_2x1_mapping_false_va = exit_va;
                    break;
                }
            }
        }
    }

    if (auto it = syms.find("FolderAnimController.isBigFolderExactlyFull");
        it != syms.end() && it->second.size >= 16) {
        const uint64_t end = it->second.addr + it->second.size;
        for (uint64_t p = it->second.addr; p + 8 <= end; p += 4) {
            uint32_t w = 0, wn = 0;
            if (!view.ReadU32(p, &w) || !view.ReadU32(p + 4, &wn)) break;
            auto find_cmp_w0_after = [&](uint64_t from, uint32_t smi_imm, uint64_t* va_out, uint32_t* orig_out) {
                for (uint64_t q = from + 4; q + 4 <= end && q <= from + 80; q += 4) {
                    uint32_t qw = 0;
                    if (view.ReadU32(q, &qw) && IsCmpW0Imm12(qw, smi_imm)) {
                        *va_out = q;
                        *orig_out = qw;
                        return;
                    }
                }
            };
            if (out->anim.exact_full_2x2_4_cmp_va == 0 && IsCmpXImm12(w, 0x15)) {
                find_cmp_w0_after(p, 0x8, &out->anim.exact_full_2x2_4_cmp_va, &out->anim.exact_full_2x2_4_orig);
            } else if (out->anim.exact_full_2x2_9_cmp_va == 0 && IsCmpXImm12(w, 0x16)) {
                find_cmp_w0_after(p, 0x12, &out->anim.exact_full_2x2_9_cmp_va, &out->anim.exact_full_2x2_9_orig);
            } else if (out->anim.exact_full_4x2_10_cmp_va == 0 && IsCmpXImm12(w, 0x35)) {
                uint64_t body_tgt = 0;
                if (DecodeBCondTarget(p + 4, wn, 0x0 /* eq */, &body_tgt) && body_tgt > p && body_tgt < end) {
                    out->anim.exact_full_4x2_10_body_va = body_tgt;
                }
                find_cmp_w0_after(p, 0x14, &out->anim.exact_full_4x2_10_cmp_va, &out->anim.exact_full_4x2_10_orig);
            } else if (out->anim.exact_full_2x1_block.block_va == 0 && IsCmpXImm12(w, 0x33)) {
                MatchType33_34Block(
                    view,
                    it->second.addr,
                    it->second.size,
                    p,
                    &out->anim.exact_full_2x1_block);
            }
        }
    }

    if (auto it = syms.find("FolderAnimController._initIconLoc");
        it != syms.end() && it->second.size >= 32) {
        const uint64_t end = it->second.addr + it->second.size;
        for (uint64_t p = it->second.addr; p + 12 <= end; p += 4) {
            uint32_t w = 0, w_next = 0, w_body = 0;
            if (!view.ReadU32(p, &w) ||
                !view.ReadU32(p + 4, &w_next) ||
                !view.ReadU32(p + 8, &w_body)) {
                break;
            }
            if (out->anim.init_loc_loop_0x36_va == 0 && IsCmpXImm12(w, 0x36)) {
                uint64_t tgt = 0;
                if (DecodeBCondTarget(p + 4, w_next, 0x0 /* eq */, &tgt) && tgt > p && tgt < end) {
                    out->anim.init_loc_loop_0x36_va = tgt;
                }
            } else if (out->anim.init_loc_0x15_patch_va == 0 && IsCmpXImm12(w, 0x15)) {
                uint64_t skip = 0;
                if (DecodeBCondTarget(p + 4, w_next, 0x1 /* ne */, &skip)) {
                    out->anim.init_loc_0x15_patch_va = p + 8;
                    out->anim.init_loc_0x15_orig = w_body;
                }
            } else if (out->anim.init_loc_0x16_patch_va == 0 && IsCmpXImm12(w, 0x16)) {
                uint64_t skip = 0;
                if (DecodeBCondTarget(p + 4, w_next, 0x1 /* ne */, &skip)) {
                    out->anim.init_loc_0x16_patch_va = p + 8;
                    out->anim.init_loc_0x16_orig = w_body;
                }
            } else if (out->anim.init_loc_0x35_mov_va == 0 && IsCmpXImm12(w, 0x35)) {
                uint64_t body_tgt = 0;
                if (DecodeBCondTarget(p + 4, w_next, 0x0 /* eq */, &body_tgt) && body_tgt > p && body_tgt < end) {
                    out->anim.init_loc_0x35_body_va = body_tgt;
                }
                for (uint64_t q = p + 8; q + 16 <= end && q <= p + 120; q += 4) {
                    uint32_t qw = 0;
                    if (!view.ReadU32(q, &qw)) break;
                    if (out->anim.init_loc_0x35_mov_va == 0 && qw == EncodeMovXRegImm16(3, 9)) {
                        out->anim.init_loc_0x35_mov_va = q;
                        out->anim.init_loc_0x35_mov_orig = qw;
                    } else if (out->anim.init_loc_0x35_mov_va != 0 &&
                               out->anim.init_loc_0x35_cmp_va == 0 &&
                               qw == EncodeCmpXRegImm12(4, 10)) {
                        out->anim.init_loc_0x35_cmp_va = q;
                        out->anim.init_loc_0x35_cmp_orig = qw;
                        break;
                    }
                }
            } else if (out->anim.init_loc_2x1_block.block_va == 0 && IsCmpXImm12(w, 0x33)) {
                MatchType33_34Block(
                    view,
                    it->second.addr,
                    it->second.size,
                    p,
                    &out->anim.init_loc_2x1_block);
            }
        }
    }

    return true;
}

}  // namespace bigfolder
