#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

#include "elf_debugdata.h"

namespace bigfolder {

struct SelectorOffsets {
    int32_t column_count = 0;
    int32_t row_count = 0;
    int32_t icon_column_count = 0;
    int32_t large_icon_num = 0;
    int32_t items_max_count = 0;
    int32_t large_item_merge_edge_percent = 0;
    int32_t large_item_merge_inner_percent = 0;
    int32_t small_item_merge_inner_percent = 0;

    bool has_all() const {
        return column_count != 0 && row_count != 0 && icon_column_count != 0 &&
               large_icon_num != 0 && items_max_count != 0 &&
               large_item_merge_edge_percent != 0 &&
               large_item_merge_inner_percent != 0 &&
               small_item_merge_inner_percent != 0;
    }
};

struct KnownGetterAddrs {
    uint64_t items_max_2x2_grid4 = 0;
    uint64_t items_max_2x2_grid9 = 0;
    uint64_t items_max_4x2_grid10 = 0;
    uint64_t items_max_4x2_grid18 = 0;
    uint64_t items_max_2x1 = 0;

    uint64_t edge_2x2_grid4 = 0;
    uint64_t edge_2x2_grid9 = 0;
    uint64_t edge_4x2_grid10 = 0;
    uint64_t edge_4x2_grid18 = 0;
    uint64_t edge_2x1_grid10 = 0;
    uint64_t edge_2x1_grid18 = 0;
    uint64_t edge_2x1 = 0;
    uint64_t edge_1x2 = 0;
};

struct Type33_34Block {
    uint64_t block_va = 0;    // VA of `cmp xN, #0x33`
    uint32_t orig_cmp33 = 0;  // [block_va + 0]: cmp xN, #0x33
    uint32_t orig_beq33 = 0;  // [block_va + 4]: b.eq body3
    uint32_t orig_cmp34 = 0;  // [block_va + 8]: cmp xN, #0x34
};

struct AnimPatchSites {
    // FolderAnimController.isFolder2x2_4Mapping
    uint64_t is_2x2_4_mapping_va = 0;
    uint32_t is_2x2_4_mapping_orig0 = 0;
    uint32_t is_2x2_4_mapping_orig1 = 0;

    // FolderAnimController.isFolder1x2Or2x1Mapping:
    // Leave `cmp xN, #0x33; b.eq true_body` (1x2) untouched; patch `b.ne false_va`
    // after `cmp xN, #0x34` (2x1) to unconditional `b false_va`.
    uint64_t is_1x2_2x1_mapping_bne34_va = 0;
    uint32_t is_1x2_2x1_mapping_bne34_orig = 0;
    uint64_t is_1x2_2x1_mapping_false_va = 0;

    // FolderAnimController.isBigFolderExactlyFull: cmp w0, #<smi_count>
    uint64_t exact_full_2x2_4_cmp_va = 0;
    uint32_t exact_full_2x2_4_orig = 0;
    uint64_t exact_full_2x2_9_cmp_va = 0;
    uint32_t exact_full_2x2_9_orig = 0;
    uint64_t exact_full_4x2_10_body_va = 0;
    uint64_t exact_full_4x2_10_cmp_va = 0;
    uint32_t exact_full_4x2_10_orig = 0;
    // Verified `cmp xN, #0x33; b.eq body3; cmp xN, #0x34; b.ne exit_va` block.
    // Rewritten in-place to `cmp xN, #0x34; b.eq body8; cmp xN, #0x33` (keeps `b.ne exit_va`).
    Type33_34Block exact_full_2x1_block {};

    // FolderAnimController._initIconLoc
    uint64_t init_loc_loop_0x36_va = 0;
    uint64_t init_loc_0x15_patch_va = 0;
    uint32_t init_loc_0x15_orig = 0;
    uint64_t init_loc_0x16_patch_va = 0;
    uint32_t init_loc_0x16_orig = 0;
    uint64_t init_loc_0x35_body_va = 0;
    uint64_t init_loc_0x35_mov_va = 0;
    uint32_t init_loc_0x35_mov_orig = 0;
    uint64_t init_loc_0x35_cmp_va = 0;
    uint32_t init_loc_0x35_cmp_orig = 0;
    // Verified `cmp xN, #0x33; b.eq body3; cmp xN, #0x34; b.ne exit_va` block.
    // Diverts ONLY itemType 0x34 (2x1) to the 8-slot loop while keeping 0x33 (1x2) untouched.
    Type33_34Block init_loc_2x1_block {};
};

struct AnalyzedLibApp {
    uint64_t get_strategy_va = 0;
    uint64_t get_strategy_size = 0;

    std::vector<uint32_t> candidate_cids;
    SelectorOffsets selectors;
    KnownGetterAddrs getters;
    AnimPatchSites anim;
};

// Returns the exact symbol set needed from `.gnu_debugdata`.
const std::unordered_set<std::string>& RequiredLibAppSymbols();

// Analyzes `libapp.so` machine code (indexed by ELF VA starting at 0, i.e. file/memory base)
// using the symbols loaded from `.gnu_debugdata`.
// If `clean_cal_item_bytes` is non-null (read directly from the clean ELF file on disk),
// `BigFolderCommonStrategy.calItemSize` is scanned from that pristine copy so in-memory
// patches from coexisting modules (such as HomeTweaks) cannot disturb selector discovery.
bool AnalyzeLibApp(
    const uint8_t* elf_base,
    size_t elf_mapped_size,
    const SymbolMap& syms,
    AnalyzedLibApp* out,
    std::string* err,
    const uint8_t* clean_cal_item_bytes = nullptr,
    size_t clean_cal_item_size = 0);

// Instruction encoding helpers (also verified by offline tests).
uint32_t EncodeCmpW0Imm12(uint32_t imm12);
uint32_t EncodeMovXRegImm16(uint32_t rd, uint16_t imm16);
uint32_t EncodeCmpXRegImm12(uint32_t rn, uint32_t imm12);
bool EncodeUnconditionalBranch(uint64_t from_va, uint64_t to_va, uint32_t* insn_out);
bool EncodeBCondEq(uint64_t from_va, uint64_t to_va, uint32_t* insn_out);

}  // namespace bigfolder
