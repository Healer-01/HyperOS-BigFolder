#!/usr/bin/env python3
"""
Offline symbol, instruction-pattern, and AArch64 encoding verification against
a target HyperOS 4 `libapp.so` (mirrors `elf_debugdata.cpp` + `libapp_analyzer.cpp`
bit-for-bit) and inspects the built `libhyperos_bigfolder.so` ELF/disassembly.
"""

import lzma
import os
import struct
import subprocess
import sys

REQUIRED_SYMBOLS = [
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
]

DIAG_SPAN_SYMBOLS = [
    "FolderIconConvertSizeUtil.getFolderSpanXFromType",
    "FolderIconConvertSizeUtil.getFolderSpanYFromType",
]

TWEAK_SYMBOLS = [
    "_isPadDevice",
    "DeviceLevelUtils.useWallpaperAnim",
    "WallpaperSceneAnimator._sendCommand",
    "WallpaperUtils.sendWallpaperCommand",
    "LauncherBlurGetxController.blurScaleRatio=",
    "ValidShareAppShortcutMenu.isValid",
    "ValidShareAppShortcutMenu.onItemClick",
    "ValidShareAppShortcutMenu.shareApk",
    "PreferenceUtils.getBoolean",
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
    "WidgetFactory.buildWidget",
    "GridController.init",
    "FolderIconGetxController.folderIconSize",
]

ORIG_SEND_ACTION = b"android.intent.action.SEND"
BRIDGE_SHARE_ACTION = b"com.bigfolder.SHARE_APP_V1"
assert len(ORIG_SEND_ACTION) == len(BRIDGE_SHARE_ACTION) == 26


def load_debugdata_symbols(libapp_bytes: bytes):
    assert libapp_bytes[:4] == b"\x7fELF"
    e_shoff = struct.unpack_from("<Q", libapp_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", libapp_bytes, 58)
    shstr_off = struct.unpack_from("<Q", libapp_bytes, e_shoff + e_shstrndx * e_shentsize + 24)[0]

    xz_bytes = None
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _, _, _, sh_offset, sh_size, _, _, _, _ = struct.unpack_from("<IIQQQQIIQQ", libapp_bytes, off)
        name = libapp_bytes[shstr_off + sh_name : libapp_bytes.index(b"\x00", shstr_off + sh_name)].decode()
        if name == ".gnu_debugdata":
            xz_bytes = libapp_bytes[sh_offset : sh_offset + sh_size]
            break
    assert xz_bytes is not None, ".gnu_debugdata missing"
    mini = lzma.decompress(xz_bytes)

    me_shoff = struct.unpack_from("<Q", mini, 40)[0]
    me_shentsize, me_shnum, _ = struct.unpack_from("<HHH", mini, 58)
    symtab = None
    strtab = None
    shdrs = []
    for i in range(me_shnum):
        off = me_shoff + i * me_shentsize
        shdrs.append(struct.unpack_from("<IIQQQQIIQQ", mini, off))
    for s in shdrs:
        if s[1] == 2:  # SHT_SYMTAB
            symtab = s
            strtab = shdrs[s[6]]
            break
    assert symtab is not None and strtab is not None
    syms = {}
    wanted = set(REQUIRED_SYMBOLS) | set(DIAG_SPAN_SYMBOLS) | set(TWEAK_SYMBOLS)
    for off in range(symtab[4], symtab[4] + symtab[5], symtab[9]):
        st_name, _, _, _, st_value, st_size = struct.unpack_from("<IBBHQQ", mini, off)
        if st_value == 0:
            continue
        end = mini.index(b"\x00", strtab[4] + st_name)
        name = mini[strtab[4] + st_name : end].decode("utf-8", "replace")
        if name in wanted:
            syms[name] = (st_value, st_size)
    return syms


def read_u32(buf: bytes, va: int) -> int:
    return struct.unpack_from("<I", buf, va)[0]


def decode_dispatch_offset(buf: bytes, ldr_va: int):
    prev = read_u32(buf, ldr_va - 4)
    if (prev & 0xFFC0001F) == 0xD100001E:
        return -((prev >> 10) & 0xFFF)
    if (prev & 0xFFC0001F) == 0xD140001E:
        return -(((prev >> 10) & 0xFFF) << 12)
    if (prev & 0xFFC0001F) == 0x9100001E:
        return (prev >> 10) & 0xFFF
    if (prev & 0xFFC0001F) == 0x9140001E:
        return ((prev >> 10) & 0xFFF) << 12
    if (prev & 0xFFE0FC1F) == 0x8B00001E:
        rm = (prev >> 16) & 0x1F
        p2 = read_u32(buf, ldr_va - 8)
        if (p2 & 0xFFE0001F) == (0xD2800000 | rm):
            return (p2 >> 5) & 0xFFFF
        if (p2 & 0xFFE0001F) == (0xF2A00000 | rm):
            p3 = read_u32(buf, ldr_va - 12)
            if (p3 & 0xFFE0001F) == (0xD2800000 | rm):
                return ((p3 >> 5) & 0xFFFF) | (((p2 >> 5) & 0xFFFF) << 16)
    return None


def find_dispatches(buf: bytes, fn_va: int, fn_sz: int):
    res = []
    for va in range(fn_va + 4, fn_va + fn_sz - 4, 4):
        if read_u32(buf, va) == 0xF87E7ABE and read_u32(buf, va + 4) == 0xD63F03C0:
            d = decode_dispatch_offset(buf, va)
            if d is not None:
                res.append((va, d))
    return res


def is_cmp_x_imm12(w: int, imm: int) -> bool:
    return (w & 0xFFFFFC1F) == (0xF100001F | ((imm & 0xFFF) << 10))


def encode_cmp_w0(imm12: int) -> int:
    return 0x7100001F | ((imm12 & 0xFFF) << 10)


def encode_mov_x(rd: int, imm16: int) -> int:
    return 0xD2800000 | (imm16 << 5) | (rd & 0x1F)


def encode_cmp_x(rn: int, imm12: int) -> int:
    return 0xF100001F | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5)


def encode_b(from_va: int, to_va: int) -> int:
    diff = to_va - from_va
    assert diff % 4 == 0
    return 0x14000000 | ((diff >> 2) & 0x03FFFFFF)


def decode_bcond_target(pc: int, insn: int, cond_expected: int):
    if (insn & 0xFF00001F) != (0x54000000 | (cond_expected & 0xF)):
        return None
    imm19 = (insn >> 5) & 0x7FFFF
    if imm19 & 0x40000:
        imm19 -= 0x80000
    tgt = pc + (imm19 << 2)
    return tgt if tgt >= 0 else None


def decode_any_pcrel_branch_target(pc: int, insn: int):
    # B / BL
    if (insn & 0x7C000000) == 0x14000000:
        imm26 = insn & 0x03FFFFFF
        if imm26 & 0x02000000:
            imm26 -= 0x04000000
        tgt = pc + (imm26 << 2)
        return tgt if tgt >= 0 else None
    # B.cond
    if (insn & 0xFF000010) == 0x54000000:
        imm19 = (insn >> 5) & 0x7FFFF
        if imm19 & 0x40000:
            imm19 -= 0x80000
        tgt = pc + (imm19 << 2)
        return tgt if tgt >= 0 else None
    # CBZ / CBNZ
    if (insn & 0x7E000000) == 0x34000000:
        imm19 = (insn >> 5) & 0x7FFFF
        if imm19 & 0x40000:
            imm19 -= 0x80000
        tgt = pc + (imm19 << 2)
        return tgt if tgt >= 0 else None
    # TBZ / TBNZ
    if (insn & 0x7E000000) == 0x36000000:
        imm14 = (insn >> 5) & 0x3FFF
        if imm14 & 0x2000:
            imm14 -= 0x4000
        tgt = pc + (imm14 << 2)
        return tgt if tgt >= 0 else None
    return None


def has_internal_branch_into_range(buf: bytes, fn_va: int, fn_sz: int, start: int, end: int) -> bool:
    for q in range(fn_va, fn_va + fn_sz, 4):
        tgt = decode_any_pcrel_branch_target(q, read_u32(buf, q))
        if tgt is not None and start <= tgt < end:
            return True
    return False


def match_type33_34_block(buf: bytes, fn_va: int, fn_sz: int, p: int):
    fn_end = fn_va + fn_sz
    if p + 16 > fn_end:
        return None
    w0 = read_u32(buf, p)
    w1 = read_u32(buf, p + 4)
    w2 = read_u32(buf, p + 8)
    w3 = read_u32(buf, p + 12)
    if not (is_cmp_x_imm12(w0, 0x33) and is_cmp_x_imm12(w2, 0x34)):
        return None
    if ((w0 >> 5) & 0x1F) != ((w2 >> 5) & 0x1F):
        return None
    body3 = decode_bcond_target(p + 4, w1, 0x0)
    if body3 != p + 16:
        return None
    exit_va = decode_bcond_target(p + 12, w3, 0x1)
    if exit_va is None or not (p + 12 < exit_va < fn_end):
        return None
    if has_internal_branch_into_range(buf, fn_va, fn_sz, p + 4, p + 16):
        return None
    return {
        "block_va": p,
        "w0": w0,
        "w1": w1,
        "w2": w2,
        "w3": w3,
        "body3_va": body3,
        "bne_va": p + 12,
        "exit_va": exit_va,
    }


def simulate_patched_block(block_va: int, insns: list[int], val: int) -> int:
    """Executes the 4-instruction compare/branch block for itemType `val` and returns target VA."""
    z_flag = False
    for idx, insn in enumerate(insns):
        pc = block_va + idx * 4
        if (insn & 0xFFC0001F) == 0xF100001F:  # cmp xN, #imm12 (sh=0)
            imm = (insn >> 10) & 0xFFF
            z_flag = (val == imm)
        elif (insn & 0xFF00001F) == 0x54000000:  # b.eq
            if z_flag:
                return decode_bcond_target(pc, insn, 0x0)
        elif (insn & 0xFF00001F) == 0x54000001:  # b.ne
            if not z_flag:
                return decode_bcond_target(pc, insn, 0x1)
        elif (insn & 0xFC000000) == 0x14000000:  # b
            return decode_any_pcrel_branch_target(pc, insn)
        else:
            raise AssertionError(f"Unexpected insn in block: {hex(insn)}")
    return block_va + len(insns) * 4


def encode_beq(from_va: int, to_va: int) -> int:
    diff = to_va - from_va
    assert diff % 4 == 0
    imm19 = diff >> 2
    assert -(1 << 18) <= imm19 < (1 << 18)
    return 0x54000000 | ((imm19 & 0x7FFFF) << 5)


def verify_libapp(libapp_path: str):
    data = open(libapp_path, "rb").read()
    syms = load_debugdata_symbols(data)
    missing = [s for s in REQUIRED_SYMBOLS if s not in syms]
    assert not missing, f"Missing symbols: {missing}"
    print(f"[PASS] All {len(REQUIRED_SYMBOLS)}/{len(REQUIRED_SYMBOLS)} required symbols found in .gnu_debugdata")

    # 1. CID extraction
    gs_va, gs_sz = syms["FolderLayoutStrategy.getFolderLayoutStrategy"]
    cids = []
    for va in range(gs_va, gs_va + gs_sz, 4):
        w = read_u32(data, va)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            tgt = va + (imm26 << 2)
            w0, w1, w2 = read_u32(data, tgt), read_u32(data, tgt + 4), read_u32(data, tgt + 8)
            if (w0 & 0xFFE0001F) == 0xD2800002 and (w1 & 0xFFE0001F) == 0xF2A00002 and (w2 & 0xFC000000) == 0x14000000:
                tag = ((w0 >> 5) & 0xFFFF) | (((w1 >> 5) & 0xFFFF) << 16)
                cid = (tag >> 12) & 0xFFFFF
                if cid not in cids:
                    cids.append(cid)
    assert len(cids) == 9, f"Expected 9 FolderLayout CIDs, got {len(cids)}: {cids}"
    print(f"[PASS] Extracted 9 FolderLayout CIDs: {[hex(c) for c in cids]}")

    # 2. Selector extraction (mirrors AnalyzeLibApp)
    cal_va, cal_sz = syms["BigFolderCommonStrategy.calItemSize"]
    cal_calls = find_dispatches(data, cal_va, cal_sz)
    sub1 = [d for va, d in cal_calls if (read_u32(data, va + 8) & 0xFFFFFFE0) == 0xD1000400]
    assert len(sub1) == 2, f"Expected 2 sub #1 sites, got {sub1}"
    sel_col, sel_row = sub1[0], sub1[1]
    sel_small = cal_calls[-1][1]

    w_va, w_sz = syms["BigFolderCommonStrategy._calItemSizeByWidth"]
    w_calls = find_dispatches(data, w_va, w_sz)
    sel_edge, sel_inner = w_calls[0][1], w_calls[1][1]

    p_va, p_sz = syms["BigFolderCommonStrategy.setPreviewItemInfos"]
    p_calls = find_dispatches(data, p_va, p_sz)
    sel_max, sel_large = p_calls[0][1], p_calls[1][1]
    sel_icon_col = next(d for _, d in p_calls[2:] if d not in (sel_max, sel_large))

    selectors = {
        "columnCount": sel_col,
        "rowCount": sel_row,
        "iconColumCount": sel_icon_col,
        "largeIconNum": sel_large,
        "itemsMaxCount": sel_max,
        "largeItemMergeEdgePercent": sel_edge,
        "largeItemMergeInnerPercent": sel_inner,
        "smallItemMergeInnerPercent": sel_small,
    }
    assert all(v != 0 for v in selectors.values()), f"Zero selector: {selectors}"
    print("[PASS] Resolved all 8 DispatchTable selectors:")
    for k, v in selectors.items():
        print(f"       {k:30s} = {v:+d} ({hex(v)})")

    # 2b. Ground-truth check: 0x33=1x2 (spanX=1, spanY=2) and 0x34=2x1 (spanX=2, spanY=1)
    if all(s in syms for s in DIAG_SPAN_SYMBOLS):
        sx_va, sx_sz = syms["FolderIconConvertSizeUtil.getFolderSpanXFromType"]
        sy_va, sy_sz = syms["FolderIconConvertSizeUtil.getFolderSpanYFromType"]
        sx_insns = [read_u32(data, p) for p in range(sx_va, sx_va + sx_sz, 4)]
        sy_insns = [read_u32(data, p) for p in range(sy_va, sy_va + sy_sz, 4)]
        assert any(is_cmp_x_imm12(w, 0x34) for w in sx_insns), "Expected 0x34 (2x1) in getFolderSpanXFromType"
        assert not any(is_cmp_x_imm12(w, 0x33) for w in sx_insns), "Unexpected 0x33 (1x2) in getFolderSpanXFromType"
        assert any(is_cmp_x_imm12(w, 0x33) for w in sy_insns), "Expected 0x33 (1x2) in getFolderSpanYFromType"
        assert not any(is_cmp_x_imm12(w, 0x34) for w in sy_insns), "Unexpected 0x34 (2x1) in getFolderSpanYFromType"
        print("[PASS] Confirmed ground-truth FolderIconConvertSizeUtil spans: 0x33=1x2 (spanY=2), 0x34=2x1 (spanX=2)")

    # 3. Animation patch sites
    m_va, m_sz = syms["FolderAnimController.isFolder2x2_4Mapping"]
    assert any(is_cmp_x_imm12(read_u32(data, p), 0x15) for p in range(m_va, m_va + m_sz, 4))
    print(f"[PASS] isFolder2x2_4Mapping verified at {hex(m_va)}")

    m2_va, m2_sz = syms["FolderAnimController.isFolder1x2Or2x1Mapping"]
    map_block = None
    for p in range(m2_va, m2_va + m2_sz - 12, 4):
        blk = match_type33_34_block(data, m2_va, m2_sz, p)
        if blk is not None and read_u32(data, blk["exit_va"]) == 0x9100C2C0:
            map_block = blk
            break
    assert map_block is not None, "isFolder1x2Or2x1Mapping 0x33/0x34 block not found"
    b_false = encode_b(map_block["bne_va"], map_block["exit_va"])
    patched_map_insns = [map_block["w0"], map_block["w1"], map_block["w2"], b_false]
    assert simulate_patched_block(map_block["block_va"], patched_map_insns, 0x33) == map_block["body3_va"]
    assert simulate_patched_block(map_block["block_va"], patched_map_insns, 0x34) == map_block["exit_va"]
    assert simulate_patched_block(map_block["block_va"], patched_map_insns, 0x99) == map_block["exit_va"]
    print(
        f"[PASS] isFolder1x2Or2x1Mapping 0x34(2x1) divert verified (0x33/1x2 untouched): "
        f"bne34={hex(map_block['bne_va'])} -> false={hex(map_block['exit_va'])} (b={hex(b_false)})"
    )

    f_va, f_sz = syms["FolderAnimController.isBigFolderExactlyFull"]
    found_full = {}
    full_35_body = None
    full_2x1_block = None
    for p in range(f_va, f_va + f_sz - 4, 4):
        w = read_u32(data, p)
        wn = read_u32(data, p + 4)
        for item_type, smi in [(0x15, 0x8), (0x16, 0x12), (0x35, 0x14)]:
            if item_type not in found_full and is_cmp_x_imm12(w, item_type):
                if item_type == 0x35:
                    tgt = decode_bcond_target(p + 4, wn, 0x0)
                    if tgt is not None and p < tgt < f_va + f_sz:
                        full_35_body = tgt
                for q in range(p + 4, min(p + 84, f_va + f_sz), 4):
                    if read_u32(data, q) == encode_cmp_w0(smi):
                        found_full[item_type] = q
                        break
        if full_2x1_block is None and is_cmp_x_imm12(w, 0x33):
            full_2x1_block = match_type33_34_block(data, f_va, f_sz, p)
    assert set(found_full.keys()) == {0x15, 0x16, 0x35}, f"Missing exact-full sites: {found_full}"
    assert full_35_body is not None and full_2x1_block is not None
    full_beq8 = encode_beq(full_2x1_block["block_va"] + 4, full_35_body)
    patched_full_insns = [full_2x1_block["w2"], full_beq8, full_2x1_block["w0"], full_2x1_block["w3"]]
    assert simulate_patched_block(full_2x1_block["block_va"], patched_full_insns, 0x34) == full_35_body
    assert simulate_patched_block(full_2x1_block["block_va"], patched_full_insns, 0x33) == full_2x1_block["body3_va"]
    assert simulate_patched_block(full_2x1_block["block_va"], patched_full_insns, 0x99) == full_2x1_block["exit_va"]
    print(
        f"[PASS] isBigFolderExactlyFull sites: { {hex(k): hex(v) for k, v in found_full.items()} } "
        f"block33_34={hex(full_2x1_block['block_va'])} divert34->{hex(full_35_body)}(beq={hex(full_beq8)}, 0x33->body3={hex(full_2x1_block['body3_va'])})"
    )

    l_va, l_sz = syms["FolderAnimController._initIconLoc"]
    loop36 = None
    br15 = br16 = None
    body35 = mov35 = cmp35 = None
    loc_2x1_block = None
    for p in range(l_va, l_va + l_sz - 12, 4):
        w = read_u32(data, p)
        wn = read_u32(data, p + 4)
        if loop36 is None and is_cmp_x_imm12(w, 0x36) and (wn & 0xFF00001F) == 0x54000000:
            loop36 = decode_bcond_target(p + 4, wn, 0x0)
        elif br15 is None and is_cmp_x_imm12(w, 0x15) and (wn & 0xFF00001F) == 0x54000001:
            br15 = p + 8
        elif br16 is None and is_cmp_x_imm12(w, 0x16) and (wn & 0xFF00001F) == 0x54000001:
            br16 = p + 8
        elif mov35 is None and is_cmp_x_imm12(w, 0x35):
            tgt = decode_bcond_target(p + 4, wn, 0x0)
            if tgt is not None and p < tgt < l_va + l_sz:
                body35 = tgt
            for q in range(p + 8, min(p + 120, l_va + l_sz), 4):
                qw = read_u32(data, q)
                if mov35 is None and qw == encode_mov_x(3, 9):
                    mov35 = q
                elif mov35 is not None and cmp35 is None and qw == encode_cmp_x(4, 10):
                    cmp35 = q
                    break
        elif loc_2x1_block is None and is_cmp_x_imm12(w, 0x33):
            loc_2x1_block = match_type33_34_block(data, l_va, l_sz, p)
    assert all(x is not None for x in (loop36, br15, br16, body35, mov35, cmp35, loc_2x1_block))
    br15_insn = encode_b(br15, loop36)
    br16_insn = encode_b(br16, loop36)
    loc_beq8 = encode_beq(loc_2x1_block["block_va"] + 4, body35)
    patched_loc_insns = [loc_2x1_block["w2"], loc_beq8, loc_2x1_block["w0"], loc_2x1_block["w3"]]
    assert simulate_patched_block(loc_2x1_block["block_va"], patched_loc_insns, 0x34) == body35
    assert simulate_patched_block(loc_2x1_block["block_va"], patched_loc_insns, 0x33) == loc_2x1_block["body3_va"]
    assert simulate_patched_block(loc_2x1_block["block_va"], patched_loc_insns, 0x99) == loc_2x1_block["exit_va"]
    print(
        f"[PASS] _initIconLoc sites: loop36={hex(loop36)} br15={hex(br15)}(b={hex(br15_insn)}) "
        f"br16={hex(br16)}(b={hex(br16_insn)}) mov35={hex(mov35)} cmp35={hex(cmp35)} "
        f"block33_34={hex(loc_2x1_block['block_va'])} divert34->{hex(body35)}(beq={hex(loc_beq8)}, 0x33->body3={hex(loc_2x1_block['body3_va'])})"
    )

    # 4. Verify all 5 ported static launcher tweaks (mirrors tweak_analyzer.cpp)
    verify_static_tweaks(data, syms)


def parse_pt_load_segments(buf: bytes):
    e_phoff = struct.unpack_from("<Q", buf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", buf, 54)
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", buf, off)
        if p_type == 1:
            segs.append({
                "vaddr": p_vaddr,
                "filesz": p_filesz,
                "memsz": p_memsz,
                "r": bool(p_flags & 4),
                "w": bool(p_flags & 2),
                "x": bool(p_flags & 1),
            })
    return segs


def decode_bl(pc: int, insn: int):
    if (insn & 0xFC000000) != 0x94000000:
        return None
    imm26 = insn & 0x03FFFFFF
    if imm26 & 0x02000000:
        imm26 -= 0x04000000
    return pc + (imm26 << 2)


def decode_tbz_tbnz(pc: int, insn: int):
    if (insn & 0x7E000000) != 0x36000000:
        return None
    is_tbnz = bool(insn & 0x01000000)
    bit = ((insn >> 26) & 0x20) | ((insn >> 19) & 0x1F)
    reg = insn & 0x1F
    imm14 = (insn >> 5) & 0x3FFF
    if imm14 & 0x2000:
        imm14 -= 0x4000
    return (is_tbnz, reg, bit, pc + (imm14 << 2))


def decode_ldur_w(insn: int):
    if (insn & 0xFFE00C00) != 0xB8400000:
        return None
    imm9 = (insn >> 12) & 0x1FF
    if imm9 & 0x100:
        imm9 -= 0x200
    return (insn & 0x1F, (insn >> 5) & 0x1F, imm9)


def decode_ldur_x(insn: int):
    if (insn & 0xFFE00C00) != 0xF8400000:
        return None
    imm9 = (insn >> 12) & 0x1FF
    if imm9 & 0x100:
        imm9 -= 0x200
    return (insn & 0x1F, (insn >> 5) & 0x1F, imm9)


def decode_stur_x(insn: int):
    if (insn & 0xFFE00C00) != 0xF8000000:
        return None
    imm9 = (insn >> 12) & 0x1FF
    if imm9 & 0x100:
        imm9 -= 0x200
    return (insn & 0x1F, (insn >> 5) & 0x1F, imm9)


def decode_ldur_d(insn: int):
    if (insn & 0xFFE00C00) != 0xFC400000:
        return None
    imm9 = (insn >> 12) & 0x1FF
    if imm9 & 0x100:
        imm9 -= 0x200
    return (insn & 0x1F, (insn >> 5) & 0x1F, imm9)


def is_x0_unused_after_bl(buf: bytes, bl_va: int) -> bool:
    for step in range(1, 7):
        w = read_u32(buf, bl_va + step * 4)
        if (w & 0xFC000000) == 0x94000000:
            return True
        if w == 0xD65F03C0:
            return False
        if (w & 0x7E000000) in (0x34000000, 0x36000000) or (w & 0xFC000000) == 0x14000000 or (w & 0xFF000010) == 0x54000000:
            return False
        if (w & 0xFFE0FFE0) == 0xAA0003E0:  # mov xD, xM
            rd, rm = w & 0x1F, (w >> 16) & 0x1F
            if rm == 0:
                return False
            if rd == 0:
                return True
            continue
        if (w & 0x1F800000) == 0x11000000:  # add/sub imm
            rn, rd = (w >> 5) & 0x1F, w & 0x1F
            if rn == 0:
                return False
            if not (w & 0x20000000) and rd == 0:
                return True
            continue
        ldx = decode_ldur_x(w) or decode_ldur_w(w)
        if ldx:
            rt, rn, _ = ldx
            if rn == 0:
                return False
            if rt == 0:
                return True
            continue
        if (w & 0xBFC00000) == 0xB9400000:
            t, n = w & 0x1F, (w >> 5) & 0x1F
            if n == 0:
                return False
            if t == 0:
                return True
            continue
        if (w & 0x7FE00000) == 0x52800000:
            if (w & 0x1F) == 0:
                return True
            continue
        if (w & 0xFFE00C00) in (0xF8000000, 0xB8000000) or (w & 0xBFC00000) == 0xB9000000:
            if (w & 0x1F) == 0 or ((w >> 5) & 0x1F) == 0:
                return False
            continue
        return False
    return False


def verify_static_tweaks(data: bytes, syms: dict):
    missing_t = [s for s in TWEAK_SYMBOLS if s not in syms]
    assert not missing_t, f"Missing tweak symbols: {missing_t}"
    print(f"[PASS] All {len(TWEAK_SYMBOLS)}/{len(TWEAK_SYMBOLS)} static-tweak symbols found in .gnu_debugdata")

    segs = parse_pt_load_segments(data)
    exec_segs = [s for s in segs if s["r"] and s["x"]]
    rodata_segs = [s for s in segs if s["r"] and not s["x"] and not s["w"]]
    assert exec_segs and rodata_segs, f"Unexpected PT_LOAD layout: {segs}"

    # 0. Probe isPad offset from _isPadDevice (must match return epilogue `mov x0, xR; mov x15, x29; ldp; ret`)
    ip_va, ip_sz = syms["_isPadDevice"]
    is_pad_off = None
    for p in range(ip_va, ip_va + ip_sz - 20, 4):
        ldw = decode_ldur_w(read_u32(data, p))
        w1 = read_u32(data, p + 4)
        w2 = read_u32(data, p + 8)
        if ldw and ldw[2] > 0 and (w1 & 0xFFE0FC00) == 0x8B008000 and (w1 & 0x1F) == ldw[0]:
            moved = (w2 & 0xFFE0FFE0) == 0xAA0003E0 and (w2 & 0x1F) == 0 and ((w2 >> 16) & 0x1F) == ldw[0]
            epi_va = p + 12 if moved else p + 8
            if epi_va + 12 <= ip_va + ip_sz and read_u32(data, epi_va + 8) == 0xD65F03C0:
                is_pad_off = ldw[2]
                break
    assert is_pad_off == 0xE7, f"Expected isPad offset 0xe7, got {is_pad_off}"
    print(f"[PASS] Probed Dart env: bool_bit=4, true=+0x20, false=+0x30, isPad_off={hex(is_pad_off)}")

    # 1. Wallpaper zoom
    uw_va, uw_sz = syms["DeviceLevelUtils.useWallpaperAnim"]
    assert uw_sz >= 24 and read_u32(data, uw_va) == 0xA9BF79FD and read_u32(data, uw_va + 4) == 0xAA0F03FD
    assert not has_internal_branch_into_range(data, uw_va, uw_sz, uw_va + 4, uw_va + 8)
    sc_va, _ = syms["WallpaperSceneAnimator._sendCommand"]
    ut_va, _ = syms["WallpaperUtils.sendWallpaperCommand"]
    sc_hits, ut_hits = [], []
    for s in exec_segs:
        for va in range(s["vaddr"], s["vaddr"] + s["filesz"] - 3, 4):
            tgt = decode_bl(va, read_u32(data, va))
            if tgt == sc_va and is_x0_unused_after_bl(data, va):
                sc_hits.append(va)
            elif tgt == ut_va and is_x0_unused_after_bl(data, va):
                ut_hits.append(va)
    assert len(sc_hits) == 5, f"Expected 5 _sendCommand callers, got {len(sc_hits)}: {[hex(x) for x in sc_hits]}"
    assert len(ut_hits) == 2, f"Expected 2 sendWallpaperCommand callers, got {len(ut_hits)}: {[hex(x) for x in ut_hits]}"

    bs_va, bs_sz = syms["LauncherBlurGetxController.blurScaleRatio="]
    assert 8 <= bs_sz <= 0x180, f"Unexpected blurScaleRatio= size: {hex(bs_sz)}"
    spill_hits = []
    for p in range(bs_va, bs_va + bs_sz, 4):
        w = read_u32(data, p)
        if (w & 0xFFE00C00) == 0xFC000000 and (w & 0x1F) == 0 and ((w >> 5) & 0x1F) == 29:
            imm9 = (w >> 12) & 0x1FF
            if imm9 & 0x100:
                imm9 -= 0x200
            spill_hits.append((p, imm9))
    assert len(spill_hits) == 1 and spill_hits[0][0] <= bs_va + 0x20, f"Expected unique stur d0,[x29,#slot], got {spill_hits}"
    spill_va, spill_imm9 = spill_hits[0]
    bs_reloads = []
    for p in range(spill_va + 4, bs_va + bs_sz, 4):
        ldd = decode_ldur_d(read_u32(data, p))
        if ldd and ldd[1] == 29 and ldd[2] == spill_imm9:
            bs_reloads.append((p, ldd[0]))
    assert len(bs_reloads) == 1, f"Expected 1 blurScaleRatio= reload, got {bs_reloads}"
    print(
        f"[PASS] Tweak[wallpaper_zoom]: useWallpaperAnim={hex(uw_va)}, _sendCommand={len(sc_hits)} callers, "
        f"sendWallpaperCommand={len(ut_hits)} callers, blurScaleRatio={hex(bs_reloads[0][0])}(d{bs_reloads[0][1]}->0.0)"
    )

    # 2. Share menu
    sv_va, sv_sz = syms["ValidShareAppShortcutMenu.isValid"]
    last_ret_false = None
    for p in range(sv_va, sv_va + sv_sz - 4, 4):
        if read_u32(data, p) == 0x9100C2C0 and (read_u32(data, p + 4) >> 26) == 0x5:
            last_ret_false = p
    assert last_ret_false is not None, "isValid return-false site not found"

    sc2_va, sc2_sz = syms["ValidShareAppShortcutMenu.onItemClick"]
    pref_va, _ = syms["PreferenceUtils.getBoolean"]
    gates = []
    for p in range(sc2_va, sc2_va + sc2_sz, 4):
        tb = decode_tbz_tbnz(p, read_u32(data, p))
        if tb and tb[0] and tb[2] == 4:
            gates.append(p)
    assert len(gates) >= 2, f"Expected >=2 tbnz gates in onItemClick, got {gates}"
    assert any(decode_bl(q, read_u32(data, q)) == pref_va for q in range(gates[1] + 4, min(sc2_va + sc2_sz, gates[1] + 0x28), 4))
    assert not has_internal_branch_into_range(data, sc2_va, sc2_sz, gates[0], gates[0] + 4)

    cont_va = next((p for p in range(sc2_va + sc2_sz, sc2_va + sc2_sz + 20, 4) if read_u32(data, p) == 0xA9BF79FD), None)
    assert cont_va is not None, "onItemClick continuation prologue not found"
    disc_gate = None
    for p in range(cont_va, cont_va + 0x100, 4):
        tb = decode_tbz_tbnz(p, read_u32(data, p))
        if tb and tb[0] and tb[2] == 4 and p < tb[3] <= cont_va + 0x100:
            disc_gate = p
            break
    assert disc_gate is not None, "Disclaimer gate not found in continuation"
    sa_va, _ = syms["ValidShareAppShortcutMenu.shareApk"]
    assert any(decode_bl(q, read_u32(data, q)) == sa_va for q in range(disc_gate + 4, cont_va + 0x100, 4))

    send_hits = []
    for s in rodata_segs:
        seg_slice = data[s["vaddr"] : s["vaddr"] + s["filesz"]]
        pos = 0
        while True:
            idx = seg_slice.find(ORIG_SEND_ACTION, pos)
            if idx < 0:
                break
            send_hits.append(s["vaddr"] + idx)
            pos = idx + 1
    assert len(send_hits) == 1, f"Expected unique android.intent.action.SEND in .rodata, got {send_hits}"
    print(
        f"[PASS] Tweak[share_menu]: isValid={hex(last_ret_false)}, onItemClick={hex(gates[0])}->{hex(gates[1]+4)}, "
        f"disclaimer={hex(disc_gate)}, rodata_SEND={hex(send_hits[0])} -> {BRIDGE_SHARE_ACTION.decode()}"
    )

    # 3. Pad BigFolder 7 layouts
    pad_fns = [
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
    ]
    pad_patch_total = 0
    for fn in pad_fns:
        fva, fsz = syms[fn]
        reg_taint = [0] * 32
        slot_taint = {}
        hits = 0
        for p in range(fva, fva + fsz, 4):
            w = read_u32(data, p)
            ldw = decode_ldur_w(w)
            if ldw:
                reg_taint[ldw[0]] = 1 if ldw[2] == is_pad_off else 0
                continue
            if (w & 0xFFE0FC00) == 0x8B008000 and ((w >> 16) & 0x1F) >= 24:
                reg_taint[w & 0x1F] = reg_taint[(w >> 5) & 0x1F]
                continue
            if (w & 0xFFE0FFE0) == 0xAA0003E0:
                reg_taint[w & 0x1F] = reg_taint[(w >> 16) & 0x1F]
                continue
            stx = decode_stur_x(w)
            if stx and stx[1] == 29:
                if reg_taint[stx[0]]:
                    slot_taint[stx[2]] = reg_taint[stx[0]]
                else:
                    slot_taint.pop(stx[2], None)
                continue
            ldx = decode_ldur_x(w)
            if ldx:
                reg_taint[ldx[0]] = slot_taint.get(ldx[2], 0) if ldx[1] == 29 else 0
                continue
            if (w & 0xFFC0FC00) == 0xD2400000 and ((64 - ((w >> 16) & 0x3F)) & 0x3F) == 4:
                rd, rn = w & 0x1F, (w >> 5) & 0x1F
                if reg_taint[rn] == 1:
                    hits += 1
                reg_taint[rd] = 0
                continue
            tb = decode_tbz_tbnz(p, w)
            if tb and tb[2] == 4 and reg_taint[tb[1]] == 1:
                # Skip pure FP constant gates (e.g. _buildPreviewAndSelector @ 0x123f01c), capping target arm at merge_va
                def arm_pure_fp(start_va, stop_va):
                    has_fp = False
                    merge_va = None
                    for q in range(start_va, min(stop_va, start_va + 32), 4):
                        qw = read_u32(data, q)
                        if qw == 0xD65F03C0:
                            break
                        if (qw & 0xFC000000) == 0x14000000:
                            merge_va = decode_any_pcrel_branch_target(q, qw)
                            break
                        if (qw & 0xFC000000) == 0x94000000 or (qw & 0xFFFFFC1F) == 0xD63F0000:
                            return False, None
                        if (qw & 0x7FE00000) == 0x52800000 or (qw & 0xFF8003E0) == 0x910002C0:
                            return False, None
                        if (qw & 0xFFC00000) == 0xFD400000 or (qw & 0xFFE00C00) == 0xFC400000:
                            has_fp = True
                    return has_fp, merge_va
                fall_stop = tb[3] if p + 4 < tb[3] < fva + fsz else fva + fsz
                ok_fall, merge_va = arm_pure_fp(p + 4, fall_stop)
                target_stop = merge_va if (merge_va is not None and tb[3] < merge_va <= fva + fsz) else fva + fsz
                ok_tgt, _ = arm_pure_fp(tb[3], target_stop) if ok_fall else (False, None)
                if not (ok_fall and ok_tgt):
                    hits += 1
                continue
            if (w & 0xFC000000) == 0x94000000 or (w & 0xFFFFFC1F) == 0xD63F0000:
                for r in range(19):
                    reg_taint[r] = 0
                continue
            op0 = (w >> 25) & 0xF
            d = w & 0x1F
            if (op0 & 0x5) == 0x4:
                if not ((w >> 26) & 1):
                    if (w & 0x3A400000) == 0x28400000:
                        rt2 = (w >> 10) & 0x1F
                        if d < 31:
                            reg_taint[d] = 0
                        if rt2 < 31:
                            reg_taint[rt2] = 0
                    elif (w & 0x3B000000) == 0x18000000 or ((w & 0x3A000000) == 0x38000000 and ((w >> 22) & 0x3) != 0):
                        if d < 31:
                            reg_taint[d] = 0
            elif (op0 & 0xE) == 0x8 or (op0 & 0x7) == 0x5:
                if d < 31:
                    reg_taint[d] = 0
        assert hits >= 1, f"Expected >=1 isPad patch in {fn}, got 0"
        pad_patch_total += hits
    print(f"[PASS] Tweak[pad_big_folder]: all {len(pad_fns)}/{len(pad_fns)} functions matched ({pad_patch_total} total patch sites)")

    # 4. Disable folder corner drag resize
    wf_va, wf_sz = syms["WidgetFactory.buildWidget"]
    cd_va, _ = syms["FolderHelper.supportCornerDrag"]
    corner_hits = []
    for p in range(wf_va, wf_va + wf_sz - 8, 4):
        if decode_bl(p, read_u32(data, p)) == cd_va:
            tb = decode_tbz_tbnz(p + 4, read_u32(data, p + 4))
            if tb and not tb[0] and tb[1] == 0 and tb[2] == 4:
                for q in range(tb[3], min(wf_va + wf_sz - 4, tb[3] + 20), 4):
                    ldx = decode_ldur_x(read_u32(data, q))
                    tb2 = decode_tbz_tbnz(q + 4, read_u32(data, q + 4))
                    if ldx and ldx[1] == 29 and tb2 and tb2[0] and tb2[1] == ldx[0] and tb2[2] == 4:
                        corner_hits.append(q + 4)
                        break
    assert len(corner_hits) == 1, f"Expected 1 corner-drag wrap gate, got {corner_hits}"
    print(f"[PASS] Tweak[no_corner_drag]: WidgetFactory.buildWidget wrap gate @ {hex(corner_hits[0])} -> nop")

    # 5. Folder columns per row (1..16) + square icon fix
    gc_va, gc_sz = syms["GridController.init"]
    col_writes = []
    for p in range(gc_va, gc_va + gc_sz - 4, 4):
        w = read_u32(data, p)
        if (w & 0xFFE00000) == 0xD2800000:
            imm16, rd = (w >> 5) & 0xFFFF, w & 0x1F
            if (imm16 & 1) == 0 and 2 <= imm16 <= 32 and rd < 31:
                for q in range(p + 4, min(gc_va + gc_sz, p + 24), 4):
                    sw = read_u32(data, q)
                    if (sw & 0xFFC00000) == 0xF9000000 and (sw & 0x1F) == rd:
                        col_writes.append((p, rd, q))
                        break
    assert len(col_writes) == 1, f"Expected 1 folderColumnCount write in GridController.init, got {col_writes}"
    mov_va, rd, str_va = col_writes[0]
    gate_va = None
    for back in range(1, 29):
        q = str_va - back * 4
        if q < gc_va:
            break
        bw = read_u32(data, q)
        if (bw & 0xFF000010) == 0x54000000:
            imm19 = (bw >> 5) & 0x7FFFF
            if imm19 & 0x40000:
                imm19 -= 0x80000
            if q + (imm19 << 2) == str_va + 4:
                gate_va = q
                break
    assert gate_va is not None, "GridController.init device gate not found"

    fi_va, fi_sz = syms["FolderIconGetxController.folderIconSize"]
    sq_pairs = []
    for p in range(fi_va, fi_va + fi_sz - 4, 4):
        tgt = decode_bl(p, read_u32(data, p))
        ldd = decode_ldur_d(read_u32(data, p + 4))
        if tgt is not None and ldd and ldd[0] == 0 and ldd[1] == 0 and ldd[2] > 0:
            sq_pairs.append((tgt, p + 4, ldd[2]))
    assert len(sq_pairs) == 2 and sq_pairs[0][0] == sq_pairs[1][0] and sq_pairs[0][2] != sq_pairs[1][2]
    print(
        f"[PASS] Tweak[folder_columns]: mov={hex(mov_va)}(x{rd}), str={hex(str_va)}, "
        f"gate={hex(gate_va)}->{hex(mov_va)}, square_fix={hex(sq_pairs[1][1])}(#{hex(sq_pairs[1][2])}->#{hex(sq_pairs[0][2])})"
    )


def verify_built_so(so_path: str, objdump_path: str):
    assert os.path.isfile(so_path), f"Built .so not found: {so_path}"
    so_bytes = open(so_path, "rb").read()
    assert BRIDGE_SHARE_ACTION in so_bytes, f"{BRIDGE_SHARE_ACTION!r} missing from built .so!"
    assert ORIG_SEND_ACTION in so_bytes, f"{ORIG_SEND_ACTION!r} missing from built .so!"
    assert b"LauncherBlurGetxController.blurScaleRatio=" in so_bytes, "blurScaleRatio= symbol string missing from built .so!"
    dynsym = subprocess.check_output([objdump_path, "-T", so_path], text=True)
    assert "native_init" in dynsym, "native_init is not exported in .dynsym!"
    print(f"[PASS] {os.path.basename(so_path)} exports native_init, embeds blurScaleRatio= and bridge action {BRIDGE_SHARE_ACTION.decode()}")

    # Verify our Dart leaf stubs disassemble to exact minimal AArch64 instructions
    dis = subprocess.check_output(
        [
            objdump_path,
            "-d",
            "--disassemble-symbols=bigfolder_stub_int_4,bigfolder_stub_int_15,bigfolder_stub_int_19,bigfolder_stub_int_7,bigfolder_stub_int_11,bigfolder_stub_edge_4x4,bigfolder_get_strategy_trampoline",
            so_path,
        ],
        text=True,
    )
    for expected in [
        "mov\tx0, #0x4",
        "mov\tx0, #0xf",
        "mov\tx0, #0x13",
        "mov\tx0, #0x7",
        "mov\tx0, #0xb",
        "ldr\td0,",
        "stp\tq30, q31",
        "ldp\tq30, q31",
        "br\tx16",
    ]:
        assert expected in dis, f"Expected instruction `{expected}` missing in built .so!\n{dis}"
    print("[PASS] Built AArch64 Dart-ABI leaf stubs and full q0..q31 trampoline verified via llvm-objdump")


if __name__ == "__main__":
    libapp_arg = sys.argv[1]
    verify_libapp(libapp_arg)
    if len(sys.argv) >= 4:
        verify_built_so(sys.argv[2], sys.argv[3])
