#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

#include "bigfolder_config.h"
#include "elf_debugdata.h"

namespace bigfolder {

inline constexpr const char kOriginalSendAction[] = "android.intent.action.SEND";
inline constexpr const char kBridgeShareAction[] = "com.bigfolder.SHARE_APP_V1";
static_assert(sizeof(kOriginalSendAction) == sizeof(kBridgeShareAction),
              "Bridge share action must match android.intent.action.SEND length exactly");
static_assert(sizeof(kOriginalSendAction) - 1 == 26);

struct DartEnv {
    bool valid = false;
    uint32_t bool_bit = 4;      // bit index distinguishing Dart true vs false (0x20 vs 0x30 -> bit 4)
    uint32_t null_reg = 22;     // Dart Null register (x22)
    uint32_t true_off = 0x20;   // add xD, x22, #0x20 -> Dart true (bit 4 == 0)
    uint32_t false_off = 0x30;  // add xD, x22, #0x30 -> Dart false (bit 4 == 1)
    int32_t is_pad_offset = 0;  // ldur wR, [x?, #is_pad_offset] (e.g. 0xe7)
};

enum class TweakFeature : uint8_t {
    kWallpaperZoom = 0,
    kShareMenu = 1,
    kPadBigFolder = 2,
    kNoCornerDrag = 3,
    kFolderColumns = 4,
};

struct CodePatch {
    uint64_t va = 0;
    uint32_t expected_orig = 0;
    uint32_t replacement = 0;
    TweakFeature feature = TweakFeature::kWallpaperZoom;
    const char* tag = "";
};

struct RodataPatch {
    uint64_t va = 0;
    std::string expected_orig;
    std::string replacement;
    TweakFeature feature = TweakFeature::kShareMenu;
    const char* tag = "";
};

struct FeaturePlanStatus {
    bool requested = false;
    bool ok = false;
    int patch_count = 0;
    std::string detail;
};

struct TweakPlan {
    DartEnv env {};
    std::vector<CodePatch> code_patches;
    std::vector<RodataPatch> rodata_patches;

    FeaturePlanStatus wallpaper_zoom {};
    FeaturePlanStatus share_menu {};
    FeaturePlanStatus pad_big_folder {};
    FeaturePlanStatus no_corner_drag {};
    FeaturePlanStatus folder_columns {};
};

// Returns all `.gnu_debugdata` symbol names required by the 5 static launcher tweaks.
const std::unordered_set<std::string>& RequiredTweakSymbols();

// Probes Dart AOT boolean representation & `isPad` field offset, then builds verified
// instruction & rodata patch plans for every enabled tweak in `cfg`.
// Safe to call both on-device (mapped ELF at `elf_base` + PT_LOAD segments) and in host tests.
bool BuildTweakPlan(
    const uint8_t* elf_base,
    size_t elf_mapped_size,
    const std::vector<ElfSegment>& segments,
    const SymbolMap& syms,
    const BigFolderConfig& cfg,
    TweakPlan* out);

}  // namespace bigfolder
