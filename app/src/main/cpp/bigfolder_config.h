#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace bigfolder {

enum class Target4x4Slot : uint8_t {
    k2x2Grid4 = 0,
    k2x2Grid9 = 1,
};

struct BigFolderConfig {
    bool enabled = true;

    bool enable_4x4 = true;
    Target4x4Slot target_4x4 = Target4x4Slot::k2x2Grid4;

    bool enable_4x2 = true;
    bool map_4x2grid10 = true;
    bool map_2x1grid10 = true;
    bool map_2x1 = true;

    double edge_4x4 = 0.042;
    double inner_4x4 = 0.026;
    double small_4x4 = 0.012;

    double edge_4x2 = 0.028;
    double inner_4x2 = 0.022;
    double small_4x2 = 0.012;

    bool patch_anim = true;

    // Ported HomeTweaks features (5 user-confirmed standalone launcher tweaks)
    bool disable_wallpaper_zoom = true;
    bool enable_share_menu = true;
    bool force_pad_big_folder = true;
    bool disable_folder_corner_drag = true;
    bool enable_folder_columns = true;
    int32_t folder_columns = 4;  // valid range: 1..16

    void Sanitize();
};

bool TryParseConfigText(const std::string& text, BigFolderConfig* out);
BigFolderConfig ParseConfigText(const std::string& text);
std::string SerializeConfigText(const BigFolderConfig& cfg);
BigFolderConfig LoadConfigFromPaths(
    const std::vector<std::string>& paths,
    std::string* source_path_out = nullptr);
BigFolderConfig LoadConfigFromDisk(std::string* source_path_out = nullptr);

}  // namespace bigfolder
