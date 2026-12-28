#include "bigfolder_config.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <vector>

#ifdef __ANDROID__
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace bigfolder {

namespace {

std::vector<std::string> ResolveConfigPaths() {
    unsigned int user_id = 0;
#ifdef __ANDROID__
    user_id = static_cast<unsigned int>(getuid()) / 100000u;
#endif
    const std::string uid_str = std::to_string(user_id);
    return {
        "/data/user_de/" + uid_str + "/com.miui.home/files/hyperos_bigfolder.cfg",
        "/data/user/" + uid_str + "/com.miui.home/files/hyperos_bigfolder.cfg",
        "/storage/emulated/" + uid_str + "/Android/media/com.healer.hyperos.bigfolder/hyperos_bigfolder.cfg",
        "/data/local/tmp/hyperos_bigfolder.cfg",
    };
}

bool IsMiuiHomeFilesPath(const std::string& path) {
    return path.find("/com.miui.home/files/") != std::string::npos;
}

double ClampFinite(double v, double lo, double hi, double fallback) {
    if (!std::isfinite(v)) return fallback;
    return std::clamp(v, lo, hi);
}

std::string Trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        --end;
    }
    return s.substr(start, end - start);
}

bool TryParseBool(const std::string& v, bool* out) {
    if (v == "1" || v == "true" || v == "TRUE" || v == "yes") {
        *out = true;
        return true;
    }
    if (v == "0" || v == "false" || v == "FALSE" || v == "no") {
        *out = false;
        return true;
    }
    return false;
}

bool TryParseDouble(const std::string& v, double* out) {
    if (v.empty()) return false;
    char* end = nullptr;
    double parsed = std::strtod(v.c_str(), &end);
    if (end == v.c_str() || *end != '\0' || !std::isfinite(parsed)) return false;
    *out = parsed;
    return true;
}

bool TryParsePositiveInt(const std::string& v) {
    if (v.empty()) return false;
    char* end = nullptr;
    long parsed = std::strtol(v.c_str(), &end, 10);
    return end != v.c_str() && *end == '\0' && parsed > 0;
}

bool TryParseInt32(const std::string& v, int32_t* out) {
    if (v.empty()) return false;
    char* end = nullptr;
    long parsed = std::strtol(v.c_str(), &end, 10);
    if (end == v.c_str() || *end != '\0' || parsed < -100000 || parsed > 100000) return false;
    *out = static_cast<int32_t>(parsed);
    return true;
}

void EnsureValidFourColumnBudget(double& edge, double& inner) {
    // Remaining width fraction for 4 icons = 1.0 - 2*edge - 3*inner.
    // Guarantee at least 35% of folder width stays available for the 4 icons.
    const double used = 2.0 * edge + 3.0 * inner;
    if (used > 0.65) {
        const double scale = 0.65 / used;
        edge *= scale;
        inner *= scale;
    }
}

}  // namespace

void BigFolderConfig::Sanitize() {
    edge_4x4 = ClampFinite(edge_4x4, 0.015, 0.140, 0.042);
    inner_4x4 = ClampFinite(inner_4x4, 0.008, 0.100, 0.026);
    small_4x4 = ClampFinite(small_4x4, 0.005, 0.050, 0.012);
    EnsureValidFourColumnBudget(edge_4x4, inner_4x4);

    edge_4x2 = ClampFinite(edge_4x2, 0.015, 0.140, 0.028);
    inner_4x2 = ClampFinite(inner_4x2, 0.008, 0.100, 0.022);
    small_4x2 = ClampFinite(small_4x2, 0.005, 0.050, 0.012);
    EnsureValidFourColumnBudget(edge_4x2, inner_4x2);

    folder_columns = std::clamp(folder_columns, 1, 16);
}

bool TryParseConfigText(const std::string& text, BigFolderConfig* out) {
    BigFolderConfig cfg;
    size_t valid_keys = 0;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        std::string trimmed = Trim(line);
        if (trimmed.empty() || trimmed[0] == '#') continue;
        size_t eq = trimmed.find('=');
        if (eq == std::string::npos) continue;
        std::string key = Trim(trimmed.substr(0, eq));
        std::string val = Trim(trimmed.substr(eq + 1));

        bool bval = false;
        double dval = 0.0;
        if (key == "version") {
            // Header metadata only; require at least one real setting key so a truncated
            // "version=1" file never shadows a valid older config with defaults.
            (void)TryParsePositiveInt(val);
        } else if (key == "enabled") {
            if (TryParseBool(val, &bval)) {
                cfg.enabled = bval;
                ++valid_keys;
            }
        } else if (key == "enable_4x4") {
            if (TryParseBool(val, &bval)) {
                cfg.enable_4x4 = bval;
                ++valid_keys;
            }
        } else if (key == "target_4x4") {
            if (val == "2x2Grid9") {
                cfg.target_4x4 = Target4x4Slot::k2x2Grid9;
                ++valid_keys;
            } else if (val == "2x2Grid4") {
                cfg.target_4x4 = Target4x4Slot::k2x2Grid4;
                ++valid_keys;
            }
        } else if (key == "enable_4x2") {
            if (TryParseBool(val, &bval)) {
                cfg.enable_4x2 = bval;
                ++valid_keys;
            }
        } else if (key == "map_4x2grid10") {
            if (TryParseBool(val, &bval)) {
                cfg.map_4x2grid10 = bval;
                ++valid_keys;
            }
        } else if (key == "map_2x1grid10") {
            if (TryParseBool(val, &bval)) {
                cfg.map_2x1grid10 = bval;
                ++valid_keys;
            }
        } else if (key == "map_2x1") {
            if (TryParseBool(val, &bval)) {
                cfg.map_2x1 = bval;
                ++valid_keys;
            }
        } else if (key == "edge_4x4") {
            if (TryParseDouble(val, &dval)) {
                cfg.edge_4x4 = dval;
                ++valid_keys;
            }
        } else if (key == "inner_4x4") {
            if (TryParseDouble(val, &dval)) {
                cfg.inner_4x4 = dval;
                ++valid_keys;
            }
        } else if (key == "small_4x4") {
            if (TryParseDouble(val, &dval)) {
                cfg.small_4x4 = dval;
                ++valid_keys;
            }
        } else if (key == "edge_4x2") {
            if (TryParseDouble(val, &dval)) {
                cfg.edge_4x2 = dval;
                ++valid_keys;
            }
        } else if (key == "inner_4x2") {
            if (TryParseDouble(val, &dval)) {
                cfg.inner_4x2 = dval;
                ++valid_keys;
            }
        } else if (key == "small_4x2") {
            if (TryParseDouble(val, &dval)) {
                cfg.small_4x2 = dval;
                ++valid_keys;
            }
        } else if (key == "patch_anim") {
            if (TryParseBool(val, &bval)) {
                cfg.patch_anim = bval;
                ++valid_keys;
            }
        } else if (key == "disable_wallpaper_zoom") {
            if (TryParseBool(val, &bval)) {
                cfg.disable_wallpaper_zoom = bval;
                ++valid_keys;
            }
        } else if (key == "enable_share_menu") {
            if (TryParseBool(val, &bval)) {
                cfg.enable_share_menu = bval;
                ++valid_keys;
            }
        } else if (key == "force_pad_big_folder") {
            if (TryParseBool(val, &bval)) {
                cfg.force_pad_big_folder = bval;
                ++valid_keys;
            }
        } else if (key == "disable_folder_corner_drag") {
            if (TryParseBool(val, &bval)) {
                cfg.disable_folder_corner_drag = bval;
                ++valid_keys;
            }
        } else if (key == "enable_folder_columns") {
            if (TryParseBool(val, &bval)) {
                cfg.enable_folder_columns = bval;
                ++valid_keys;
            }
        } else if (key == "folder_columns") {
            int32_t ival = 0;
            if (TryParseInt32(val, &ival)) {
                cfg.folder_columns = ival;
                ++valid_keys;
            }
        }
    }
    cfg.Sanitize();
    if (out) *out = cfg;
    return valid_keys > 0;
}

BigFolderConfig ParseConfigText(const std::string& text) {
    BigFolderConfig cfg;
    TryParseConfigText(text, &cfg);
    return cfg;
}

std::string SerializeConfigText(const BigFolderConfig& cfg_in) {
    BigFolderConfig cfg = cfg_in;
    cfg.Sanitize();
    char buf[768];
    std::snprintf(
        buf,
        sizeof(buf),
        "version=1\n"
        "enabled=%d\n"
        "enable_4x4=%d\n"
        "target_4x4=%s\n"
        "enable_4x2=%d\n"
        "map_4x2grid10=%d\n"
        "map_2x1grid10=%d\n"
        "map_2x1=%d\n"
        "edge_4x4=%.4f\n"
        "inner_4x4=%.4f\n"
        "small_4x4=%.4f\n"
        "edge_4x2=%.4f\n"
        "inner_4x2=%.4f\n"
        "small_4x2=%.4f\n"
        "patch_anim=%d\n"
        "disable_wallpaper_zoom=%d\n"
        "enable_share_menu=%d\n"
        "force_pad_big_folder=%d\n"
        "disable_folder_corner_drag=%d\n"
        "enable_folder_columns=%d\n"
        "folder_columns=%d\n",
        cfg.enabled ? 1 : 0,
        cfg.enable_4x4 ? 1 : 0,
        cfg.target_4x4 == Target4x4Slot::k2x2Grid9 ? "2x2Grid9" : "2x2Grid4",
        cfg.enable_4x2 ? 1 : 0,
        cfg.map_4x2grid10 ? 1 : 0,
        cfg.map_2x1grid10 ? 1 : 0,
        cfg.map_2x1 ? 1 : 0,
        cfg.edge_4x4,
        cfg.inner_4x4,
        cfg.small_4x4,
        cfg.edge_4x2,
        cfg.inner_4x2,
        cfg.small_4x2,
        cfg.patch_anim ? 1 : 0,
        cfg.disable_wallpaper_zoom ? 1 : 0,
        cfg.enable_share_menu ? 1 : 0,
        cfg.force_pad_big_folder ? 1 : 0,
        cfg.disable_folder_corner_drag ? 1 : 0,
        cfg.enable_folder_columns ? 1 : 0,
        cfg.folder_columns);
    return std::string(buf);
}

BigFolderConfig LoadConfigFromPaths(
    const std::vector<std::string>& paths,
    std::string* source_path_out) {
    bool found = false;
    time_t best_mtime = 0;
    bool best_is_home = false;
    BigFolderConfig best_cfg;
    std::string best_path;

    constexpr off_t kMaxConfigBytes = 64 * 1024;
    for (const std::string& path : paths) {
        struct stat st {};
        if (stat(path.c_str(), &st) != 0) continue;
        if (!S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > kMaxConfigBytes) continue;

        std::ifstream ifs(path);
        if (!ifs.is_open()) continue;
        std::ostringstream oss;
        oss << ifs.rdbuf();
        std::string content = oss.str();
        if (content.empty()) continue;

        BigFolderConfig candidate_cfg;
        if (!TryParseConfigText(content, &candidate_cfg)) continue;

        const time_t cand_mtime = st.st_mtime;
        const bool cand_is_home = IsMiuiHomeFilesPath(path);

        bool take = false;
        if (!found) {
            take = true;
        } else if (cand_mtime > best_mtime) {
            take = true;
        } else if (cand_mtime == best_mtime && cand_is_home && !best_is_home) {
            take = true;
        }

        if (take) {
            found = true;
            best_mtime = cand_mtime;
            best_is_home = cand_is_home;
            best_cfg = candidate_cfg;
            best_path = path;
        }
    }

    if (found) {
        if (source_path_out) *source_path_out = best_path;
        return best_cfg;
    }

    if (source_path_out) *source_path_out = "defaults";
    BigFolderConfig cfg;
    cfg.Sanitize();
    return cfg;
}

#ifdef __ANDROID__
void MirrorConfigToDePath(
    const std::string& de_path,
    const BigFolderConfig& cfg,
    const struct timespec* preserve_mtime) {
    const size_t slash = de_path.find_last_of('/');
    if (slash != std::string::npos && slash > 0) {
        const std::string parent = de_path.substr(0, slash);
        if (mkdir(parent.c_str(), 0700) != 0 && errno != EEXIST) {
            return;
        }
    }

    const std::string serialized = SerializeConfigText(cfg);
    {
        std::ifstream existing_ifs(de_path, std::ios::binary);
        if (existing_ifs.is_open()) {
            std::ostringstream oss;
            oss << existing_ifs.rdbuf();
            if (oss.str() == serialized) {
                return;
            }
        }
    }

    const std::string tmp_path = de_path + ".tmp";
    bool written = false;
    {
        std::ofstream tmp_ofs(tmp_path, std::ios::trunc | std::ios::binary);
        if (tmp_ofs.is_open()) {
            tmp_ofs.write(serialized.data(), static_cast<std::streamsize>(serialized.size()));
            tmp_ofs.flush();
            written = tmp_ofs.good();
        }
    }

    bool committed = false;
    if (written && std::rename(tmp_path.c_str(), de_path.c_str()) == 0) {
        committed = true;
    } else {
        std::remove(tmp_path.c_str());
        std::ofstream dst_ofs(de_path, std::ios::trunc | std::ios::binary);
        if (dst_ofs.is_open()) {
            dst_ofs.write(serialized.data(), static_cast<std::streamsize>(serialized.size()));
            dst_ofs.flush();
            committed = dst_ofs.good();
        }
    }

    if (committed && preserve_mtime != nullptr) {
        const struct timespec times[2] = {*preserve_mtime, *preserve_mtime};
        (void)utimensat(AT_FDCWD, de_path.c_str(), times, 0);
    }
}
#endif

BigFolderConfig LoadConfigFromDisk(std::string* source_path_out) {
    const std::vector<std::string> paths = ResolveConfigPaths();
    std::string loaded_source;
    BigFolderConfig cfg = LoadConfigFromPaths(paths, &loaded_source);

#ifdef __ANDROID__
    if (!paths.empty() && loaded_source != "defaults" && loaded_source != paths[0]) {
        struct stat src_st {};
        if (stat(loaded_source.c_str(), &src_st) == 0) {
            MirrorConfigToDePath(paths[0], cfg, &src_st.st_mtim);
        } else {
            MirrorConfigToDePath(paths[0], cfg, nullptr);
        }
    }
#endif

    if (source_path_out) *source_path_out = loaded_source;
    return cfg;
}

}  // namespace bigfolder
