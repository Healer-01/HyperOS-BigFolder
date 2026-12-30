#include "bigfolder_patcher.h"

#include <android/log.h>
#include <cerrno>
#include <dlfcn.h>
#include <sys/mman.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#include "bigfolder_config.h"
#include "elf_debugdata.h"
#include "libapp_analyzer.h"
#include "tweak_analyzer.h"

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "HyperBigFolder", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "HyperBigFolder", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "HyperBigFolder", __VA_ARGS__)

extern "C" {
extern double g_bigfolder_edge_4x4;
extern double g_bigfolder_inner_4x4;
extern double g_bigfolder_small_4x4;
extern double g_bigfolder_edge_4x2;
extern double g_bigfolder_inner_4x2;
extern double g_bigfolder_small_4x2;

void bigfolder_stub_int_2();
void bigfolder_stub_int_4();
void bigfolder_stub_int_7();
void bigfolder_stub_int_11();
void bigfolder_stub_int_15();
void bigfolder_stub_int_19();

void bigfolder_stub_edge_4x4();
void bigfolder_stub_inner_4x4();
void bigfolder_stub_small_4x4();
void bigfolder_stub_edge_4x2();
void bigfolder_stub_inner_4x2();
void bigfolder_stub_small_4x2();

void bigfolder_get_strategy_trampoline();
uint64_t bigfolder_on_first_strategy_call(uint64_t dispatch_table_origin, uint64_t object_pool);
}

namespace bigfolder {

namespace {

std::vector<std::string> ResolveStatusPaths() {
    const unsigned int user_id = static_cast<unsigned int>(getuid()) / 100000u;
    const std::string uid_str = std::to_string(user_id);
    return {
        "/data/user_de/" + uid_str + "/com.miui.home/files/hyperos_bigfolder.status",
        "/data/user/" + uid_str + "/com.miui.home/files/hyperos_bigfolder.status",
    };
}

struct RuntimeState {
    std::mutex mu;
    bool prepared = false;
    bool applied = false;
    uintptr_t load_bias = 0;
    uintptr_t get_strategy_runtime_addr = 0;
    uint8_t saved_prologue[16] = {};
    AnalyzedLibApp analysis {};
    std::string static_tweaks_report;
    int static_tweaks_applied = 0;
    std::string madvise_guard_status = "not_installed";
};

RuntimeState& State() {
    static RuntimeState s;
    return s;
}

void WriteStatusFile(const std::string& content) {
    for (const std::string& path : ResolveStatusPaths()) {
        std::ofstream ofs(path, std::ios::trunc);
        if (ofs.is_open()) {
            ofs << content;
            ofs.flush();
            return;
        }
    }
}

size_t PageSize() {
    static const size_t ps = []() {
        long v = sysconf(_SC_PAGESIZE);
        return (v > 0) ? static_cast<size_t>(v) : 4096u;
    }();
    return ps;
}

inline uintptr_t UntagAddr(uintptr_t addr) {
    return addr & 0x00FFFFFFFFFFFFFFULL;
}

constexpr size_t kMaxProtectedPages = 128;
std::atomic<size_t> g_protected_page_count{0};
uintptr_t g_protected_pages[kMaxProtectedPages] = {};
std::atomic<uint64_t> g_madvise_retained_events{0};
std::atomic<uint64_t> g_madvise_retained_pages{0};
std::atomic<bool> g_protected_table_full_logged{false};

using MadviseFn = int (*)(void*, size_t, int);
std::atomic<MadviseFn> g_orig_madvise{nullptr};
std::atomic<HookFunType> g_hook_func{nullptr};
std::atomic<bool> g_madvise_guard_installed{false};

// Must be called while holding State().mu (single-writer).
void RegisterProtectedRange(uintptr_t addr, size_t len) {
    if (len == 0) return;
    const size_t ps = PageSize();
    const uintptr_t untagged = UntagAddr(addr);
    if (untagged == 0 || untagged + len < untagged) return;
    const uintptr_t start = untagged & ~(ps - 1);
    const uintptr_t end_raw = untagged + len;
    const uintptr_t end = (end_raw + ps - 1) & ~(ps - 1);
    if (end < start) return;

    for (uintptr_t p = start; p < end; p += ps) {
        const size_t n = g_protected_page_count.load(std::memory_order_relaxed);
        bool exists = false;
        for (size_t i = 0; i < n; ++i) {
            if (g_protected_pages[i] == p) {
                exists = true;
                break;
            }
        }
        if (exists) continue;
        if (n < kMaxProtectedPages) {
            g_protected_pages[n] = p;
            g_protected_page_count.store(n + 1, std::memory_order_release);
        } else if (!g_protected_table_full_logged.exchange(true, std::memory_order_relaxed)) {
            LOGW("Protected page table full (%zu)", kMaxProtectedPages);
        }
    }
}

int HookMadvise(void* addr, size_t length, int advice) {
    const MadviseFn orig = g_orig_madvise.load(std::memory_order_acquire);
    if (!orig) {
        errno = ENOSYS;
        return -1;
    }
    if (advice != MADV_DONTNEED || !addr || length == 0) {
        return orig(addr, length, advice);
    }
    const size_t count = g_protected_page_count.load(std::memory_order_acquire);
    if (count == 0) {
        return orig(addr, length, advice);
    }

    const size_t ps = PageSize();
    const uintptr_t raw = reinterpret_cast<uintptr_t>(addr);
    const uintptr_t tag_bits = raw & ~0x00FFFFFFFFFFFFFFULL;
    const uintptr_t req_start = UntagAddr(raw);
    if ((req_start & (ps - 1)) != 0 || req_start + length < req_start) {
        return orig(addr, length, advice);
    }
    const uintptr_t req_end = req_start + length;
    uintptr_t req_end_aligned = (req_end + ps - 1) & ~(ps - 1);
    if (req_end_aligned < req_end) {
        req_end_aligned = req_end;
    }

    uintptr_t hits[kMaxProtectedPages];
    size_t hit_count = 0;
    for (size_t i = 0; i < count; ++i) {
        const uintptr_t p = g_protected_pages[i];
        if (p < req_end_aligned && (p + ps) > req_start) {
            hits[hit_count++] = p;
        }
    }
    if (hit_count == 0) {
        return orig(addr, length, advice);
    }

    for (size_t i = 1; i < hit_count; ++i) {
        const uintptr_t key = hits[i];
        size_t j = i;
        while (j > 0 && hits[j - 1] > key) {
            hits[j] = hits[j - 1];
            --j;
        }
        hits[j] = key;
    }

    uintptr_t cur = req_start;
    for (size_t i = 0; i < hit_count; ++i) {
        const uintptr_t p = hits[i];
        if (p > cur) {
            const int rc = orig(reinterpret_cast<void*>(tag_bits | cur), p - cur, advice);
            if (rc != 0) return rc;
        }
        const uintptr_t next = p + ps;
        if (next > cur) {
            cur = (next < req_end) ? next : req_end;
        }
    }
    if (cur < req_end) {
        const int rc = orig(reinterpret_cast<void*>(tag_bits | cur), req_end - cur, advice);
        if (rc != 0) return rc;
    }

    const int saved_errno = errno;
    const uint64_t ev = g_madvise_retained_events.fetch_add(1, std::memory_order_relaxed) + 1;
    g_madvise_retained_pages.fetch_add(hit_count, std::memory_order_relaxed);
    if (ev <= 5 || (ev % 50) == 0) {
        LOGI("madvise guard retained %zu protected page(s) from MADV_DONTNEED (range=%#lx+%zu, events=%llu)",
             hit_count,
             static_cast<unsigned long>(req_start),
             length,
             static_cast<unsigned long long>(ev));
    }
    errno = saved_errno;
    return 0;
}

bool EnsureMadviseGuardInstalled(std::string* status_out) {
    if (g_madvise_guard_installed.load(std::memory_order_acquire)) {
        if (status_out) *status_out = "ok";
        return true;
    }
    const HookFunType hook_fn = g_hook_func.load(std::memory_order_acquire);
    if (!hook_fn) {
        if (status_out) *status_out = "no_hook_api";
        LOGW("madvise guard unavailable: LSPosed native hook_func is null");
        return false;
    }
    void* sym = dlsym(RTLD_DEFAULT, "madvise");
    if (!sym) {
        if (status_out) *status_out = "dlsym_failed";
        LOGW("madvise guard unavailable: dlsym(RTLD_DEFAULT, \"madvise\") returned null");
        return false;
    }
    void* backup = nullptr;
    const int rc = hook_fn(sym, reinterpret_cast<void*>(&HookMadvise), &backup);
    if (rc != 0 || !backup) {
        if (status_out) *status_out = "hook_failed(" + std::to_string(rc) + ")";
        LOGW("madvise guard hook failed (rc=%d, backup=%p)", rc, backup);
        return false;
    }
    g_orig_madvise.store(reinterpret_cast<MadviseFn>(backup), std::memory_order_release);
    g_madvise_guard_installed.store(true, std::memory_order_release);
    LOGI("madvise reclaim guard active on libc madvise=%p (backup=%p)", sym, backup);
    if (status_out) *status_out = "ok";
    return true;
}

std::string FormatMadviseGuardStatus(const std::string& guard_status) {
    std::ostringstream oss;
    oss << "madvise_guard=" << guard_status << "\n"
        << "protected_pages=" << g_protected_page_count.load(std::memory_order_relaxed) << "\n";
    return oss.str();
}

bool WriteCodeBytes(uintptr_t addr, const void* data, size_t len) {
    const size_t ps = PageSize();
    const uintptr_t untagged = UntagAddr(addr);
    const uintptr_t page_start = untagged & ~(ps - 1);
    const uintptr_t page_end = (untagged + len + ps - 1) & ~(ps - 1);
    const size_t span = page_end - page_start;

    if (mprotect(reinterpret_cast<void*>(page_start), span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("WriteCodeBytes mprotect(RWX) failed at %#lx (span=%zu, errno=%d)",
             static_cast<unsigned long>(page_start), span, errno);
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(addr), data, len);
    __builtin___clear_cache(
        reinterpret_cast<char*>(addr),
        reinterpret_cast<char*>(addr + len));
    mprotect(reinterpret_cast<void*>(page_start), span, PROT_READ | PROT_EXEC);
    return true;
}

bool PatchSingleInsnVerified(uintptr_t runtime_addr, uint32_t expected_orig, uint32_t replacement) {
    uint32_t cur = 0;
    std::memcpy(&cur, reinterpret_cast<const void*>(runtime_addr), sizeof(cur));
    if (cur != expected_orig) {
        LOGW("Skip code patch at %#lx: expected %#010x, got %#010x",
             static_cast<unsigned long>(runtime_addr), expected_orig, cur);
        return false;
    }
    return WriteCodeBytes(runtime_addr, &replacement, sizeof(replacement));
}

bool PatchThreeInsnsVerified(
    uintptr_t runtime_addr,
    const uint32_t expected_orig[3],
    const uint32_t replacement[3]) {
    uint32_t cur[3] = {};
    std::memcpy(cur, reinterpret_cast<const void*>(runtime_addr), sizeof(cur));
    if (cur[0] != expected_orig[0] || cur[1] != expected_orig[1] || cur[2] != expected_orig[2]) {
        LOGW("Skip 3-insn anim patch at %#lx: expected [%#010x, %#010x, %#010x], got [%#010x, %#010x, %#010x]",
             static_cast<unsigned long>(runtime_addr),
             expected_orig[0], expected_orig[1], expected_orig[2],
             cur[0], cur[1], cur[2]);
        return false;
    }
    return WriteCodeBytes(runtime_addr, replacement, sizeof(cur));
}

struct VmaRegion {
    uintptr_t start = 0;
    uintptr_t end = 0;
    int prot = 0;
};

std::vector<VmaRegion> SnapshotMaps() {
    std::vector<VmaRegion> regions;
    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long long start = 0, end = 0;
        char perms[8] = {};
        if (std::sscanf(line.c_str(), "%llx-%llx %7s", &start, &end, perms) == 3) {
            int prot = 0;
            if (perms[0] == 'r') prot |= PROT_READ;
            if (perms[1] == 'w') prot |= PROT_WRITE;
            if (perms[2] == 'x') prot |= PROT_EXEC;
            regions.push_back(VmaRegion{
                static_cast<uintptr_t>(start),
                static_cast<uintptr_t>(end),
                prot,
            });
        }
    }
    return regions;
}

const VmaRegion* FindVmaForRange(const std::vector<VmaRegion>& regions, uintptr_t addr, size_t len) {
    const uintptr_t untagged = UntagAddr(addr);
    if (untagged == 0 || untagged + len < untagged) return nullptr;
    for (const auto& r : regions) {
        if (untagged >= r.start && untagged + len <= r.end) {
            return &r;
        }
    }
    return nullptr;
}

bool IsReadableRange(const std::vector<VmaRegion>& regions, uintptr_t addr, size_t len) {
    const VmaRegion* r = FindVmaForRange(regions, addr, len);
    return r != nullptr && (r->prot & PROT_READ) != 0;
}

bool WriteRodataBytesVerified(
    const std::vector<VmaRegion>& vmas,
    uintptr_t addr,
    const std::string& expected_orig,
    const std::string& replacement) {
    if (expected_orig.size() != replacement.size() || expected_orig.empty()) return false;
    const size_t len = expected_orig.size();
    const VmaRegion* vma = FindVmaForRange(vmas, addr, len);
    if (!vma || (vma->prot & PROT_READ) == 0 || (vma->prot & PROT_EXEC) != 0) {
        LOGW("Refusing rodata patch at %#lx (unmapped or executable VMA)", static_cast<unsigned long>(addr));
        return false;
    }
    if (std::memcmp(reinterpret_cast<const void*>(addr), expected_orig.data(), len) != 0) {
        LOGW("Skip rodata patch at %#lx: expected bytes mismatch", static_cast<unsigned long>(addr));
        return false;
    }

    const int orig_prot = vma->prot;
    const size_t ps = PageSize();
    const uintptr_t untagged = UntagAddr(addr);
    const uintptr_t page_start = untagged & ~(ps - 1);
    const uintptr_t page_end = (untagged + len + ps - 1) & ~(ps - 1);
    const size_t span = page_end - page_start;
    const bool need_mprotect = (orig_prot & PROT_WRITE) == 0;

    if (need_mprotect &&
        mprotect(reinterpret_cast<void*>(page_start), span, (orig_prot | PROT_READ | PROT_WRITE) & ~PROT_EXEC) != 0) {
        LOGE("WriteRodataBytes mprotect(RW) failed at %#lx (errno=%d)",
             static_cast<unsigned long>(page_start), errno);
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(addr), replacement.data(), len);
    __sync_synchronize();
    if (need_mprotect) {
        mprotect(reinterpret_cast<void*>(page_start), span, orig_prot);
    }
    return true;
}

struct RuntimeFeatureTally {
    int applied = 0;
    int skipped = 0;
    bool rodata_failed = false;
};

std::string FormatFeatureStatus(
    const char* key,
    const FeaturePlanStatus& st,
    const RuntimeFeatureTally& rt) {
    std::ostringstream oss;
    oss << key << "=";
    if (!st.requested) {
        oss << "off";
    } else if (!st.ok) {
        oss << "failed(" << st.detail << ")";
    } else if (rt.rodata_failed) {
        oss << "failed(rodata_write_failed,skipped=" << rt.skipped << ")";
    } else if (rt.skipped > 0) {
        oss << (rt.applied > 0 ? "partial(" : "failed(")
            << "applied=" << rt.applied << ",skipped=" << rt.skipped << ":" << st.detail << ")";
    } else {
        oss << "ok(" << rt.applied << "/" << st.patch_count << ":" << st.detail << ")";
    }
    return oss.str();
}

int ApplyStaticTweaks(
    uintptr_t load_bias,
    const TweakPlan& plan,
    std::string* report_out) {
    int applied = 0;
    int skipped = 0;
    RuntimeFeatureTally tallies[5] = {};

    auto idx_of = [](TweakFeature f) -> size_t {
        const size_t i = static_cast<size_t>(f);
        return i < 5u ? i : 0u;
    };

    // Apply `.rodata` patches FIRST so features that depend on rodata string replacement
    // (notably ShareMenu's `android.intent.action.SEND` -> `com.bigfolder.SHARE_APP_V1`)
    // never leave half-applied `.text` patches if rodata is already modified or unwritable.
    if (!plan.rodata_patches.empty()) {
        const std::vector<VmaRegion> vmas = SnapshotMaps();
        for (const auto& rp : plan.rodata_patches) {
            auto& t = tallies[idx_of(rp.feature)];
            if (WriteRodataBytesVerified(vmas, load_bias + rp.va, rp.expected_orig, rp.replacement)) {
                RegisterProtectedRange(load_bias + rp.va, rp.replacement.size());
                ++applied;
                ++t.applied;
            } else {
                ++skipped;
                ++t.skipped;
                t.rodata_failed = true;
                LOGW("Static tweak rodata patch skipped: %s @ +0x%llx",
                     rp.tag, static_cast<unsigned long long>(rp.va));
            }
        }
    }

    for (const auto& cp : plan.code_patches) {
        auto& t = tallies[idx_of(cp.feature)];
        if (t.rodata_failed) {
            ++skipped;
            ++t.skipped;
            LOGW("Static tweak code patch aborted due to rodata failure: %s @ +0x%llx",
                 cp.tag, static_cast<unsigned long long>(cp.va));
            continue;
        }
        if (PatchSingleInsnVerified(load_bias + cp.va, cp.expected_orig, cp.replacement)) {
            RegisterProtectedRange(load_bias + cp.va, sizeof(uint32_t));
            ++applied;
            ++t.applied;
        } else {
            ++skipped;
            ++t.skipped;
            LOGW("Static tweak code patch skipped: %s @ +0x%llx",
                 cp.tag, static_cast<unsigned long long>(cp.va));
        }
    }

    if (report_out) {
        std::ostringstream oss;
        oss << FormatFeatureStatus("tweak_wallpaper_zoom", plan.wallpaper_zoom, tallies[idx_of(TweakFeature::kWallpaperZoom)]) << "\n"
            << FormatFeatureStatus("tweak_share_menu", plan.share_menu, tallies[idx_of(TweakFeature::kShareMenu)]) << "\n"
            << FormatFeatureStatus("tweak_pad_big_folder", plan.pad_big_folder, tallies[idx_of(TweakFeature::kPadBigFolder)]) << "\n"
            << FormatFeatureStatus("tweak_no_corner_drag", plan.no_corner_drag, tallies[idx_of(TweakFeature::kNoCornerDrag)]) << "\n"
            << FormatFeatureStatus("tweak_folder_columns", plan.folder_columns, tallies[idx_of(TweakFeature::kFolderColumns)]) << "\n"
            << "static_tweaks_applied=" << applied << "\n"
            << "static_tweaks_skipped=" << skipped << "\n";
        *report_out = oss.str();
    }
    return applied;
}

bool WriteDispatchEntry(
    const std::vector<VmaRegion>& vmas,
    uint64_t* dispatch_origin,
    int64_t index,
    uint64_t new_target) {
    const uintptr_t slot_addr = reinterpret_cast<uintptr_t>(dispatch_origin + index);
    const VmaRegion* vma = FindVmaForRange(vmas, slot_addr, sizeof(uint64_t));
    if (!vma || (vma->prot & PROT_READ) == 0) {
        LOGE("Refusing to write unmapped/unreadable DispatchTable slot %#lx (index=%lld)",
             static_cast<unsigned long>(slot_addr), static_cast<long long>(index));
        return false;
    }

    const int orig_prot = vma->prot;
    const size_t ps = PageSize();
    const uintptr_t untagged_slot = UntagAddr(slot_addr);
    const uintptr_t page_start = untagged_slot & ~(ps - 1);
    const uintptr_t page_end = (untagged_slot + sizeof(uint64_t) + ps - 1) & ~(ps - 1);

    const bool need_mprotect = (orig_prot & PROT_WRITE) == 0;
    if (need_mprotect) {
        if (mprotect(
                reinterpret_cast<void*>(page_start),
                page_end - page_start,
                orig_prot | PROT_READ | PROT_WRITE) != 0) {
            LOGE("DispatchTable mprotect failed at %#lx (orig_prot=%d, errno=%d)",
                 static_cast<unsigned long>(page_start), orig_prot, errno);
            return false;
        }
    }

    *reinterpret_cast<volatile uint64_t*>(slot_addr) = new_target;
    __sync_synchronize();

    if (need_mprotect) {
        mprotect(reinterpret_cast<void*>(page_start), page_end - page_start, orig_prot);
    }
    return true;
}

uint32_t FindCidByEdgeGetter(
    const std::vector<VmaRegion>& vmas,
    uint64_t* dispatch_origin,
    uintptr_t load_bias,
    const AnalyzedLibApp& analysis,
    uint64_t expected_edge_va,
    uint64_t optional_items_max_va) {
    if (expected_edge_va == 0) return 0;
    const uint64_t expected_edge_rt = load_bias + expected_edge_va;
    const uint64_t expected_max_rt = optional_items_max_va ? (load_bias + optional_items_max_va) : 0;

    for (uint32_t cid : analysis.candidate_cids) {
        const int64_t edge_idx = static_cast<int64_t>(cid) + analysis.selectors.large_item_merge_edge_percent;
        const uintptr_t edge_addr = reinterpret_cast<uintptr_t>(dispatch_origin + edge_idx);
        if (!IsReadableRange(vmas, edge_addr, sizeof(uint64_t))) {
            continue;
        }
        const uint64_t cur_edge = *reinterpret_cast<const uint64_t*>(edge_addr);
        if (UntagAddr(static_cast<uintptr_t>(cur_edge)) != UntagAddr(static_cast<uintptr_t>(expected_edge_rt))) {
            continue;
        }

        if (expected_max_rt != 0) {
            const int64_t max_idx = static_cast<int64_t>(cid) + analysis.selectors.items_max_count;
            const uintptr_t max_addr = reinterpret_cast<uintptr_t>(dispatch_origin + max_idx);
            if (!IsReadableRange(vmas, max_addr, sizeof(uint64_t))) {
                continue;
            }
            const uint64_t cur_max = *reinterpret_cast<const uint64_t*>(max_addr);
            if (UntagAddr(static_cast<uintptr_t>(cur_max)) != UntagAddr(static_cast<uintptr_t>(expected_max_rt))) {
                LOGW("CID %#x edge getter matched, but itemsMaxCount mismatch (%#llx != %#llx)",
                     cid,
                     static_cast<unsigned long long>(cur_max),
                     static_cast<unsigned long long>(expected_max_rt));
                continue;
            }
        }
        return cid;
    }

    const uintptr_t raw_dt = reinterpret_cast<uintptr_t>(dispatch_origin);
    LOGW("CID lookup missed: dt=%#lx (untagged=%#lx) edgeSel=%d expected_edge_rt=%#llx",
         static_cast<unsigned long>(raw_dt),
         static_cast<unsigned long>(UntagAddr(raw_dt)),
         analysis.selectors.large_item_merge_edge_percent,
         static_cast<unsigned long long>(expected_edge_rt));
    for (uint32_t cid : analysis.candidate_cids) {
        const int64_t edge_idx = static_cast<int64_t>(cid) + analysis.selectors.large_item_merge_edge_percent;
        const uintptr_t edge_addr = reinterpret_cast<uintptr_t>(dispatch_origin + edge_idx);
        const bool readable = IsReadableRange(vmas, edge_addr, sizeof(uint64_t));
        if (readable) {
            const uint64_t cur_edge = *reinterpret_cast<const uint64_t*>(edge_addr);
            LOGW("  cand cid=%#x edge_addr=%#lx readable=1 cur_edge=%#llx",
                 cid,
                 static_cast<unsigned long>(edge_addr),
                 static_cast<unsigned long long>(cur_edge));
        } else {
            LOGW("  cand cid=%#x edge_addr=%#lx readable=0",
                 cid,
                 static_cast<unsigned long>(edge_addr));
        }
    }
    return 0;
}

bool PatchCidAs4x4(
    const std::vector<VmaRegion>& vmas,
    uint64_t* dispatch_origin,
    uint32_t cid,
    const SelectorOffsets& sel) {
    const int64_t c = static_cast<int64_t>(cid);
    bool ok = true;
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.column_count, reinterpret_cast<uint64_t>(&bigfolder_stub_int_4));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.row_count, reinterpret_cast<uint64_t>(&bigfolder_stub_int_4));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.icon_column_count, reinterpret_cast<uint64_t>(&bigfolder_stub_int_4));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.large_icon_num, reinterpret_cast<uint64_t>(&bigfolder_stub_int_15));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.items_max_count, reinterpret_cast<uint64_t>(&bigfolder_stub_int_19));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.large_item_merge_edge_percent, reinterpret_cast<uint64_t>(&bigfolder_stub_edge_4x4));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.large_item_merge_inner_percent, reinterpret_cast<uint64_t>(&bigfolder_stub_inner_4x4));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.small_item_merge_inner_percent, reinterpret_cast<uint64_t>(&bigfolder_stub_small_4x4));
    return ok;
}

bool PatchCidAs4x2(
    const std::vector<VmaRegion>& vmas,
    uint64_t* dispatch_origin,
    uint32_t cid,
    const SelectorOffsets& sel) {
    const int64_t c = static_cast<int64_t>(cid);
    bool ok = true;
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.column_count, reinterpret_cast<uint64_t>(&bigfolder_stub_int_4));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.row_count, reinterpret_cast<uint64_t>(&bigfolder_stub_int_2));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.icon_column_count, reinterpret_cast<uint64_t>(&bigfolder_stub_int_4));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.large_icon_num, reinterpret_cast<uint64_t>(&bigfolder_stub_int_7));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.items_max_count, reinterpret_cast<uint64_t>(&bigfolder_stub_int_11));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.large_item_merge_edge_percent, reinterpret_cast<uint64_t>(&bigfolder_stub_edge_4x2));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.large_item_merge_inner_percent, reinterpret_cast<uint64_t>(&bigfolder_stub_inner_4x2));
    ok &= WriteDispatchEntry(vmas, dispatch_origin, c + sel.small_item_merge_inner_percent, reinterpret_cast<uint64_t>(&bigfolder_stub_small_4x2));
    return ok;
}

int ApplyAnimPatches(uintptr_t load_bias, const AnimPatchSites& anim, const BigFolderConfig& cfg) {
    int count = 0;

    // 4x4 animation alignments
    if (cfg.enable_4x4) {
        if (cfg.target_4x4 == Target4x4Slot::k2x2Grid4) {
            if (anim.is_2x2_4_mapping_va != 0) {
                // Return Dart `false` (add x0, x22, #0x30; ret)
                const uint32_t false_ret[2] = {0x9100c2c0u, 0xd65f03c0u};
                uint32_t cur[2] = {};
                std::memcpy(cur, reinterpret_cast<const void*>(load_bias + anim.is_2x2_4_mapping_va), sizeof(cur));
                if (cur[0] == anim.is_2x2_4_mapping_orig0 && cur[1] == anim.is_2x2_4_mapping_orig1) {
                    if (WriteCodeBytes(load_bias + anim.is_2x2_4_mapping_va, false_ret, sizeof(false_ret))) {
                        RegisterProtectedRange(load_bias + anim.is_2x2_4_mapping_va, sizeof(false_ret));
                        ++count;
                    }
                }
            }
            if (anim.exact_full_2x2_4_cmp_va != 0) {
                // 4*4 = 16 -> SMI 0x20
                if (PatchSingleInsnVerified(
                        load_bias + anim.exact_full_2x2_4_cmp_va,
                        anim.exact_full_2x2_4_orig,
                        EncodeCmpW0Imm12(0x20))) {
                    RegisterProtectedRange(load_bias + anim.exact_full_2x2_4_cmp_va, sizeof(uint32_t));
                    ++count;
                }
            }
            if (anim.init_loc_0x15_patch_va != 0 && anim.init_loc_loop_0x36_va != 0) {
                uint32_t br_insn = 0;
                if (EncodeUnconditionalBranch(anim.init_loc_0x15_patch_va, anim.init_loc_loop_0x36_va, &br_insn) &&
                    PatchSingleInsnVerified(
                        load_bias + anim.init_loc_0x15_patch_va,
                        anim.init_loc_0x15_orig,
                        br_insn)) {
                    RegisterProtectedRange(load_bias + anim.init_loc_0x15_patch_va, sizeof(uint32_t));
                    ++count;
                }
            }
        } else if (cfg.target_4x4 == Target4x4Slot::k2x2Grid9) {
            if (anim.exact_full_2x2_9_cmp_va != 0) {
                if (PatchSingleInsnVerified(
                        load_bias + anim.exact_full_2x2_9_cmp_va,
                        anim.exact_full_2x2_9_orig,
                        EncodeCmpW0Imm12(0x20))) {
                    RegisterProtectedRange(load_bias + anim.exact_full_2x2_9_cmp_va, sizeof(uint32_t));
                    ++count;
                }
            }
            if (anim.init_loc_0x16_patch_va != 0 && anim.init_loc_loop_0x36_va != 0) {
                uint32_t br_insn = 0;
                if (EncodeUnconditionalBranch(anim.init_loc_0x16_patch_va, anim.init_loc_loop_0x36_va, &br_insn) &&
                    PatchSingleInsnVerified(
                        load_bias + anim.init_loc_0x16_patch_va,
                        anim.init_loc_0x16_orig,
                        br_insn)) {
                    RegisterProtectedRange(load_bias + anim.init_loc_0x16_patch_va, sizeof(uint32_t));
                    ++count;
                }
            }
        }
    }

    // 4x2 animation alignments
    if (cfg.enable_4x2) {
        bool patched_shared_35_full = false;
        bool patched_shared_35_loc = false;

        // itemType 0x35 (4x2Grid10) and 0x37 (2x1Grid10) share the same animation branches.
        // Only patch the shared branches when BOTH are mapped to 4x2 so an unmapped slot is never corrupted.
        if (cfg.map_4x2grid10 && cfg.map_2x1grid10) {
            if (anim.exact_full_4x2_10_cmp_va != 0) {
                // 4*2 = 8 -> SMI 0x10
                if (PatchSingleInsnVerified(
                        load_bias + anim.exact_full_4x2_10_cmp_va,
                        anim.exact_full_4x2_10_orig,
                        EncodeCmpW0Imm12(0x10))) {
                    RegisterProtectedRange(load_bias + anim.exact_full_4x2_10_cmp_va, sizeof(uint32_t));
                    patched_shared_35_full = true;
                    ++count;
                }
            }
            if (anim.init_loc_0x35_mov_va != 0 && anim.init_loc_0x35_cmp_va != 0) {
                bool ok1 = PatchSingleInsnVerified(
                    load_bias + anim.init_loc_0x35_mov_va,
                    anim.init_loc_0x35_mov_orig,
                    EncodeMovXRegImm16(3, 7));
                if (ok1) {
                    RegisterProtectedRange(load_bias + anim.init_loc_0x35_mov_va, sizeof(uint32_t));
                }
                bool ok2 = PatchSingleInsnVerified(
                    load_bias + anim.init_loc_0x35_cmp_va,
                    anim.init_loc_0x35_cmp_orig,
                    EncodeCmpXRegImm12(4, 8));
                if (ok2) {
                    RegisterProtectedRange(load_bias + anim.init_loc_0x35_cmp_va, sizeof(uint32_t));
                }
                if (ok1 && ok2) {
                    patched_shared_35_loc = true;
                    ++count;
                }
            }
        } else if (cfg.map_4x2grid10 || cfg.map_2x1grid10) {
            LOGI("Skipping shared 0x35/0x37 anim patch because only one of 4x2Grid10/2x1Grid10 is enabled");
        }

        // itemType 0x34 (2x1, spanX=2 spanY=1) shares branches with 0x33 (1x2, vertical 3-icon folder).
        // Preserve 0x33 (1x2) completely untouched and divert ONLY 0x34 (2x1).
        if (cfg.map_2x1) {
            if (anim.is_1x2_2x1_mapping_bne34_va != 0 && anim.is_1x2_2x1_mapping_false_va != 0) {
                uint32_t b_false = 0;
                if (EncodeUnconditionalBranch(
                        anim.is_1x2_2x1_mapping_bne34_va,
                        anim.is_1x2_2x1_mapping_false_va,
                        &b_false) &&
                    PatchSingleInsnVerified(
                        load_bias + anim.is_1x2_2x1_mapping_bne34_va,
                        anim.is_1x2_2x1_mapping_bne34_orig,
                        b_false)) {
                    RegisterProtectedRange(load_bias + anim.is_1x2_2x1_mapping_bne34_va, sizeof(uint32_t));
                    ++count;
                }
            }
            if (patched_shared_35_full &&
                anim.exact_full_2x1_block.block_va != 0 &&
                anim.exact_full_4x2_10_body_va != 0) {
                uint32_t beq_full8 = 0;
                if (EncodeBCondEq(
                        anim.exact_full_2x1_block.block_va + 4,
                        anim.exact_full_4x2_10_body_va,
                        &beq_full8)) {
                    const uint32_t expected[3] = {
                        anim.exact_full_2x1_block.orig_cmp33,
                        anim.exact_full_2x1_block.orig_beq33,
                        anim.exact_full_2x1_block.orig_cmp34,
                    };
                    const uint32_t replacement[3] = {
                        anim.exact_full_2x1_block.orig_cmp34,  // cmp xN, #0x34
                        beq_full8,                             // b.eq body8
                        anim.exact_full_2x1_block.orig_cmp33,  // cmp xN, #0x33 (followed by orig b.ne exit_va)
                    };
                    if (PatchThreeInsnsVerified(
                            load_bias + anim.exact_full_2x1_block.block_va,
                            expected,
                            replacement)) {
                        RegisterProtectedRange(load_bias + anim.exact_full_2x1_block.block_va, sizeof(expected));
                        ++count;
                    }
                }
            }
            if (patched_shared_35_loc &&
                anim.init_loc_2x1_block.block_va != 0 &&
                anim.init_loc_0x35_body_va != 0) {
                uint32_t beq_loc8 = 0;
                if (EncodeBCondEq(
                        anim.init_loc_2x1_block.block_va + 4,
                        anim.init_loc_0x35_body_va,
                        &beq_loc8)) {
                    const uint32_t expected[3] = {
                        anim.init_loc_2x1_block.orig_cmp33,
                        anim.init_loc_2x1_block.orig_beq33,
                        anim.init_loc_2x1_block.orig_cmp34,
                    };
                    const uint32_t replacement[3] = {
                        anim.init_loc_2x1_block.orig_cmp34,  // cmp xN, #0x34
                        beq_loc8,                            // b.eq body8
                        anim.init_loc_2x1_block.orig_cmp33,  // cmp xN, #0x33 (followed by orig b.ne exit_va)
                    };
                    if (PatchThreeInsnsVerified(
                            load_bias + anim.init_loc_2x1_block.block_va,
                            expected,
                            replacement)) {
                        RegisterProtectedRange(load_bias + anim.init_loc_2x1_block.block_va, sizeof(expected));
                        ++count;
                    }
                }
            }
            if (!patched_shared_35_full || !patched_shared_35_loc) {
                LOGI("Skipping 0x34(2x1) exact_full/_initIconLoc diversion because shared 0x35/0x37 8-slot branch was not patched");
            }
        }
    }

    return count;
}

}  // namespace

void BigFolderPatcher::SetHookFunction(HookFunType hook_func) {
    g_hook_func.store(hook_func, std::memory_order_release);
}

void BigFolderPatcher::OnLibAppLoaded(const char* loaded_name) {
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mu);
    if (st.prepared) return;

    LOGI("libapp.so loaded (%s), starting analysis...", loaded_name ? loaded_name : "<null>");

    std::string early_cfg_source;
    const BigFolderConfig early_cfg = LoadConfigFromDisk(&early_cfg_source);
    if (!early_cfg.enabled) {
        st.static_tweaks_applied = 0;
        st.static_tweaks_report = "static_tweaks=disabled_by_master\n";
        LOGI("Module globally disabled in config (%s); skipping all 5 static tweaks and 4x4/4x2 trampoline",
             early_cfg_source.c_str());
        WriteStatusFile(
            "state=disabled\ncfg_source=" + early_cfg_source + "\nstatic_tweaks=disabled_by_master\n");
        st.prepared = true;
        return;
    }

    LoadedLibInfo lib {};
    std::string err;
    if (!FindLoadedLibrary("libapp.so", &lib, &err)) {
        LOGE("FindLoadedLibrary failed: %s", err.c_str());
        WriteStatusFile("state=error\nreason=find_libapp_failed\ndetail=" + err + "\n");
        return;
    }

    std::unordered_set<std::string> wanted_syms = RequiredLibAppSymbols();
    const auto& tweak_syms = RequiredTweakSymbols();
    wanted_syms.insert(tweak_syms.begin(), tweak_syms.end());

    SymbolMap syms;
    if (!LoadDebugDataSymbolsFromFile(
            lib.backing_file_path,
            lib.backing_file_offset,
            wanted_syms,
            &syms,
            &err)) {
        LOGE("LoadDebugDataSymbolsFromFile failed: %s", err.c_str());
        WriteStatusFile("state=error\nreason=debugdata_failed\ndetail=" + err + "\n");
        return;
    }

    // Read a clean copy of BigFolderCommonStrategy.calItemSize directly from disk so
    // selector discovery is immune to any in-memory patches.
    std::vector<uint8_t> clean_cal_item;
    if (auto it = syms.find("BigFolderCommonStrategy.calItemSize");
        it != syms.end() && it->second.size > 0 && it->second.size <= 64u * 1024u) {
        std::vector<uint8_t> buf(static_cast<size_t>(it->second.size));
        if (ReadElfBytesAtVaddrFromFile(
                lib.backing_file_path,
                lib.backing_file_offset,
                it->second.addr,
                buf.data(),
                buf.size())) {
            clean_cal_item = std::move(buf);
        }
    }

    // 1. Analyze 4x4 / 4x2 DispatchTable + Anim sites BEFORE applying any static code patches.
    std::string analyze_err;
    const bool bigfolder_analyzed = AnalyzeLibApp(
        reinterpret_cast<const uint8_t*>(lib.load_bias),
        static_cast<size_t>(lib.mapped_end_vaddr),
        syms,
        &st.analysis,
        &analyze_err,
        clean_cal_item.empty() ? nullptr : clean_cal_item.data(),
        clean_cal_item.size());
    if (!bigfolder_analyzed) {
        LOGW("AnalyzeLibApp failed (4x4/4x2 disabled; continuing with static tweaks): %s",
             analyze_err.c_str());
    }

    // 2. Install madvise(MADV_DONTNEED) guard before applying static tweaks.
    EnsureMadviseGuardInstalled(&st.madvise_guard_status);

    // 3. Apply the 5 static launcher tweaks immediately before Dart executes.
    TweakPlan tweak_plan {};
    if (BuildTweakPlan(
            reinterpret_cast<const uint8_t*>(lib.load_bias),
            static_cast<size_t>(lib.mapped_end_vaddr),
            lib.segments,
            syms,
            early_cfg,
            &tweak_plan)) {
        st.static_tweaks_applied = ApplyStaticTweaks(lib.load_bias, tweak_plan, &st.static_tweaks_report);
        LOGI("Applied %d static launcher tweak patch(es) (cfg=%s): zoom=%s share=%s padBig=%s noCorner=%s cols=%s madviseGuard=%s protectedPages=%zu",
             st.static_tweaks_applied,
             early_cfg_source.c_str(),
             tweak_plan.wallpaper_zoom.requested ? (tweak_plan.wallpaper_zoom.ok ? "ok" : tweak_plan.wallpaper_zoom.detail.c_str()) : "off",
             tweak_plan.share_menu.requested ? (tweak_plan.share_menu.ok ? "ok" : tweak_plan.share_menu.detail.c_str()) : "off",
             tweak_plan.pad_big_folder.requested ? (tweak_plan.pad_big_folder.ok ? "ok" : tweak_plan.pad_big_folder.detail.c_str()) : "off",
             tweak_plan.no_corner_drag.requested ? (tweak_plan.no_corner_drag.ok ? "ok" : tweak_plan.no_corner_drag.detail.c_str()) : "off",
             tweak_plan.folder_columns.requested ? (tweak_plan.folder_columns.ok ? "ok" : tweak_plan.folder_columns.detail.c_str()) : "off",
             st.madvise_guard_status.c_str(),
             g_protected_page_count.load(std::memory_order_relaxed));
    } else {
        st.static_tweaks_report = "static_tweaks=env_probe_failed\n";
        LOGW("BuildTweakPlan failed: Dart environment probe failed");
    }

    st.load_bias = lib.load_bias;

    if (!bigfolder_analyzed) {
        WriteStatusFile(
            "state=partial\nreason=analyze_failed\ndetail=" + analyze_err +
            "\ncfg_source=" + early_cfg_source + "\n" +
            FormatMadviseGuardStatus(st.madvise_guard_status) + st.static_tweaks_report);
        st.prepared = true;
        return;
    }

    st.get_strategy_runtime_addr = lib.load_bias + st.analysis.get_strategy_va;
    std::memcpy(st.saved_prologue, reinterpret_cast<const void*>(st.get_strategy_runtime_addr), 16);

    // Install one-shot 16-byte AArch64 trampoline:
    //   ldr x16, #8        (0x58000050)
    //   br  x16            (0xd61f0200)
    //   .quad bigfolder_get_strategy_trampoline
    struct Trampoline16 {
        uint32_t ldr_x16;
        uint32_t br_x16;
        uint64_t target;
    };
    static_assert(sizeof(Trampoline16) == 16);
    Trampoline16 tramp {
        0x58000050u,
        0xd61f0200u,
        reinterpret_cast<uint64_t>(&bigfolder_get_strategy_trampoline),
    };

    if (!WriteCodeBytes(st.get_strategy_runtime_addr, &tramp, sizeof(tramp))) {
        LOGE("Failed to install getFolderLayoutStrategy trampoline at %#lx",
             static_cast<unsigned long>(st.get_strategy_runtime_addr));
        WriteStatusFile(
            "state=partial\nreason=trampoline_mprotect_failed\ncfg_source=" +
            early_cfg_source + "\n" +
            FormatMadviseGuardStatus(st.madvise_guard_status) + st.static_tweaks_report);
        st.prepared = true;
        return;
    }

    st.prepared = true;
    WriteStatusFile(
        "state=armed\ncfg_source=" + early_cfg_source + "\n" +
        FormatMadviseGuardStatus(st.madvise_guard_status) + st.static_tweaks_report);
    LOGI("Trampoline armed at %#lx (load_bias=%#lx, cids=%zu, colSel=%d, rowSel=%d, maxSel=%d, largeSel=%d)",
         static_cast<unsigned long>(st.get_strategy_runtime_addr),
         static_cast<unsigned long>(st.load_bias),
         st.analysis.candidate_cids.size(),
         st.analysis.selectors.column_count,
         st.analysis.selectors.row_count,
         st.analysis.selectors.items_max_count,
         st.analysis.selectors.large_icon_num);
}

}  // namespace bigfolder

extern "C" uint64_t bigfolder_on_first_strategy_call(uint64_t dispatch_table_origin, uint64_t /*object_pool*/) {
    using namespace bigfolder;
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mu);

    const uint64_t orig_entry = static_cast<uint64_t>(st.get_strategy_runtime_addr);
    if (st.applied) {
        return orig_entry;
    }

    // 1. Immediately restore original 16-byte prologue so getFolderLayoutStrategy runs pristine forever.
    if (!WriteCodeBytes(st.get_strategy_runtime_addr, st.saved_prologue, sizeof(st.saved_prologue))) {
        LOGE("CRITICAL: Failed to restore getFolderLayoutStrategy prologue!");
    }
    st.applied = true;

    // 2. Load latest user configuration written by Java XposedModule (or safe defaults).
    std::string cfg_source;
    BigFolderConfig cfg = LoadConfigFromDisk(&cfg_source);
    if (!cfg.enabled) {
        LOGI("Module globally disabled in config (%s); leaving DispatchTable untouched.", cfg_source.c_str());
        WriteStatusFile("state=disabled\ncfg_source=" + cfg_source + "\n" + st.static_tweaks_report);
        return orig_entry;
    }

    // 3. Publish live double ratios into `.data` globals read by leaf stubs.
    g_bigfolder_edge_4x4 = cfg.edge_4x4;
    g_bigfolder_inner_4x4 = cfg.inner_4x4;
    g_bigfolder_small_4x4 = cfg.small_4x4;
    g_bigfolder_edge_4x2 = cfg.edge_4x2;
    g_bigfolder_inner_4x2 = cfg.inner_4x2;
    g_bigfolder_small_4x2 = cfg.small_4x2;

    if (dispatch_table_origin == 0) {
        LOGE("Null Dart DispatchTable register x21");
        WriteStatusFile("state=error\nreason=null_dispatch_table\ncfg_source=" + cfg_source + "\n" + st.static_tweaks_report);
        return orig_entry;
    }

    const std::vector<VmaRegion> vmas = SnapshotMaps();
    LOGI("First strategy call: x21=%#llx (untagged=%#lx) vmas=%zu edgeSel=%d innerSel=%d smallSel=%d",
         static_cast<unsigned long long>(dispatch_table_origin),
         static_cast<unsigned long>(UntagAddr(static_cast<uintptr_t>(dispatch_table_origin))),
         vmas.size(),
         st.analysis.selectors.large_item_merge_edge_percent,
         st.analysis.selectors.large_item_merge_inner_percent,
         st.analysis.selectors.small_item_merge_inner_percent);
    auto* dt = reinterpret_cast<uint64_t*>(dispatch_table_origin);
    std::ostringstream report;
    report << "state=active\n"
           << "cfg_source=" << cfg_source << "\n"
           << "load_bias=0x" << std::hex << st.load_bias << "\n"
           << "dispatch_table=0x" << dispatch_table_origin << std::dec << "\n";

    int patched_layouts = 0;

    // 4. Patch 4x4 target layout in Dart DispatchTable.
    if (cfg.enable_4x4) {
        const bool use_grid9 = (cfg.target_4x4 == Target4x4Slot::k2x2Grid9);
        const char* slot_name = use_grid9 ? "2x2Grid9" : "2x2Grid4";
        const uint64_t edge_va = use_grid9 ? st.analysis.getters.edge_2x2_grid9 : st.analysis.getters.edge_2x2_grid4;
        const uint64_t max_va = use_grid9 ? st.analysis.getters.items_max_2x2_grid9 : st.analysis.getters.items_max_2x2_grid4;
        uint32_t cid = FindCidByEdgeGetter(vmas, dt, st.load_bias, st.analysis, edge_va, max_va);
        if (cid != 0 && PatchCidAs4x4(vmas, dt, cid, st.analysis.selectors)) {
            ++patched_layouts;
            LOGI("Patched %s (cid=%#x) -> 4x4 (15 large + 4 small, edge=%.4f, inner=%.4f)",
                 slot_name, cid, cfg.edge_4x4, cfg.inner_4x4);
            report << "patched_4x4=" << slot_name << ":0x" << std::hex << cid << std::dec << "\n";
        } else {
            LOGW("Failed to resolve/patch 4x4 target %s (cid=%#x)", slot_name, cid);
            report << "patched_4x4=FAILED:" << slot_name << "\n";
        }
    }

    // 5. Patch 4x2 target layout(s) in Dart DispatchTable.
    if (cfg.enable_4x2) {
        struct Slot4x2 {
            bool enabled;
            const char* name;
            uint64_t edge_va;
            uint64_t max_va;
        };
        const Slot4x2 slots[] = {
            {cfg.map_4x2grid10, "4x2Grid10", st.analysis.getters.edge_4x2_grid10, st.analysis.getters.items_max_4x2_grid10},
            {cfg.map_2x1grid10, "2x1Grid10", st.analysis.getters.edge_2x1_grid10, 0},
            {cfg.map_2x1,       "2x1",       st.analysis.getters.edge_2x1,        st.analysis.getters.items_max_2x1},
        };
        for (const auto& s : slots) {
            if (!s.enabled) continue;
            uint32_t cid = FindCidByEdgeGetter(vmas, dt, st.load_bias, st.analysis, s.edge_va, s.max_va);
            if (cid != 0 && PatchCidAs4x2(vmas, dt, cid, st.analysis.selectors)) {
                ++patched_layouts;
                LOGI("Patched %s (cid=%#x) -> 4x2 (7 large + 4 small, edge=%.4f, inner=%.4f)",
                     s.name, cid, cfg.edge_4x2, cfg.inner_4x2);
                report << "patched_4x2_" << s.name << "=0x" << std::hex << cid << std::dec << "\n";
            } else {
                LOGW("Failed to resolve/patch 4x2 target %s (cid=%#x)", s.name, cid);
                report << "patched_4x2_" << s.name << "=FAILED\n";
            }
        }
    }

    // 6. Apply verified animation patches if requested and at least one layout succeeded.
    int anim_count = 0;
    if (cfg.patch_anim && patched_layouts > 0) {
        anim_count = ApplyAnimPatches(st.load_bias, st.analysis.anim, cfg);
    }
    report << "patched_layouts=" << patched_layouts << "\n"
           << "anim_patches=" << anim_count << "\n"
           << FormatMadviseGuardStatus(st.madvise_guard_status)
           << st.static_tweaks_report;
    WriteStatusFile(report.str());

    LOGI("BigFolder initialization complete: cfg_source=%s layouts=%d anim_patches=%d static_tweaks=%d madvise_guard=%s protected_pages=%zu",
         cfg_source.c_str(),
         patched_layouts,
         anim_count,
         st.static_tweaks_applied,
         st.madvise_guard_status.c_str(),
         g_protected_page_count.load(std::memory_order_relaxed));
    return orig_entry;
}
