#include <android/log.h>
#include <fcntl.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <string>

#include "bigfolder_patcher.h"

namespace {

using HookFunType = bigfolder::HookFunType;
using UnhookFunType = int (*)(void* func);
using NativeOnModuleLoaded = void (*)(const char* name, void* handle);

struct NativeAPIEntries {
    uint32_t version;
    HookFunType hook_func;
    UnhookFunType unhook_func;
};

bool IsTargetHomeProcess() {
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[256] = {};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    return std::strcmp(buf, "com.miui.home") == 0;
}

bool IsLibAppName(const char* name) {
    if (!name) return false;
    const size_t len = std::strlen(name);
    constexpr const char kSuffix[] = "libapp.so";
    constexpr size_t kSuffixLen = sizeof(kSuffix) - 1;
    if (len < kSuffixLen) return false;
    if (std::strcmp(name + len - kSuffixLen, kSuffix) != 0) return false;
    return len == kSuffixLen || name[len - kSuffixLen - 1] == '/';
}

void OnLibraryLoaded(const char* name, void* /*handle*/) {
    if (IsLibAppName(name)) {
        bigfolder::BigFolderPatcher::OnLibAppLoaded(name);
    }
}

}  // namespace

extern "C" __attribute__((visibility("default")))
NativeOnModuleLoaded native_init(const NativeAPIEntries* entries) {
    if (!entries || !IsTargetHomeProcess()) {
        return nullptr;
    }
    bigfolder::BigFolderPatcher::SetHookFunction(entries->hook_func);
    __android_log_print(
        ANDROID_LOG_INFO,
        "HyperBigFolder",
        "native_init registered for com.miui.home (nativeApiVersion=%u)",
        entries->version);
    return OnLibraryLoaded;
}
