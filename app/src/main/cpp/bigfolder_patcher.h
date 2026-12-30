#pragma once

namespace bigfolder {

using HookFunType = int (*)(void* func, void* replace, void** backup);

class BigFolderPatcher {
public:
    static void SetHookFunction(HookFunType hook_func);
    static void OnLibAppLoaded(const char* loaded_name);
};

}  // namespace bigfolder
