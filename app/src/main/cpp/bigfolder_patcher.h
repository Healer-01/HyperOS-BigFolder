#pragma once

namespace bigfolder {

class BigFolderPatcher {
public:
    static void OnLibAppLoaded(const char* loaded_name);
};

}  // namespace bigfolder
