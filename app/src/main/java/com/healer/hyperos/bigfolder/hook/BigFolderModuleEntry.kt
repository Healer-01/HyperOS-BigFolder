package com.healer.hyperos.bigfolder.hook

import android.util.Log
import com.healer.hyperos.bigfolder.BuildConfig
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface
import java.util.concurrent.atomic.AtomicBoolean

class BigFolderModuleEntry : XposedModule() {
    private val loggedStart = AtomicBoolean(false)

    override fun onModuleLoaded(param: XposedModuleInterface.ModuleLoadedParam) {
        log(
            Log.INFO,
            TAG,
            "Module loaded in process=${param.processName} (api=$apiVersion, framework=$frameworkName)",
        )
        if (param.processName == PKG_MIUI_HOME) {
            if (loggedStart.compareAndSet(false, true)) {
                log(Log.INFO, TAG, "Early syncing RemotePreferences in onModuleLoaded for $PKG_MIUI_HOME")
            }
            RuntimeConfigSync.init(this)
        }
    }

    override fun onPackageLoaded(param: XposedModuleInterface.PackageLoadedParam) {
        if (param.packageName == BuildConfig.APPLICATION_ID) return
        if (param.packageName != PKG_MIUI_HOME) return

        if (loggedStart.compareAndSet(false, true)) {
            log(Log.INFO, TAG, "Syncing RemotePreferences for $PKG_MIUI_HOME (native patcher handles libapp.so)")
        }
        RuntimeConfigSync.init(this)
    }

    override fun onPackageReady(param: XposedModuleInterface.PackageReadyParam) {
        if (param.packageName == BuildConfig.APPLICATION_ID) return
        if (param.packageName != PKG_MIUI_HOME) return

        RuntimeConfigSync.init(this)
    }

    companion object {
        private const val TAG = "HyperBigFolder"
        const val PKG_MIUI_HOME = "com.miui.home"
    }
}
