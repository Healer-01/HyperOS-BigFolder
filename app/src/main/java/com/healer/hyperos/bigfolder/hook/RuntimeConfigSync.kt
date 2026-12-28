package com.healer.hyperos.bigfolder.hook

import android.content.SharedPreferences
import android.os.Process
import android.util.Log
import com.healer.hyperos.bigfolder.policy.BigFolderSettings
import com.healer.hyperos.bigfolder.policy.SettingsContract
import io.github.libxposed.api.XposedModule
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

internal object RuntimeConfigSync {
    private const val TAG = "HyperBigFolder"
    private const val CFG_FILE_NAME = "hyperos_bigfolder.cfg"

    private fun resolveTargetDirs(): List<String> {
        val userId = Process.myUid() / 100000
        return listOf(
            "/data/user_de/$userId/com.miui.home/files",
            "/data/user/$userId/com.miui.home/files",
        )
    }

    private val bound = AtomicBoolean(false)

    @Volatile
    private var remotePrefs: SharedPreferences? = null

    private val listener = SharedPreferences.OnSharedPreferenceChangeListener { prefs, _ ->
        syncNow(prefs, module = null, forceWrite = true)
    }

    internal enum class WriteOutcome {
        WRITTEN,
        UNCHANGED,
        FAILED,
    }

    internal data class SyncSummary(
        val skippedEmpty: Boolean = false,
        val writtenCount: Int = 0,
        val unchangedCount: Int = 0,
    )

    fun init(module: XposedModule) {
        if (!bound.compareAndSet(false, true)) {
            remotePrefs?.let { syncNow(it, module, forceWrite = false) }
            return
        }
        try {
            val prefs = module.getRemotePreferences(SettingsContract.PREFS_NAME)
            remotePrefs = prefs
            syncNow(prefs, module, forceWrite = false)
            prefs.registerOnSharedPreferenceChangeListener(listener)
        } catch (t: Throwable) {
            bound.set(false)
            module.log(Log.WARN, TAG, "Failed to bind RemotePreferences; native defaults will apply", t)
        }
    }

    private fun syncNow(prefs: SharedPreferences, module: XposedModule?, forceWrite: Boolean) {
        val dirs = resolveTargetDirs().map(::File)
        val summary = syncPreferencesToDirs(prefs, dirs, forceWrite)
        val msg = if (summary.skippedEmpty) {
            "RemotePreferences empty; skipping write so media/tmp mirror or defaults apply"
        } else {
            val settings = runCatching { SettingsContract.read(prefs) }
                .getOrDefault(BigFolderSettings())
            "Synced BigFolder config (enabled=${settings.enabled}, " +
                "4x4=${if (settings.enable4x4) settings.target4x4.wireValue else "off"}, " +
                "4x2=${settings.active4x2TargetsSummary()}, " +
                "zoom=${settings.disableWallpaperZoom}, share=${settings.enableShareMenu}, " +
                "padBig=${settings.forcePadBigFolder}, noCorner=${settings.disableFolderCornerDrag}, " +
                "cols=${if (settings.enableFolderColumns) settings.folderColumns else "off"}, " +
                "written=${summary.writtenCount}, unchanged=${summary.unchangedCount})"
        }
        if (module != null) {
            module.log(Log.INFO, TAG, msg)
        } else {
            Log.i(TAG, msg)
        }
    }

    internal fun syncPreferencesToDirs(
        prefs: SharedPreferences,
        dirs: List<File>,
        forceWrite: Boolean,
    ): SyncSummary {
        val allEntries = runCatching { prefs.all }.getOrNull()
        if (allEntries.isNullOrEmpty()) {
            return SyncSummary(skippedEmpty = true)
        }
        val settings = runCatching { SettingsContract.read(prefs) }
            .getOrDefault(BigFolderSettings())
        val wire = settings.toWireConfig()
        var writtenCount = 0
        var unchangedCount = 0
        for (dir in dirs) {
            when (writeConfigAtomically(dir, wire, forceWrite)) {
                WriteOutcome.WRITTEN -> writtenCount++
                WriteOutcome.UNCHANGED -> unchangedCount++
                WriteOutcome.FAILED -> Unit
            }
        }
        return SyncSummary(
            skippedEmpty = false,
            writtenCount = writtenCount,
            unchangedCount = unchangedCount,
        )
    }

    internal fun writeConfigAtomically(dir: File, content: String, forceWrite: Boolean): WriteOutcome {
        return runCatching {
            if (!dir.exists()) {
                dir.mkdirs()
            }
            if (!dir.isDirectory || !dir.canWrite()) return WriteOutcome.FAILED
            val dst = File(dir, CFG_FILE_NAME)
            if (!forceWrite && dst.isFile) {
                val existing = runCatching { dst.readText(Charsets.UTF_8) }.getOrNull()
                if (existing == content) {
                    return WriteOutcome.UNCHANGED
                }
            }
            val tmp = File(dir, "$CFG_FILE_NAME.tmp")
            tmp.writeText(content, Charsets.UTF_8)
            if (!tmp.renameTo(dst)) {
                dst.writeText(content, Charsets.UTF_8)
                tmp.delete()
            }
            WriteOutcome.WRITTEN
        }.getOrDefault(WriteOutcome.FAILED)
    }
}
