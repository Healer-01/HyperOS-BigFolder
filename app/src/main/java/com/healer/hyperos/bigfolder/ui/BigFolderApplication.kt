package com.healer.hyperos.bigfolder.ui

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import com.healer.hyperos.bigfolder.hook.BigFolderModuleEntry
import com.healer.hyperos.bigfolder.policy.BigFolderSettings
import com.healer.hyperos.bigfolder.policy.SettingsContract
import io.github.libxposed.service.XposedService
import io.github.libxposed.service.XposedServiceHelper
import java.io.File
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class FrameworkSnapshot(
    val connected: Boolean = false,
    val apiVersion: Int = 0,
    val frameworkName: String = "",
    val frameworkVersion: String = "",
    val scope: Set<String> = emptySet(),
    val statusMessage: String = "",
) {
    val apiCompatible: Boolean
        get() = connected && apiVersion >= MIN_SUPPORTED_API

    val homeInScope: Boolean
        get() = BigFolderModuleEntry.PKG_MIUI_HOME in scope

    companion object {
        const val MIN_SUPPORTED_API = 102
    }
}

class BigFolderApplication : Application(), XposedServiceHelper.OnServiceListener {
    override fun onCreate() {
        super.onCreate()
        SettingsRepository.initLocal(this)
        runCatching {
            XposedServiceHelper.registerListener(this)
        }
    }

    override fun onServiceBind(service: XposedService) {
        SettingsRepository.onXposedServiceBound(service)
    }

    override fun onServiceDied(service: XposedService) {
        SettingsRepository.onXposedServiceDied()
    }
}

object SettingsRepository {
    private const val CFG_FILE_NAME = "hyperos_bigfolder.cfg"

    private val _settings = MutableStateFlow(BigFolderSettings())
    val settings: StateFlow<BigFolderSettings> = _settings.asStateFlow()

    private val _framework = MutableStateFlow(FrameworkSnapshot())
    val framework: StateFlow<FrameworkSnapshot> = _framework.asStateFlow()

    @Volatile
    private var localPrefs: SharedPreferences? = null

    @Volatile
    private var remotePrefs: SharedPreferences? = null

    @Volatile
    private var currentService: XposedService? = null

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var mediaMirrorDir: File? = null

    @Suppress("DEPRECATION")
    private fun resolveExternalMediaDir(context: Context): File? =
        runCatching { context.externalMediaDirs?.firstOrNull { it != null } }.getOrNull()

    private fun resolveMediaMirrorDir(): File? {
        mediaMirrorDir?.let { return it }
        val resolved = appContext?.let(::resolveExternalMediaDir)
        if (resolved != null) {
            mediaMirrorDir = resolved
        }
        return resolved
    }

    internal fun writeConfigMirrorAtomically(dir: File?, content: String): Boolean {
        if (dir == null) return false
        return runCatching {
            if (!dir.exists()) {
                dir.mkdirs()
            }
            if (!dir.isDirectory || !dir.canWrite()) return false
            val tmp = File(dir, "$CFG_FILE_NAME.tmp")
            val dst = File(dir, CFG_FILE_NAME)
            tmp.writeText(content, Charsets.UTF_8)
            if (!tmp.renameTo(dst)) {
                dst.writeText(content, Charsets.UTF_8)
                tmp.delete()
            }
            true
        }.getOrDefault(false)
    }

    private fun mirrorIfMissingOrDifferent(settings: BigFolderSettings) {
        val dir = resolveMediaMirrorDir() ?: return
        val wire = settings.toWireConfig()
        val dst = File(dir, CFG_FILE_NAME)
        val existing = runCatching { if (dst.isFile) dst.readText(Charsets.UTF_8) else null }.getOrNull()
        if (existing != wire) {
            writeConfigMirrorAtomically(dir, wire)
        }
    }

    @Synchronized
    fun initLocal(context: Context) {
        if (appContext == null) {
            appContext = context.applicationContext ?: context
        }
        if (mediaMirrorDir == null) {
            mediaMirrorDir = resolveExternalMediaDir(context)
        }
        if (localPrefs == null) {
            val prefs = context.getSharedPreferences(SettingsContract.PREFS_NAME, Context.MODE_PRIVATE)
            localPrefs = prefs
            val loaded = SettingsContract.read(prefs)
            _settings.value = loaded
            if (prefs.all.isNotEmpty()) {
                mirrorIfMissingOrDifferent(loaded)
            }
        }
    }

    @Synchronized
    fun onXposedServiceBound(service: XposedService) {
        currentService = service
        val remote = runCatching {
            service.getRemotePreferences(SettingsContract.PREFS_NAME)
        }.getOrNull()
        remotePrefs = remote

        if (remote != null) {
            if (remote.all.isEmpty()) {
                if (localPrefs?.all?.isNotEmpty() == true) {
                    SettingsContract.write(remote, _settings.value)
                    mirrorIfMissingOrDifferent(_settings.value)
                }
            } else {
                val loaded = SettingsContract.read(remote)
                _settings.value = loaded
                localPrefs?.let { SettingsContract.write(it, loaded) }
                mirrorIfMissingOrDifferent(loaded)
            }
        }

        _framework.value = FrameworkSnapshot(
            connected = true,
            apiVersion = runCatching { service.apiVersion }.getOrDefault(0),
            frameworkName = runCatching { service.frameworkName }.getOrDefault("libxposed"),
            frameworkVersion = runCatching { service.frameworkVersion }.getOrDefault(""),
            scope = runCatching { service.scope.toSet() }.getOrDefault(emptySet()),
        )
    }

    @Synchronized
    fun onXposedServiceDied() {
        currentService = null
        remotePrefs = null
        _framework.value = FrameworkSnapshot()
    }

    @Synchronized
    fun update(transform: (BigFolderSettings) -> BigFolderSettings) {
        val next = transform(_settings.value).sanitized()
        _settings.value = next
        localPrefs?.let { SettingsContract.write(it, next) }
        remotePrefs?.let { SettingsContract.write(it, next) }
        writeConfigMirrorAtomically(resolveMediaMirrorDir(), next.toWireConfig())
    }

    fun requestHomeScope() {
        val service = currentService ?: return
        runCatching {
            service.requestScope(
                listOf(BigFolderModuleEntry.PKG_MIUI_HOME),
                object : XposedService.OnScopeEventListener {
                    override fun onScopeRequestApproved(approved: MutableList<String>) {
                        val updatedScope = runCatching { service.scope.toSet() }
                            .getOrDefault(approved.toSet())
                        _framework.value = _framework.value.copy(
                            scope = updatedScope,
                            statusMessage = "已授权作用域：${approved.joinToString(", ")}",
                        )
                    }

                    override fun onScopeRequestFailed(message: String) {
                        _framework.value = _framework.value.copy(
                            statusMessage = "作用域申请失败：$message",
                        )
                    }
                },
            )
        }.onFailure {
            _framework.value = _framework.value.copy(
                statusMessage = "当前框架不支持自动申请作用域，请在 LSPosed 管理器手动勾选系统桌面",
            )
        }
    }
}
