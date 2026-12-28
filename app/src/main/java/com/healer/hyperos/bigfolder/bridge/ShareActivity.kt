package com.healer.hyperos.bigfolder.bridge

import android.app.Activity
import android.content.ClipData
import android.content.ComponentName
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import com.healer.hyperos.bigfolder.BuildConfig

class ShareActivity : Activity() {
    private var launched = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        runCatching { share() }.onFailure { t ->
            toast("分享失败：${t.message ?: "未知错误"}")
            finishSilently()
        }
    }

    override fun onResume() {
        super.onResume()
        if (launched) {
            finishSilently()
        }
    }

    private fun share() {
        launched = true
        val pkg = packageFromIntent()
        if (pkg == null) {
            toast("没有识别到要分享的应用")
            finishSilently()
            return
        }
        val entry = ApkProvider.entryOf(this, pkg)
        if (entry == null) {
            toast("读不到这个应用的安装包")
            finishSilently()
            return
        }
        val uri = ApkProvider.uriFor(pkg)
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = ApkProvider.MIME_APK
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_TITLE, entry.displayName)
            putExtra(Intent.EXTRA_SUBJECT, entry.displayName)
            clipData = ClipData.newRawUri(entry.displayName, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        val chooser = Intent.createChooser(sendIntent, "分享 ${entry.displayName}").apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        runCatching {
            startActivity(chooser)
        }.onFailure {
            toast("没有能接收安装包的分享应用")
        }
        finishSilently()
    }

    private fun packageFromIntent(): String? {
        val src = intent ?: return null
        val pm = packageManager
        val rawCandidates = ArrayList<String>()

        fun addRaw(value: String?) {
            val trimmed = value?.trim()
            if (!trimmed.isNullOrEmpty()) {
                rawCandidates.add(trimmed)
            }
        }

        // Explicit package extras have highest priority (including sharing this module itself).
        runCatching { src.getStringExtra(EXTRA_MISHARE_PKG) }.getOrNull()?.let(::addRaw)
        runCatching { src.getStringExtra(Intent.EXTRA_PACKAGE_NAME) }.getOrNull()?.let(::addRaw)
        // Routing target `Intent.package` may be our own package when resolved explicitly; skip self there.
        runCatching { src.`package` }.getOrNull()?.let { pkg ->
            if (pkg != BuildConfig.APPLICATION_ID) addRaw(pkg)
        }
        runCatching { src.extras }.getOrNull()?.let { bundle ->
            for (key in bundle.keySet()) {
                @Suppress("DEPRECATION")
                val value = runCatching { bundle.get(key) }.getOrNull() ?: continue
                when (value) {
                    is String -> addRaw(value)
                    is ComponentName -> addRaw(value.packageName)
                    is CharSequence -> addRaw(value.toString())
                    else -> addRaw(value.toString())
                }
            }
        }
        runCatching { src.dataString }.getOrNull()?.let(::addRaw)
        runCatching { src.getStringExtra(Intent.EXTRA_TEXT) }.getOrNull()?.let(::addRaw)

        for (cand in rawCandidates) {
            val normalized = normalizePackageCandidate(cand) ?: continue
            if (!ApkProvider.isValidPackageName(normalized)) continue
            if (runCatching { pm.getApplicationInfo(normalized, 0) }.isSuccess) {
                return normalized
            }
        }

        val labelCandidates = rawCandidates
            .mapNotNull { it.trim().takeIf(String::isNotEmpty) }
            .toSet()
        if (labelCandidates.isEmpty()) return null

        val installed = runCatching { pm.getInstalledApplications(0) }.getOrNull() ?: return null
        for (appInfo in installed) {
            if (appInfo.packageName == BuildConfig.APPLICATION_ID) continue
            val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrNull() ?: continue
            if (label in labelCandidates) {
                return appInfo.packageName
            }
        }
        return null
    }

    private fun finishSilently() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            overrideActivityTransition(OVERRIDE_TRANSITION_CLOSE, 0, 0)
        } else {
            @Suppress("DEPRECATION")
            overridePendingTransition(0, 0)
        }
        finish()
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    companion object {
        // Must match kBridgeShareAction in tweak_analyzer.h (26 chars == android.intent.action.SEND)
        const val ACTION_SHARE_APP: String = "com.bigfolder.SHARE_APP_V1"
        private const val EXTRA_MISHARE_PKG: String = "com.miui.mishare.extra.MISHARE_APK_PACKAGE_NAME"

        internal fun normalizePackageCandidate(raw: String?): String? {
            var s = raw?.trim().orEmpty()
            if (s.isEmpty()) return null
            if (s.startsWith("ComponentInfo{") && s.endsWith("}")) {
                s = s.substring("ComponentInfo{".length, s.length - 1).trim()
            }
            if (s.startsWith("package:", ignoreCase = true)) {
                s = s.substringAfter(':').trim()
            }
            val slash = s.indexOf('/')
            if (slash > 0) {
                s = s.substring(0, slash).trim()
            }
            return s.takeIf { it.isNotEmpty() }
        }
    }
}
