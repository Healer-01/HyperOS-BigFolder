package com.healer.hyperos.bigfolder.bridge

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import com.healer.hyperos.bigfolder.BuildConfig
import java.io.File
import java.io.FileNotFoundException

class ApkProvider : ContentProvider() {
    data class ApkEntry(
        val file: File,
        val displayName: String,
    )

    override fun onCreate(): Boolean = true

    override fun getType(uri: Uri): String = MIME_APK

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? {
        val entry = resolve(uri) ?: return null
        val cols = if (projection.isNullOrEmpty()) {
            arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        } else {
            projection.filterNotNull().toTypedArray()
        }
        val cursor = MatrixCursor(cols, 1)
        val row = cursor.newRow()
        for (col in cols) {
            when (col) {
                OpenableColumns.DISPLAY_NAME -> row.add(entry.displayName)
                OpenableColumns.SIZE -> row.add(entry.file.length())
                else -> row.add(null)
            }
        }
        return cursor
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        if (mode != "r") {
            throw SecurityException("ApkProvider only supports read-only mode")
        }
        val entry = resolve(uri) ?: throw FileNotFoundException("APK not found for $uri")
        return ParcelFileDescriptor.open(entry.file, ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    private fun resolve(uri: Uri): ApkEntry? {
        val ctx = context ?: return null
        val pkg = uri.lastPathSegment?.trim().orEmpty()
        if (!isValidPackageName(pkg)) return null
        return entryOf(ctx, pkg)
    }

    companion object {
        const val AUTHORITY: String = "${BuildConfig.APPLICATION_ID}.apk"
        const val MIME_APK: String = "application/vnd.android.package-archive"

        private val PKG_REGEX = Regex("^[a-zA-Z0-9_]+(\\.[a-zA-Z0-9_]+)+$")
        private val UNSAFE_FILE_CHARS = Regex("[\\\\/:*?\"<>|]")

        fun isValidPackageName(pkg: String): Boolean =
            pkg.length in 3..255 && PKG_REGEX.matches(pkg)

        fun buildShareFileName(label: String?, versionName: String?, fallbackPkg: String): String {
            val baseRaw = label?.trim().takeUnless { it.isNullOrEmpty() } ?: fallbackPkg
            val safeBase = UNSAFE_FILE_CHARS.replace(baseRaw, "_").trim().ifEmpty { "app" }
            val safeVer = versionName?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?.let { UNSAFE_FILE_CHARS.replace(it, "_").trim() }
                ?.takeIf { it.isNotEmpty() }
            return if (safeVer != null) "${safeBase}_${safeVer}.apk" else "${safeBase}.apk"
        }

        fun uriFor(packageName: String): Uri =
            Uri.parse("content://$AUTHORITY/${Uri.encode(packageName)}")

        fun entryOf(context: Context, packageName: String): ApkEntry? {
            if (!isValidPackageName(packageName)) return null
            val pm = context.packageManager
            val appInfo = runCatching { pm.getApplicationInfo(packageName, 0) }.getOrNull()
                ?: return null
            val apkPath = appInfo.publicSourceDir?.takeIf { it.isNotBlank() }
                ?: appInfo.sourceDir?.takeIf { it.isNotBlank() }
                ?: return null
            val file = File(apkPath)
            if (!file.isFile || !file.canRead()) return null
            val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrNull()
            val versionName = runCatching { pm.getPackageInfo(packageName, 0).versionName }.getOrNull()
            val name = buildShareFileName(label, versionName, packageName)
            return ApkEntry(file = file, displayName = name)
        }
    }
}
