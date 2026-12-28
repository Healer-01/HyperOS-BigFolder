package com.healer.hyperos.bigfolder.policy

import android.content.SharedPreferences
import java.util.Locale

enum class Target4x4Slot(
    val wireValue: String,
    val displayName: String,
    val description: String,
) {
    GRID_2X2_4(
        wireValue = "2x2Grid4",
        displayName = "2×2 四宫格（默认）",
        description = "替换原 2×2 四宫格为 4×4，同时保留原生 3×3 九宫格",
    ),
    GRID_2X2_9(
        wireValue = "2x2Grid9",
        displayName = "3×3 九宫格",
        description = "替换原 3×3 九宫格为 4×4，保留 2×2 四宫格",
    );

    companion object {
        fun fromWire(value: String?): Target4x4Slot =
            entries.firstOrNull { it.wireValue == value } ?: GRID_2X2_4
    }
}

enum class SpacingPreset(
    val displayName: String,
    val edge4x4: Double,
    val inner4x4: Double,
    val small4x4: Double,
    val edge4x2: Double,
    val inner4x2: Double,
    val small4x2: Double,
) {
    COMPACT("超大图标", 0.032, 0.020, 0.010, 0.022, 0.018, 0.010),
    BALANCED("仿 P1 标准", 0.042, 0.026, 0.012, 0.028, 0.022, 0.012),
    RELAXED("宽松", 0.058, 0.040, 0.014, 0.042, 0.032, 0.014),
}

data class BigFolderSettings(
    val enabled: Boolean = true,
    val enable4x4: Boolean = true,
    val target4x4: Target4x4Slot = Target4x4Slot.GRID_2X2_4,
    val enable4x2: Boolean = true,
    val map4x2Grid10: Boolean = true,
    val map2x1Grid10: Boolean = true,
    val map2x1: Boolean = true,
    val edge4x4: Double = SpacingPreset.BALANCED.edge4x4,
    val inner4x4: Double = SpacingPreset.BALANCED.inner4x4,
    val small4x4: Double = SpacingPreset.BALANCED.small4x4,
    val edge4x2: Double = SpacingPreset.BALANCED.edge4x2,
    val inner4x2: Double = SpacingPreset.BALANCED.inner4x2,
    val small4x2: Double = SpacingPreset.BALANCED.small4x2,
    val patchAnim: Boolean = true,
    // 5 ported standalone launcher tweaks
    val disableWallpaperZoom: Boolean = true,
    val enableShareMenu: Boolean = true,
    val forcePadBigFolder: Boolean = true,
    val disableFolderCornerDrag: Boolean = true,
    val enableFolderColumns: Boolean = true,
    val folderColumns: Int = DEFAULT_FOLDER_COLUMNS,
) {
    fun sanitized(): BigFolderSettings {
        val (e44, i44) = sanitizeFourColumnBudget(
            clampFinite(edge4x4, MIN_EDGE, MAX_EDGE, SpacingPreset.BALANCED.edge4x4),
            clampFinite(inner4x4, MIN_INNER, MAX_INNER, SpacingPreset.BALANCED.inner4x4),
        )
        val (e42, i42) = sanitizeFourColumnBudget(
            clampFinite(edge4x2, MIN_EDGE, MAX_EDGE, SpacingPreset.BALANCED.edge4x2),
            clampFinite(inner4x2, MIN_INNER, MAX_INNER, SpacingPreset.BALANCED.inner4x2),
        )
        return copy(
            edge4x4 = e44,
            inner4x4 = i44,
            small4x4 = clampFinite(small4x4, MIN_SMALL, MAX_SMALL, SpacingPreset.BALANCED.small4x4),
            edge4x2 = e42,
            inner4x2 = i42,
            small4x2 = clampFinite(small4x2, MIN_SMALL, MAX_SMALL, SpacingPreset.BALANCED.small4x2),
            folderColumns = folderColumns.coerceIn(MIN_FOLDER_COLUMNS, MAX_FOLDER_COLUMNS),
        )
    }

    fun withPreset(preset: SpacingPreset): BigFolderSettings = copy(
        edge4x4 = preset.edge4x4,
        inner4x4 = preset.inner4x4,
        small4x4 = preset.small4x4,
        edge4x2 = preset.edge4x2,
        inner4x2 = preset.inner4x2,
        small4x2 = preset.small4x2,
    ).sanitized()

    fun active4x2TargetsSummary(): String {
        if (!enable4x2) return "已关闭"
        val items = buildList {
            if (map4x2Grid10) add("4x2Grid10")
            if (map2x1Grid10) add("2x1Grid10")
            if (map2x1) add("2x1")
        }
        return if (items.isEmpty()) "未选择任何映射槽位" else items.joinToString(" + ")
    }

    fun folderFeaturesActiveCount(): Int =
        listOf(forcePadBigFolder, disableFolderCornerDrag, enableFolderColumns).count { it }

    fun launcherBasicsActiveCount(): Int =
        listOf(disableWallpaperZoom, enableShareMenu).count { it }

    fun bigFolderCategorySummary(): String {
        if (!enabled) return "已随全局总开关暂停"
        val s44 = if (enable4x4) "4×4（${target4x4.wireValue}）" else "4×4 已关"
        val s42 = if (enable4x2) "4×2（${active4x2TargetsSummary()}）" else "4×2 已关"
        return "$s44 · $s42"
    }

    fun folderFeaturesCategorySummary(): String {
        if (!enabled) return "已随全局总开关暂停"
        val active = folderFeaturesActiveCount()
        val colsSuffix = if (enableFolderColumns) " · 每行 $folderColumns 列" else ""
        return "已开 $active/3 项$colsSuffix"
    }

    fun launcherBasicsCategorySummary(): String {
        if (!enabled) return "已随全局总开关暂停"
        val activeItems = buildList {
            if (disableWallpaperZoom) add("去壁纸缩放")
            if (enableShareMenu) add("快捷分享")
        }
        return if (activeItems.isEmpty()) {
            "已开 0/2 项"
        } else {
            "已开 ${activeItems.size}/2 项（${activeItems.joinToString(" / ")}）"
        }
    }

    fun toWireConfig(): String {
        val s = sanitized()
        return buildString {
            appendLine("version=1")
            appendLine("enabled=${if (s.enabled) 1 else 0}")
            appendLine("enable_4x4=${if (s.enable4x4) 1 else 0}")
            appendLine("target_4x4=${s.target4x4.wireValue}")
            appendLine("enable_4x2=${if (s.enable4x2) 1 else 0}")
            appendLine("map_4x2grid10=${if (s.map4x2Grid10) 1 else 0}")
            appendLine("map_2x1grid10=${if (s.map2x1Grid10) 1 else 0}")
            appendLine("map_2x1=${if (s.map2x1) 1 else 0}")
            appendLine(String.format(Locale.US, "edge_4x4=%.4f", s.edge4x4))
            appendLine(String.format(Locale.US, "inner_4x4=%.4f", s.inner4x4))
            appendLine(String.format(Locale.US, "small_4x4=%.4f", s.small4x4))
            appendLine(String.format(Locale.US, "edge_4x2=%.4f", s.edge4x2))
            appendLine(String.format(Locale.US, "inner_4x2=%.4f", s.inner4x2))
            appendLine(String.format(Locale.US, "small_4x2=%.4f", s.small4x2))
            appendLine("patch_anim=${if (s.patchAnim) 1 else 0}")
            appendLine("disable_wallpaper_zoom=${if (s.disableWallpaperZoom) 1 else 0}")
            appendLine("enable_share_menu=${if (s.enableShareMenu) 1 else 0}")
            appendLine("force_pad_big_folder=${if (s.forcePadBigFolder) 1 else 0}")
            appendLine("disable_folder_corner_drag=${if (s.disableFolderCornerDrag) 1 else 0}")
            appendLine("enable_folder_columns=${if (s.enableFolderColumns) 1 else 0}")
            appendLine("folder_columns=${s.folderColumns}")
        }
    }

    companion object {
        const val MIN_EDGE = 0.015
        const val MAX_EDGE = 0.140
        const val MIN_INNER = 0.008
        const val MAX_INNER = 0.100
        const val MIN_SMALL = 0.005
        const val MAX_SMALL = 0.050
        const val MIN_FOLDER_COLUMNS = 1
        const val MAX_FOLDER_COLUMNS = 16
        const val DEFAULT_FOLDER_COLUMNS = 4
        private const val MAX_USED_WIDTH_RATIO = 0.65

        private fun clampFinite(value: Double, min: Double, max: Double, fallback: Double): Double {
            if (!value.isFinite()) return fallback
            return value.coerceIn(min, max)
        }

        private fun sanitizeFourColumnBudget(edge: Double, inner: Double): Pair<Double, Double> {
            val used = 2.0 * edge + 3.0 * inner
            if (used <= MAX_USED_WIDTH_RATIO) return edge to inner
            val scale = MAX_USED_WIDTH_RATIO / used
            return (edge * scale) to (inner * scale)
        }

        fun fromWireConfig(text: String): BigFolderSettings {
            var s = BigFolderSettings()
            text.lineSequence().forEach { rawLine ->
                val line = rawLine.trim()
                if (line.isEmpty() || line.startsWith("#")) return@forEach
                val idx = line.indexOf('=')
                if (idx <= 0) return@forEach
                val k = line.substring(0, idx).trim()
                val v = line.substring(idx + 1).trim()
                when (k) {
                    "enabled" -> parseBool(v)?.let { s = s.copy(enabled = it) }
                    "enable_4x4" -> parseBool(v)?.let { s = s.copy(enable4x4 = it) }
                    "target_4x4" -> s = s.copy(target4x4 = Target4x4Slot.fromWire(v))
                    "enable_4x2" -> parseBool(v)?.let { s = s.copy(enable4x2 = it) }
                    "map_4x2grid10" -> parseBool(v)?.let { s = s.copy(map4x2Grid10 = it) }
                    "map_2x1grid10" -> parseBool(v)?.let { s = s.copy(map2x1Grid10 = it) }
                    "map_2x1" -> parseBool(v)?.let { s = s.copy(map2x1 = it) }
                    "edge_4x4" -> v.toDoubleOrNull()?.let { s = s.copy(edge4x4 = it) }
                    "inner_4x4" -> v.toDoubleOrNull()?.let { s = s.copy(inner4x4 = it) }
                    "small_4x4" -> v.toDoubleOrNull()?.let { s = s.copy(small4x4 = it) }
                    "edge_4x2" -> v.toDoubleOrNull()?.let { s = s.copy(edge4x2 = it) }
                    "inner_4x2" -> v.toDoubleOrNull()?.let { s = s.copy(inner4x2 = it) }
                    "small_4x2" -> v.toDoubleOrNull()?.let { s = s.copy(small4x2 = it) }
                    "patch_anim" -> parseBool(v)?.let { s = s.copy(patchAnim = it) }
                    "disable_wallpaper_zoom" -> parseBool(v)?.let { s = s.copy(disableWallpaperZoom = it) }
                    "enable_share_menu" -> parseBool(v)?.let { s = s.copy(enableShareMenu = it) }
                    "force_pad_big_folder" -> parseBool(v)?.let { s = s.copy(forcePadBigFolder = it) }
                    "disable_folder_corner_drag" -> parseBool(v)?.let { s = s.copy(disableFolderCornerDrag = it) }
                    "enable_folder_columns" -> parseBool(v)?.let { s = s.copy(enableFolderColumns = it) }
                    "folder_columns" -> v.toIntOrNull()?.let { s = s.copy(folderColumns = it) }
                }
            }
            return s.sanitized()
        }

        private fun parseBool(v: String): Boolean? = when (v.lowercase(Locale.US)) {
            "1", "true", "yes" -> true
            "0", "false", "no" -> false
            else -> null
        }
    }
}

object SettingsContract {
    const val PREFS_NAME = "bigfolder_prefs"

    private const val KEY_ENABLED = "enabled"
    private const val KEY_ENABLE_4X4 = "enable_4x4"
    private const val KEY_TARGET_4X4 = "target_4x4"
    private const val KEY_ENABLE_4X2 = "enable_4x2"
    private const val KEY_MAP_4X2_GRID10 = "map_4x2grid10"
    private const val KEY_MAP_2X1_GRID10 = "map_2x1grid10"
    private const val KEY_MAP_2X1 = "map_2x1"
    private const val KEY_EDGE_4X4 = "edge_4x4"
    private const val KEY_INNER_4X4 = "inner_4x4"
    private const val KEY_SMALL_4X4 = "small_4x4"
    private const val KEY_EDGE_4X2 = "edge_4x2"
    private const val KEY_INNER_4X2 = "inner_4x2"
    private const val KEY_SMALL_4X2 = "small_4x2"
    private const val KEY_PATCH_ANIM = "patch_anim"
    private const val KEY_DISABLE_WALLPAPER_ZOOM = "disable_wallpaper_zoom"
    private const val KEY_ENABLE_SHARE_MENU = "enable_share_menu"
    private const val KEY_FORCE_PAD_BIG_FOLDER = "force_pad_big_folder"
    private const val KEY_DISABLE_FOLDER_CORNER_DRAG = "disable_folder_corner_drag"
    private const val KEY_ENABLE_FOLDER_COLUMNS = "enable_folder_columns"
    private const val KEY_FOLDER_COLUMNS = "folder_columns"

    fun read(prefs: SharedPreferences): BigFolderSettings {
        val defaults = BigFolderSettings()
        return BigFolderSettings(
            enabled = prefs.getBoolean(KEY_ENABLED, defaults.enabled),
            enable4x4 = prefs.getBoolean(KEY_ENABLE_4X4, defaults.enable4x4),
            target4x4 = Target4x4Slot.fromWire(prefs.getString(KEY_TARGET_4X4, defaults.target4x4.wireValue)),
            enable4x2 = prefs.getBoolean(KEY_ENABLE_4X2, defaults.enable4x2),
            map4x2Grid10 = prefs.getBoolean(KEY_MAP_4X2_GRID10, defaults.map4x2Grid10),
            map2x1Grid10 = prefs.getBoolean(KEY_MAP_2X1_GRID10, defaults.map2x1Grid10),
            map2x1 = prefs.getBoolean(KEY_MAP_2X1, defaults.map2x1),
            edge4x4 = prefs.getFloat(KEY_EDGE_4X4, defaults.edge4x4.toFloat()).toDouble(),
            inner4x4 = prefs.getFloat(KEY_INNER_4X4, defaults.inner4x4.toFloat()).toDouble(),
            small4x4 = prefs.getFloat(KEY_SMALL_4X4, defaults.small4x4.toFloat()).toDouble(),
            edge4x2 = prefs.getFloat(KEY_EDGE_4X2, defaults.edge4x2.toFloat()).toDouble(),
            inner4x2 = prefs.getFloat(KEY_INNER_4X2, defaults.inner4x2.toFloat()).toDouble(),
            small4x2 = prefs.getFloat(KEY_SMALL_4X2, defaults.small4x2.toFloat()).toDouble(),
            patchAnim = prefs.getBoolean(KEY_PATCH_ANIM, defaults.patchAnim),
            disableWallpaperZoom = prefs.getBoolean(KEY_DISABLE_WALLPAPER_ZOOM, defaults.disableWallpaperZoom),
            enableShareMenu = prefs.getBoolean(KEY_ENABLE_SHARE_MENU, defaults.enableShareMenu),
            forcePadBigFolder = prefs.getBoolean(KEY_FORCE_PAD_BIG_FOLDER, defaults.forcePadBigFolder),
            disableFolderCornerDrag = prefs.getBoolean(KEY_DISABLE_FOLDER_CORNER_DRAG, defaults.disableFolderCornerDrag),
            enableFolderColumns = prefs.getBoolean(KEY_ENABLE_FOLDER_COLUMNS, defaults.enableFolderColumns),
            folderColumns = prefs.getInt(KEY_FOLDER_COLUMNS, defaults.folderColumns),
        ).sanitized()
    }

    fun write(prefs: SharedPreferences, settings: BigFolderSettings) {
        val s = settings.sanitized()
        prefs.edit()
            .putBoolean(KEY_ENABLED, s.enabled)
            .putBoolean(KEY_ENABLE_4X4, s.enable4x4)
            .putString(KEY_TARGET_4X4, s.target4x4.wireValue)
            .putBoolean(KEY_ENABLE_4X2, s.enable4x2)
            .putBoolean(KEY_MAP_4X2_GRID10, s.map4x2Grid10)
            .putBoolean(KEY_MAP_2X1_GRID10, s.map2x1Grid10)
            .putBoolean(KEY_MAP_2X1, s.map2x1)
            .putFloat(KEY_EDGE_4X4, s.edge4x4.toFloat())
            .putFloat(KEY_INNER_4X4, s.inner4x4.toFloat())
            .putFloat(KEY_SMALL_4X4, s.small4x4.toFloat())
            .putFloat(KEY_EDGE_4X2, s.edge4x2.toFloat())
            .putFloat(KEY_INNER_4X2, s.inner4x2.toFloat())
            .putFloat(KEY_SMALL_4X2, s.small4x2.toFloat())
            .putBoolean(KEY_PATCH_ANIM, s.patchAnim)
            .putBoolean(KEY_DISABLE_WALLPAPER_ZOOM, s.disableWallpaperZoom)
            .putBoolean(KEY_ENABLE_SHARE_MENU, s.enableShareMenu)
            .putBoolean(KEY_FORCE_PAD_BIG_FOLDER, s.forcePadBigFolder)
            .putBoolean(KEY_DISABLE_FOLDER_CORNER_DRAG, s.disableFolderCornerDrag)
            .putBoolean(KEY_ENABLE_FOLDER_COLUMNS, s.enableFolderColumns)
            .putInt(KEY_FOLDER_COLUMNS, s.folderColumns)
            .apply()
    }
}
