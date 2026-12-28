package com.healer.hyperos.bigfolder.policy

import android.content.SharedPreferences
import com.healer.hyperos.bigfolder.hook.RuntimeConfigSync
import com.healer.hyperos.bigfolder.ui.SettingsRepository
import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BigFolderSettingsTest {
    @Test
    fun defaultsMatchUserConfirmedMappings() {
        val s = BigFolderSettings()
        assertTrue(s.enabled)
        assertTrue(s.enable4x4)
        assertEquals(Target4x4Slot.GRID_2X2_4, s.target4x4)
        assertTrue(s.enable4x2)
        assertTrue(s.map4x2Grid10)
        assertTrue(s.map2x1Grid10)
        assertTrue(s.map2x1)
        assertTrue(s.patchAnim)
        assertTrue(s.disableWallpaperZoom)
        assertTrue(s.enableShareMenu)
        assertTrue(s.forcePadBigFolder)
        assertTrue(s.disableFolderCornerDrag)
        assertTrue(s.enableFolderColumns)
        assertEquals(4, s.folderColumns)
        assertEquals("4x2Grid10 + 2x1Grid10 + 2x1", s.active4x2TargetsSummary())
        assertEquals(3, s.folderFeaturesActiveCount())
        assertEquals(2, s.launcherBasicsActiveCount())
    }

    @Test
    fun categorySummariesReflectGlobalMasterSwitchAndActiveItems() {
        val allOn = BigFolderSettings()
        assertEquals("4×4（2x2Grid4） · 4×2（4x2Grid10 + 2x1Grid10 + 2x1）", allOn.bigFolderCategorySummary())
        assertEquals("已开 3/3 项 · 每行 4 列", allOn.folderFeaturesCategorySummary())
        assertEquals("已开 2/2 项（去壁纸缩放 / 快捷分享）", allOn.launcherBasicsCategorySummary())

        val partial = BigFolderSettings(
            enable4x4 = false,
            enable4x2 = true,
            map4x2Grid10 = true,
            map2x1Grid10 = false,
            map2x1 = false,
            forcePadBigFolder = true,
            disableFolderCornerDrag = false,
            enableFolderColumns = true,
            folderColumns = 6,
            disableWallpaperZoom = false,
            enableShareMenu = true,
        )
        assertEquals(2, partial.folderFeaturesActiveCount())
        assertEquals(1, partial.launcherBasicsActiveCount())
        assertEquals("4×4 已关 · 4×2（4x2Grid10）", partial.bigFolderCategorySummary())
        assertEquals("已开 2/3 项 · 每行 6 列", partial.folderFeaturesCategorySummary())
        assertEquals("已开 1/2 项（快捷分享）", partial.launcherBasicsCategorySummary())

        val noBasics = partial.copy(enableShareMenu = false)
        assertEquals("已开 0/2 项", noBasics.launcherBasicsCategorySummary())

        val masterOff = allOn.copy(enabled = false)
        assertEquals("已随全局总开关暂停", masterOff.bigFolderCategorySummary())
        assertEquals("已随全局总开关暂停", masterOff.folderFeaturesCategorySummary())
        assertEquals("已随全局总开关暂停", masterOff.launcherBasicsCategorySummary())
    }

    @Test
    fun wireConfigRoundTripPreservesAllFields() {
        val custom = BigFolderSettings(
            enabled = true,
            enable4x4 = true,
            target4x4 = Target4x4Slot.GRID_2X2_9,
            enable4x2 = true,
            map4x2Grid10 = false,
            map2x1Grid10 = true,
            map2x1 = true,
            edge4x4 = 0.0725,
            inner4x4 = 0.0510,
            small4x4 = 0.0170,
            edge4x2 = 0.0580,
            inner4x2 = 0.0420,
            small4x2 = 0.0140,
            patchAnim = false,
            disableWallpaperZoom = false,
            enableShareMenu = false,
            forcePadBigFolder = false,
            disableFolderCornerDrag = false,
            enableFolderColumns = true,
            folderColumns = 6,
        )
        val wire = custom.toWireConfig()
        val parsed = BigFolderSettings.fromWireConfig(wire)
        assertEquals(custom.enabled, parsed.enabled)
        assertEquals(custom.enable4x4, parsed.enable4x4)
        assertEquals(custom.target4x4, parsed.target4x4)
        assertEquals(custom.enable4x2, parsed.enable4x2)
        assertEquals(custom.map4x2Grid10, parsed.map4x2Grid10)
        assertEquals(custom.map2x1Grid10, parsed.map2x1Grid10)
        assertEquals(custom.map2x1, parsed.map2x1)
        assertEquals(custom.edge4x4, parsed.edge4x4, 1e-4)
        assertEquals(custom.inner4x4, parsed.inner4x4, 1e-4)
        assertEquals(custom.small4x4, parsed.small4x4, 1e-4)
        assertEquals(custom.edge4x2, parsed.edge4x2, 1e-4)
        assertEquals(custom.inner4x2, parsed.inner4x2, 1e-4)
        assertEquals(custom.small4x2, parsed.small4x2, 1e-4)
        assertEquals(custom.patchAnim, parsed.patchAnim)
        assertEquals(custom.disableWallpaperZoom, parsed.disableWallpaperZoom)
        assertEquals(custom.enableShareMenu, parsed.enableShareMenu)
        assertEquals(custom.forcePadBigFolder, parsed.forcePadBigFolder)
        assertEquals(custom.disableFolderCornerDrag, parsed.disableFolderCornerDrag)
        assertEquals(custom.enableFolderColumns, parsed.enableFolderColumns)
        assertEquals(custom.folderColumns, parsed.folderColumns)
    }

    @Test
    fun folderColumnsClampsBoundaryValuesAndRoundTripsThroughPrefs() {
        assertEquals(1, BigFolderSettings(folderColumns = 0).sanitized().folderColumns)
        assertEquals(1, BigFolderSettings(folderColumns = -99).sanitized().folderColumns)
        assertEquals(16, BigFolderSettings(folderColumns = 17).sanitized().folderColumns)
        assertEquals(16, BigFolderSettings(folderColumns = 999).sanitized().folderColumns)
        assertEquals(1, BigFolderSettings(folderColumns = 1).sanitized().folderColumns)
        assertEquals(16, BigFolderSettings(folderColumns = 16).sanitized().folderColumns)

        val prefs = InMemorySharedPreferences()
        val expected = BigFolderSettings(
            disableWallpaperZoom = false,
            enableShareMenu = true,
            forcePadBigFolder = false,
            disableFolderCornerDrag = true,
            enableFolderColumns = false,
            folderColumns = 7,
        )
        SettingsContract.write(prefs, expected)
        val loaded = SettingsContract.read(prefs)
        assertEquals(expected.enabled, loaded.enabled)
        assertEquals(expected.enable4x4, loaded.enable4x4)
        assertEquals(expected.target4x4, loaded.target4x4)
        assertEquals(expected.enable4x2, loaded.enable4x2)
        assertEquals(expected.disableWallpaperZoom, loaded.disableWallpaperZoom)
        assertEquals(expected.enableShareMenu, loaded.enableShareMenu)
        assertEquals(expected.forcePadBigFolder, loaded.forcePadBigFolder)
        assertEquals(expected.disableFolderCornerDrag, loaded.disableFolderCornerDrag)
        assertEquals(expected.enableFolderColumns, loaded.enableFolderColumns)
        assertEquals(expected.folderColumns, loaded.folderColumns)
        assertEquals(expected.edge4x4, loaded.edge4x4, 1e-5)
        assertEquals(expected.inner4x4, loaded.inner4x4, 1e-5)
        assertEquals(expected.small4x4, loaded.small4x4, 1e-5)
        assertEquals(expected.edge4x2, loaded.edge4x2, 1e-5)
        assertEquals(expected.inner4x2, loaded.inner4x2, 1e-5)
        assertEquals(expected.small4x2, loaded.small4x2, 1e-5)
    }

    @Test
    fun sanitizeClampsNaNInfinityAndOverBudgetSpacing() {
        val broken = BigFolderSettings(
            edge4x4 = Double.NaN,
            inner4x4 = Double.POSITIVE_INFINITY,
            small4x4 = -5.0,
            edge4x2 = 0.50,
            inner4x2 = 0.50,
            small4x2 = 9.0,
        ).sanitized()

        assertTrue(broken.edge4x4 in BigFolderSettings.MIN_EDGE..BigFolderSettings.MAX_EDGE)
        assertTrue(broken.inner4x4 in BigFolderSettings.MIN_INNER..BigFolderSettings.MAX_INNER)
        assertTrue(broken.small4x4 in BigFolderSettings.MIN_SMALL..BigFolderSettings.MAX_SMALL)
        assertTrue(broken.edge4x2 in BigFolderSettings.MIN_EDGE..BigFolderSettings.MAX_EDGE)
        assertTrue(broken.inner4x2 in BigFolderSettings.MIN_INNER..BigFolderSettings.MAX_INNER)
        assertTrue(broken.small4x2 in BigFolderSettings.MIN_SMALL..BigFolderSettings.MAX_SMALL)
        assertTrue(2.0 * broken.edge4x2 + 3.0 * broken.inner4x2 <= 0.6501)
    }

    @Test
    fun parseMalformedWireConfigFallsBackSafely() {
        val parsed = BigFolderSettings.fromWireConfig(
            """
            # comment line
            invalid_line_without_equals
            enabled=notabool
            target_4x4=UnknownSlot
            edge_4x4=abc
            map_2x1=1
            folder_columns=notanint
            disable_wallpaper_zoom=invalid
            """.trimIndent(),
        )
        assertTrue(parsed.enabled)
        assertEquals(Target4x4Slot.GRID_2X2_4, parsed.target4x4)
        assertTrue(parsed.map2x1)
        assertEquals(4, parsed.folderColumns)
        assertTrue(parsed.disableWallpaperZoom)
        assertEquals(SpacingPreset.BALANCED.edge4x4, parsed.edge4x4, 1e-6)
    }

    @Test
    fun configMirrorWritesAtomicallyAndOverwritesCleanly() {
        val tmpDir = Files.createTempDirectory("bigfolder_mirror_test").toFile()
        try {
            val nestedDir = File(tmpDir, "nested/media")
            val first = BigFolderSettings(map2x1 = false, edge4x4 = 0.065).toWireConfig()
            assertTrue(SettingsRepository.writeConfigMirrorAtomically(nestedDir, first))
            val dst = File(nestedDir, "hyperos_bigfolder.cfg")
            assertTrue(dst.isFile)
            assertFalse(File(nestedDir, "hyperos_bigfolder.cfg.tmp").exists())
            assertEquals(first, dst.readText(Charsets.UTF_8))

            val second = BigFolderSettings(map2x1 = true, edge4x4 = 0.080).toWireConfig()
            assertTrue(SettingsRepository.writeConfigMirrorAtomically(nestedDir, second))
            assertEquals(second, dst.readText(Charsets.UTF_8))
            assertFalse(File(nestedDir, "hyperos_bigfolder.cfg.tmp").exists())

            assertFalse(SettingsRepository.writeConfigMirrorAtomically(null, second))
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun runtimeConfigSyncSkipsEmptyPrefsAndPreservesUnchangedMtime() {
        val tmpDir = Files.createTempDirectory("bigfolder_runtime_sync_test").toFile()
        try {
            val homeDe = File(tmpDir, "user_de/0/com.miui.home/files")
            val homeCe = File(tmpDir, "user/0/com.miui.home/files")

            // 1. Empty RemotePreferences must NOT create a default file that shadows Android/media or /data/local/tmp
            val emptyPrefs = InMemorySharedPreferences()
            val emptySummary = RuntimeConfigSync.syncPreferencesToDirs(
                prefs = emptyPrefs,
                dirs = listOf(homeDe, homeCe),
                forceWrite = false,
            )
            assertTrue(emptySummary.skippedEmpty)
            assertEquals(0, emptySummary.writtenCount)
            assertFalse(File(homeDe, "hyperos_bigfolder.cfg").exists())
            assertFalse(File(homeCe, "hyperos_bigfolder.cfg").exists())

            // 2. Populated RemotePreferences writes atomically on first sync
            val populatedPrefs = InMemorySharedPreferences()
            SettingsContract.write(populatedPrefs, BigFolderSettings(map2x1 = true, edge4x4 = 0.072))
            val firstSummary = RuntimeConfigSync.syncPreferencesToDirs(
                prefs = populatedPrefs,
                dirs = listOf(homeDe, homeCe),
                forceWrite = false,
            )
            assertFalse(firstSummary.skippedEmpty)
            assertEquals(2, firstSummary.writtenCount)
            assertEquals(0, firstSummary.unchangedCount)

            val cfgDe = File(homeDe, "hyperos_bigfolder.cfg")
            val cfgCe = File(homeCe, "hyperos_bigfolder.cfg")
            val oldTimeMs = 1_700_000_000_000L
            assertTrue(cfgDe.setLastModified(oldTimeMs))
            assertTrue(cfgCe.setLastModified(oldTimeMs))

            // 3. Re-syncing identical content on startup (forceWrite=false) must NOT rewrite or bump mtime
            val secondSummary = RuntimeConfigSync.syncPreferencesToDirs(
                prefs = populatedPrefs,
                dirs = listOf(homeDe, homeCe),
                forceWrite = false,
            )
            assertEquals(0, secondSummary.writtenCount)
            assertEquals(2, secondSummary.unchangedCount)
            assertEquals(oldTimeMs, cfgDe.lastModified())
            assertEquals(oldTimeMs, cfgCe.lastModified())

            // 4. Live preference listener (forceWrite=true) updates file & mtime even if content matches
            val forcedSummary = RuntimeConfigSync.syncPreferencesToDirs(
                prefs = populatedPrefs,
                dirs = listOf(homeDe, homeCe),
                forceWrite = true,
            )
            assertEquals(2, forcedSummary.writtenCount)
            assertTrue(cfgDe.lastModified() > oldTimeMs)

            // 5. Changed preference content updates atomically with forceWrite=false
            SettingsContract.write(populatedPrefs, BigFolderSettings(map2x1 = false, edge4x4 = 0.080))
            val updatedSummary = RuntimeConfigSync.syncPreferencesToDirs(
                prefs = populatedPrefs,
                dirs = listOf(homeDe, homeCe),
                forceWrite = false,
            )
            assertEquals(2, updatedSummary.writtenCount)
            assertTrue(cfgDe.readText(Charsets.UTF_8).contains("map_2x1=0"))
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    private class InMemorySharedPreferences : SharedPreferences {
        private val data = LinkedHashMap<String, Any?>()

        override fun getAll(): MutableMap<String, *> = LinkedHashMap(data)
        override fun getString(key: String?, defValue: String?): String? =
            (data[key] as? String) ?: defValue
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            (data[key] as? MutableSet<String>) ?: defValues
        override fun getInt(key: String?, defValue: Int): Int = (data[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (data[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (data[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean =
            (data[key] as? Boolean) ?: defValue
        override fun contains(key: String?): Boolean = data.containsKey(key)

        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = LinkedHashMap<String, Any?>()
            private var clearAll = false

            override fun putString(key: String?, value: String?) = apply { if (key != null) pending[key] = value }
            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply { if (key != null) pending[key] = values }
            override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?) = apply { if (key != null) pending[key] = null }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean {
                apply()
                return true
            }
            override fun apply() {
                if (clearAll) data.clear()
                for ((k, v) in pending) {
                    if (v == null) data.remove(k) else data[k] = v
                }
            }
        }

        override fun registerOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit

        override fun unregisterOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit
    }
}
