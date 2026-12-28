package com.healer.hyperos.bigfolder.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BigFolderGeometryTest {
    @Test
    fun layout4x4Has15LargeAnd4MiniIconsWithoutOverlapOrClip() {
        val defaults = BigFolderSettings()
        val m = BigFolderGeometry.compute(
            folderWidth = 220.0,
            folderHeight = 220.0,
            cols = 4,
            rows = 4,
            edgePercent = defaults.edge4x4,
            innerPercent = defaults.inner4x4,
            smallInnerPercent = defaults.small4x4,
            useHeightForCrossGap = false,
            itemCount = 25,
        )

        assertEquals(19, m.slots.size)
        assertEquals(15, m.slots.count { !it.isMiniIcon })
        assertEquals(4, m.slots.count { it.isMiniIcon })
        assertTrue("Large icon size must be healthy", m.largeIconSize > 30.0)
        assertTrue("Small icon size must be positive", m.smallIconSize > 12.0)

        for (slot in m.slots) {
            assertTrue("left >= 0", slot.left >= 0.0)
            assertTrue("top >= 0", slot.top >= 0.0)
            assertTrue("right <= W", slot.left + slot.size <= 220.001)
            assertTrue("bottom <= H", slot.top + slot.size <= 220.001)
        }
    }

    @Test
    fun layout4x4ExactFull16ShowsAllLargeIcons() {
        val defaults = BigFolderSettings()
        val m = BigFolderGeometry.compute(
            folderWidth = 220.0,
            folderHeight = 220.0,
            cols = 4,
            rows = 4,
            edgePercent = defaults.edge4x4,
            innerPercent = defaults.inner4x4,
            smallInnerPercent = defaults.small4x4,
            itemCount = 16,
        )

        assertEquals(16, m.slots.size)
        assertTrue(m.slots.all { !it.isMiniIcon })
    }

    @Test
    fun layout4x2FitsWithinWide2x1FolderBounds() {
        val defaults = BigFolderSettings()
        val m = BigFolderGeometry.compute(
            folderWidth = 220.0,
            folderHeight = 104.0,
            cols = 4,
            rows = 2,
            edgePercent = defaults.edge4x2,
            innerPercent = defaults.inner4x2,
            smallInnerPercent = defaults.small4x2,
            useHeightForCrossGap = true,
            itemCount = 15,
        )

        assertEquals(11, m.slots.size)
        assertEquals(7, m.slots.count { !it.isMiniIcon })
        assertEquals(4, m.slots.count { it.isMiniIcon })
        assertTrue("Large icon size must fit 2 rows", m.largeIconSize > 24.0)
        assertTrue("Horizontal gap non-negative", m.gapX >= 0.0)
        assertTrue("Vertical gap non-negative", m.gapY >= 0.0)

        for (slot in m.slots) {
            assertTrue("left >= 0", slot.left >= 0.0)
            assertTrue("top >= 0", slot.top >= 0.0)
            assertTrue("right <= W", slot.left + slot.size <= 220.001)
            assertTrue("bottom <= H", slot.top + slot.size <= 104.001)
        }
    }

    @Test
    fun layout4x2ExactFull8ShowsAllLargeIcons() {
        val defaults = BigFolderSettings()
        val m = BigFolderGeometry.compute(
            folderWidth = 220.0,
            folderHeight = 104.0,
            cols = 4,
            rows = 2,
            edgePercent = defaults.edge4x2,
            innerPercent = defaults.inner4x2,
            smallInnerPercent = defaults.small4x2,
            itemCount = 8,
        )

        assertEquals(8, m.slots.size)
        assertFalse(m.slots.any { it.isMiniIcon })
    }

    @Test
    fun layout4x2CrossAxisWidthGapPathStaysInsideBounds() {
        val defaults = BigFolderSettings()
        val m = BigFolderGeometry.compute(
            folderWidth = 220.0,
            folderHeight = 104.0,
            cols = 4,
            rows = 2,
            edgePercent = defaults.edge4x2,
            innerPercent = defaults.inner4x2,
            smallInnerPercent = defaults.small4x2,
            useHeightForCrossGap = false,
            itemCount = 9,
        )

        assertEquals(9, m.slots.size)
        assertEquals(7, m.slots.count { !it.isMiniIcon })
        assertEquals(2, m.slots.count { it.isMiniIcon })
        assertTrue(m.largeIconSize > 20.0)
        for (slot in m.slots) {
            assertTrue(slot.left >= 0.0)
            assertTrue(slot.top >= 0.0)
            assertTrue(slot.left + slot.size <= 220.001)
            assertTrue(slot.top + slot.size <= 104.001)
        }
    }

    @Test
    fun emptyAndSingleItemFoldersProduceValidSlots() {
        val defaults = BigFolderSettings()
        val empty = BigFolderGeometry.compute(
            folderWidth = 220.0,
            folderHeight = 220.0,
            cols = 4,
            rows = 4,
            edgePercent = defaults.edge4x4,
            innerPercent = defaults.inner4x4,
            smallInnerPercent = defaults.small4x4,
            itemCount = 0,
        )
        assertEquals(0, empty.slots.size)

        val single = BigFolderGeometry.compute(
            folderWidth = 220.0,
            folderHeight = 220.0,
            cols = 4,
            rows = 4,
            edgePercent = defaults.edge4x4,
            innerPercent = defaults.inner4x4,
            smallInnerPercent = defaults.small4x4,
            itemCount = 1,
        )
        assertEquals(1, single.slots.size)
        assertFalse(single.slots[0].isMiniIcon)
    }
}
