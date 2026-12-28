package com.healer.hyperos.bigfolder.policy

import kotlin.math.max
import kotlin.math.min

data class FolderSlotRect(
    val left: Double,
    val top: Double,
    val size: Double,
    val isMiniIcon: Boolean,
)

data class FolderLayoutMetrics(
    val padX: Double,
    val padY: Double,
    val gapX: Double,
    val gapY: Double,
    val largeIconSize: Double,
    val smallIconSize: Double,
    val smallGap: Double,
    val slots: List<FolderSlotRect>,
)

/**
 * Mirrors HyperOS 4 `BigFolderCommonStrategy._calItemSizeByWidth`, `calItemSize`,
 * and `setPreviewItemInfos` so the settings preview and JVM unit tests match
 * runtime folder layout geometry accurately.
 */
object BigFolderGeometry {
    fun compute(
        folderWidth: Double,
        folderHeight: Double,
        cols: Int,
        rows: Int,
        edgePercent: Double,
        innerPercent: Double,
        smallInnerPercent: Double,
        useHeightForCrossGap: Boolean = true,
        itemCount: Int = cols * rows + 3,
    ): FolderLayoutMetrics {
        require(folderWidth > 0.0 && folderHeight > 0.0) { "Folder dimensions must be positive" }
        require(cols >= 1 && rows >= 1) { "Grid dimensions must be >= 1" }

        val colGaps = cols - 1
        val rowGaps = rows - 1

        val padX = max(folderWidth * edgePercent, 4.0)
        var gapX = folderWidth * innerPercent
        val itemW = (folderWidth - 2.0 * padX - gapX * colGaps) / cols

        val itemH = if (rows <= 1) {
            folderHeight - 8.0
        } else {
            val crossGap = if (useHeightForCrossGap) folderHeight * innerPercent else gapX
            (folderHeight - 2.0 * padX - crossGap * rowGaps) / rows
        }

        val largeSize = min(itemW, itemH)
        val padY = if (rows == 1) max(0.0, (folderHeight - largeSize) / 2.0) else padX
        val gapY = if (rowGaps > 0) {
            (folderHeight - 2.0 * padY - rows * largeSize) / rowGaps
        } else {
            0.0
        }

        if (itemW > itemH && colGaps > 0) {
            gapX = (folderWidth - 2.0 * padX - cols * largeSize) / colGaps
        }

        val smallGap = folderWidth * smallInnerPercent
        val smallSize = (largeSize - smallGap) / 2.0

        val totalSlots = cols * rows
        val largeIconNum = totalSlots - 1
        val itemsMaxCount = largeIconNum + 4
        val renderCount = min(itemCount.coerceAtLeast(0), itemsMaxCount)
        val exactFull = (itemCount == totalSlots)

        val slots = buildList {
            for (i in 0 until renderCount) {
                val isLarge = i < largeIconNum || (exactFull && i == totalSlots - 1)
                if (isLarge) {
                    val col = i % cols
                    val row = i / cols
                    val x = padX + col * (largeSize + gapX)
                    val y = padY + row * (largeSize + gapY)
                    add(FolderSlotRect(left = x, top = y, size = largeSize, isMiniIcon = false))
                } else {
                    val miniIdx = i - largeIconNum
                    val anchorCol = largeIconNum % cols
                    val anchorRow = largeIconNum / cols
                    val baseX = padX + anchorCol * (largeSize + gapX)
                    val baseY = padY + anchorRow * (largeSize + gapY)
                    val mx = baseX + (miniIdx % 2) * (smallSize + smallGap)
                    val my = baseY + (miniIdx / 2) * (smallSize + smallGap)
                    add(FolderSlotRect(left = mx, top = my, size = smallSize, isMiniIcon = true))
                }
            }
        }

        return FolderLayoutMetrics(
            padX = padX,
            padY = padY,
            gapX = gapX,
            gapY = gapY,
            largeIconSize = largeSize,
            smallIconSize = smallSize,
            smallGap = smallGap,
            slots = slots,
        )
    }
}
