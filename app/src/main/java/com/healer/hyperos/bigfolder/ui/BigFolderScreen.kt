package com.healer.hyperos.bigfolder.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.healer.hyperos.bigfolder.BuildConfig
import com.healer.hyperos.bigfolder.hook.BigFolderModuleEntry
import com.healer.hyperos.bigfolder.policy.BigFolderGeometry
import com.healer.hyperos.bigfolder.policy.BigFolderSettings
import com.healer.hyperos.bigfolder.policy.SpacingPreset
import com.healer.hyperos.bigfolder.policy.Target4x4Slot
import java.util.Locale
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.HorizontalDivider
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.Slider
import top.yukonga.miuix.kmp.basic.SmallTitle
import top.yukonga.miuix.kmp.basic.Surface
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.extra.SuperArrow
import top.yukonga.miuix.kmp.extra.SuperSwitch
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Back
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.utils.scrollEndHaptic

private const val ADB_LOG_CMD = "adb logcat -d -s HyperBigFolder"
private const val ADB_STATUS_CMD =
    "adb shell \"su -c 'cat /data/user_de/0/com.miui.home/files/hyperos_bigfolder.status 2>/dev/null || cat /data/user/0/com.miui.home/files/hyperos_bigfolder.status'\""

private enum class SettingsPage(val title: String) {
    HOME("HyperOS 大文件夹"),
    BIG_FOLDER_LAYOUT("大文件夹 4×4 / 4×2 布局"),
    FOLDER_FEATURES("文件夹功能"),
    LAUNCHER_BASICS("桌面基础功能"),
    DIAGNOSTICS("诊断与说明"),
}

private val PREVIEW_ICON_PALETTE = listOf(
    Color(0xFF4F8EF7),
    Color(0xFF34C759),
    Color(0xFFFF9500),
    Color(0xFFFF3B30),
    Color(0xFFAF52DE),
    Color(0xFF00C7BE),
    Color(0xFF5856D6),
    Color(0xFFFF2D55),
    Color(0xFF30B0C7),
    Color(0xFF32ADE6),
    Color(0xFFFFCC00),
    Color(0xFF64D2FF),
    Color(0xFF5E5CE6),
    Color(0xFFBF5AF2),
    Color(0xFFFF6482),
    Color(0xFF30D158),
    Color(0xFF0A84FF),
    Color(0xFFFF9F0A),
    Color(0xFF66D4CF),
)

@Composable
fun BigFolderScreen() {
    val settings by SettingsRepository.settings.collectAsState()
    val framework by SettingsRepository.framework.collectAsState()
    val context = LocalContext.current
    var currentPage by rememberSaveable { mutableStateOf(SettingsPage.HOME) }
    var hasPendingChanges by rememberSaveable { mutableStateOf(false) }

    val updateSettings: ((BigFolderSettings) -> BigFolderSettings) -> Unit = { transform ->
        SettingsRepository.update(transform)
        hasPendingChanges = true
    }

    BackHandler(enabled = currentPage != SettingsPage.HOME) {
        currentPage = SettingsPage.HOME
    }

    key(currentPage) {
        val topAppBarScrollBehavior = MiuixScrollBehavior()
        Scaffold(
            topBar = {
                TopAppBar(
                    title = currentPage.title,
                    scrollBehavior = topAppBarScrollBehavior,
                    navigationIcon = {
                        if (currentPage != SettingsPage.HOME) {
                            IconButton(
                                onClick = { currentPage = SettingsPage.HOME },
                                modifier = Modifier.padding(start = 8.dp),
                            ) {
                                Icon(
                                    imageVector = MiuixIcons.Back,
                                    contentDescription = "返回",
                                    tint = MiuixTheme.colorScheme.onBackground,
                                )
                            }
                        }
                    },
                )
            },
        ) { innerPadding ->
            CenteredSettingsList(
                innerPadding = innerPadding,
                topAppBarScrollBehavior = topAppBarScrollBehavior,
            ) {
                when (currentPage) {
                    SettingsPage.HOME -> HomePageContent(
                        settings = settings,
                        framework = framework,
                        hasPendingChanges = hasPendingChanges,
                        onDismissPending = { hasPendingChanges = false },
                        onUpdateSettings = updateSettings,
                        onNavigate = { currentPage = it },
                    )

                    SettingsPage.BIG_FOLDER_LAYOUT -> BigFolderLayoutPageContent(
                        settings = settings,
                        hasPendingChanges = hasPendingChanges,
                        onDismissPending = { hasPendingChanges = false },
                        onUpdateSettings = updateSettings,
                    )

                    SettingsPage.FOLDER_FEATURES -> FolderFeaturesPageContent(
                        settings = settings,
                        hasPendingChanges = hasPendingChanges,
                        onDismissPending = { hasPendingChanges = false },
                        onUpdateSettings = updateSettings,
                    )

                    SettingsPage.LAUNCHER_BASICS -> LauncherBasicsPageContent(
                        settings = settings,
                        hasPendingChanges = hasPendingChanges,
                        onDismissPending = { hasPendingChanges = false },
                        onUpdateSettings = updateSettings,
                    )

                    SettingsPage.DIAGNOSTICS -> {
                        item(key = "diag") {
                            DiagnosticsCard(
                                onCopyLogCmd = {
                                    copyText(context, "HyperBigFolder Log", ADB_LOG_CMD, "已复制只读日志命令")
                                },
                                onCopyStatusCmd = {
                                    copyText(context, "HyperBigFolder Status", ADB_STATUS_CMD, "已复制状态查看命令")
                                },
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CenteredSettingsList(
    innerPadding: PaddingValues,
    topAppBarScrollBehavior: top.yukonga.miuix.kmp.basic.ScrollBehavior,
    content: LazyListScope.() -> Unit,
) {
    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 720.dp)
                .scrollEndHaptic()
                .nestedScroll(topAppBarScrollBehavior.nestedScrollConnection),
            contentPadding = PaddingValues(
                top = innerPadding.calculateTopPadding() + 8.dp,
                bottom = innerPadding.calculateBottomPadding() + 28.dp,
            ),
            content = content,
        )
    }
}

private fun LazyListScope.HomePageContent(
    settings: BigFolderSettings,
    framework: FrameworkSnapshot,
    hasPendingChanges: Boolean,
    onDismissPending: () -> Unit,
    onUpdateSettings: ((BigFolderSettings) -> BigFolderSettings) -> Unit,
    onNavigate: (SettingsPage) -> Unit,
) {
    item(key = "status") {
        SmallTitle(text = "模块状态")
        ModuleStatusCard(framework = framework)
    }

    if (hasPendingChanges) {
        item(key = "pending_home") {
            Spacer(modifier = Modifier.height(10.dp))
            PendingRestartBanner(onDismiss = onDismissPending)
        }
    }

    item(key = "master") {
        Spacer(modifier = Modifier.height(10.dp))
        SmallTitle(text = "总控开关")
        Card(modifier = Modifier.padding(horizontal = 12.dp)) {
            SuperSwitch(
                checked = settings.enabled,
                onCheckedChange = { checked ->
                    onUpdateSettings { it.copy(enabled = checked) }
                },
                title = "启用全部模块功能",
                summary = if (settings.enabled) {
                    "已开启全部功能生效（可在下方 3 个分类中单独开关）"
                } else {
                    "已全局暂停（所有 7 项大文件夹与桌面增强均临时停用，重启桌面后还原原生）"
                },
            )
        }
    }

    item(key = "categories") {
        Spacer(modifier = Modifier.height(10.dp))
        SmallTitle(text = "功能分类")
        Card(modifier = Modifier.padding(horizontal = 12.dp)) {
            SuperArrow(
                title = "大文件夹 4×4 / 4×2 布局",
                summary = settings.bigFolderCategorySummary(),
                startAction = {
                    CategoryBadge(
                        text = "4×4",
                        backgroundColor = Color(0xFF3482FF).copy(alpha = 0.14f),
                        contentColor = Color(0xFF236CE0),
                    )
                },
                onClick = { onNavigate(SettingsPage.BIG_FOLDER_LAYOUT) },
            )

            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))

            SuperArrow(
                title = "文件夹功能",
                summary = settings.folderFeaturesCategorySummary(),
                startAction = {
                    CategoryBadge(
                        text = "夹",
                        backgroundColor = Color(0xFF34C759).copy(alpha = 0.14f),
                        contentColor = Color(0xFF1F9E41),
                    )
                },
                onClick = { onNavigate(SettingsPage.FOLDER_FEATURES) },
            )

            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))

            SuperArrow(
                title = "桌面基础功能",
                summary = settings.launcherBasicsCategorySummary(),
                startAction = {
                    CategoryBadge(
                        text = "桌",
                        backgroundColor = Color(0xFFFF9500).copy(alpha = 0.15f),
                        contentColor = Color(0xFFD97706),
                    )
                },
                onClick = { onNavigate(SettingsPage.LAUNCHER_BASICS) },
            )
        }
    }

    item(key = "support") {
        Spacer(modifier = Modifier.height(10.dp))
        SmallTitle(text = "诊断与支持")
        Card(modifier = Modifier.padding(horizontal = 12.dp)) {
            SuperArrow(
                title = "诊断、日志与版本说明",
                summary = "查看 ADB 日志命令、运行时补丁状态与跨版本适配说明",
                onClick = { onNavigate(SettingsPage.DIAGNOSTICS) },
            )
        }
    }
}

private fun LazyListScope.BigFolderLayoutPageContent(
    settings: BigFolderSettings,
    hasPendingChanges: Boolean,
    onDismissPending: () -> Unit,
    onUpdateSettings: ((BigFolderSettings) -> BigFolderSettings) -> Unit,
) {
    if (!settings.enabled) {
        item(key = "master_off_bf") {
            MasterPausedNoticeCard()
            Spacer(modifier = Modifier.height(10.dp))
        }
    }
    if (hasPendingChanges) {
        item(key = "pending_bf") {
            PendingRestartBanner(onDismiss = onDismissPending)
            Spacer(modifier = Modifier.height(10.dp))
        }
    }

    item(key = "preview") {
        SmallTitle(text = "布局几何实时预览")
        FolderPreviewCard(settings = settings)
    }

    item(key = "layout_4x4") {
        Spacer(modifier = Modifier.height(10.dp))
        SmallTitle(text = "4×4 大文件夹（占 2×2 格）")
        Layout4x4Card(settings = settings, onUpdateSettings = onUpdateSettings)
    }

    item(key = "layout_4x2") {
        Spacer(modifier = Modifier.height(10.dp))
        SmallTitle(text = "4×2 大文件夹（占 2×1 格）")
        Layout4x2Card(settings = settings, onUpdateSettings = onUpdateSettings)
    }

    item(key = "spacing") {
        Spacer(modifier = Modifier.height(10.dp))
        SmallTitle(text = "边距与间距微调")
        SpacingTuningCard(settings = settings, onUpdateSettings = onUpdateSettings)
    }

    item(key = "anim") {
        Spacer(modifier = Modifier.height(10.dp))
        SmallTitle(text = "动画对齐")
        Card(modifier = Modifier.padding(horizontal = 12.dp)) {
            SuperSwitch(
                checked = settings.patchAnim,
                onCheckedChange = { checked ->
                    onUpdateSettings { it.copy(patchAnim = checked) }
                },
                title = "同步修正文件夹展开/收起动画",
                summary = "对齐 FolderAnimController 满格判定与图标飞入槽位数，防止展开动画跳变",
                enabled = settings.enabled,
            )
        }
    }
}

private fun LazyListScope.FolderFeaturesPageContent(
    settings: BigFolderSettings,
    hasPendingChanges: Boolean,
    onDismissPending: () -> Unit,
    onUpdateSettings: ((BigFolderSettings) -> BigFolderSettings) -> Unit,
) {
    if (!settings.enabled) {
        item(key = "master_off_ff") {
            MasterPausedNoticeCard()
            Spacer(modifier = Modifier.height(10.dp))
        }
    }
    if (hasPendingChanges) {
        item(key = "pending_ff") {
            PendingRestartBanner(onDismiss = onDismissPending)
            Spacer(modifier = Modifier.height(10.dp))
        }
    }

    item(key = "folder_behavior") {
        SmallTitle(text = "文件夹功能")
        FolderBehaviorCard(settings = settings, onUpdateSettings = onUpdateSettings)
    }
}

private fun LazyListScope.LauncherBasicsPageContent(
    settings: BigFolderSettings,
    hasPendingChanges: Boolean,
    onDismissPending: () -> Unit,
    onUpdateSettings: ((BigFolderSettings) -> BigFolderSettings) -> Unit,
) {
    if (!settings.enabled) {
        item(key = "master_off_lb") {
            MasterPausedNoticeCard()
            Spacer(modifier = Modifier.height(10.dp))
        }
    }
    if (hasPendingChanges) {
        item(key = "pending_lb") {
            PendingRestartBanner(onDismiss = onDismissPending)
            Spacer(modifier = Modifier.height(10.dp))
        }
    }

    item(key = "launcher_tweaks") {
        SmallTitle(text = "桌面基础功能")
        LauncherTweaksCard(settings = settings, onUpdateSettings = onUpdateSettings)
    }
}

@Composable
private fun CategoryBadge(
    text: String,
    backgroundColor: Color,
    contentColor: Color,
) {
    Box(
        modifier = Modifier
            .padding(end = 12.dp)
            .size(34.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(backgroundColor),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = text,
            fontSize = if (text.length >= 3) 11.sp else 15.sp,
            fontWeight = FontWeight.SemiBold,
            color = contentColor,
        )
    }
}

@Composable
private fun PendingRestartBanner(onDismiss: () -> Unit) {
    Card(modifier = Modifier.padding(horizontal = 12.dp)) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "配置已保存，重启系统桌面（com.miui.home）后生效",
                style = MiuixTheme.textStyles.body2,
                color = MiuixTheme.colorScheme.primary,
                modifier = Modifier
                    .weight(1f)
                    .padding(end = 8.dp),
            )
            TextButton(
                text = "知道了",
                onClick = onDismiss,
            )
        }
    }
}

@Composable
private fun MasterPausedNoticeCard() {
    Card(modifier = Modifier.padding(horizontal = 12.dp)) {
        Text(
            text = "全局总开关已关闭，本页所有功能当前处于临时停用状态。如需调整并生效，请返回首页开启「启用全部模块功能」。",
            style = MiuixTheme.textStyles.body2,
            color = Color(0xFFD97706),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
        )
    }
}

@Composable
private fun ModuleStatusCard(framework: FrameworkSnapshot) {
    val active = framework.apiCompatible && framework.homeInScope

    Card(modifier = Modifier.padding(horizontal = 12.dp)) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(
                            when {
                                active -> Color(0xFF2E7D32)
                                framework.connected -> Color(0xFFEF6C00)
                                else -> MiuixTheme.colorScheme.disabledOnSurface
                            },
                        ),
                )
                Text(
                    text = when {
                        active -> "LSPosed 已激活并就绪"
                        framework.connected -> "LSPosed 已连接，需勾选系统桌面作用域"
                        else -> "未检测到 LSPosed 服务（离线配置模式）"
                    },
                    style = MiuixTheme.textStyles.headline1,
                    fontWeight = FontWeight.Medium,
                    color = MiuixTheme.colorScheme.onSurface,
                )
            }

            Text(
                text = if (framework.connected) {
                    "框架：${framework.frameworkName} ${framework.frameworkVersion}（API ${framework.apiVersion}）"
                } else {
                    "请在 LSPosed 管理器启用本模块（要求 libxposed API >= ${FrameworkSnapshot.MIN_SUPPORTED_API}）并勾选系统桌面（com.miui.home）"
                },
                style = MiuixTheme.textStyles.body2,
                color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
            )

            if (framework.connected) {
                Text(
                    text = "作用域：${BigFolderModuleEntry.PKG_MIUI_HOME} ${if (framework.homeInScope) "✓" else "✗"}  |  模块版本 v${BuildConfig.VERSION_NAME}",
                    style = MiuixTheme.textStyles.footnote1,
                    fontFamily = FontFamily.Monospace,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
            }

            if (framework.statusMessage.isNotBlank()) {
                Text(
                    text = framework.statusMessage,
                    style = MiuixTheme.textStyles.body2,
                    color = MiuixTheme.colorScheme.primary,
                )
            }

            if (framework.connected && !framework.homeInScope) {
                Spacer(modifier = Modifier.height(2.dp))
                TextButton(
                    text = "向 LSPosed 申请系统桌面作用域",
                    onClick = { SettingsRepository.requestHomeScope() },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.textButtonColorsPrimary(),
                )
            }
        }
    }
}

@Composable
private fun FolderPreviewCard(settings: BigFolderSettings) {
    Card(modifier = Modifier.padding(horizontal = 12.dp)) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(14.dp),
                verticalAlignment = Alignment.Bottom,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    BigFolderPreviewCanvas(
                        rows = 4,
                        cols = 4,
                        edgePercent = settings.edge4x4,
                        innerPercent = settings.inner4x4,
                        smallInnerPercent = settings.small4x4,
                        dimmed = !settings.enabled || !settings.enable4x4,
                        modifier = Modifier
                            .fillMaxWidth()
                            .aspectRatio(1f),
                    )
                    Text(
                        text = if (settings.enable4x4) "4×4 · 替换 ${settings.target4x4.wireValue}" else "4×4（已关闭）",
                        style = MiuixTheme.textStyles.footnote1,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                    )
                }

                Column(
                    modifier = Modifier.weight(1f),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    BigFolderPreviewCanvas(
                        rows = 2,
                        cols = 4,
                        edgePercent = settings.edge4x2,
                        innerPercent = settings.inner4x2,
                        smallInnerPercent = settings.small4x2,
                        dimmed = !settings.enabled || !settings.enable4x2,
                        modifier = Modifier
                            .fillMaxWidth()
                            .aspectRatio(2f),
                    )
                    Text(
                        text = if (settings.enable4x2) "4×2 · ${settings.active4x2TargetsSummary()}" else "4×2（已关闭）",
                        style = MiuixTheme.textStyles.footnote1,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                    )
                }
            }

            val metrics44 = BigFolderGeometry.compute(
                folderWidth = 100.0,
                folderHeight = 100.0,
                cols = 4,
                rows = 4,
                edgePercent = settings.edge4x4,
                innerPercent = settings.inner4x4,
                smallInnerPercent = settings.small4x4,
            )
            val metrics42 = BigFolderGeometry.compute(
                folderWidth = 200.0,
                folderHeight = 96.0,
                cols = 4,
                rows = 2,
                edgePercent = settings.edge4x2,
                innerPercent = settings.inner4x2,
                smallInnerPercent = settings.small4x2,
            )
            Text(
                text = String.format(
                    Locale.US,
                    "图标相对宽度：4×4 为 %.1f%%（15 大 + 4 小） · 4×2 为 %.1f%%（7 大 + 4 小）",
                    metrics44.largeIconSize,
                    metrics42.largeIconSize / 2.0,
                ),
                style = MiuixTheme.textStyles.footnote1,
                fontFamily = FontFamily.Monospace,
                color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
            )
        }
    }
}

@Composable
private fun BigFolderPreviewCanvas(
    rows: Int,
    cols: Int,
    edgePercent: Double,
    innerPercent: Double,
    smallInnerPercent: Double,
    dimmed: Boolean,
    modifier: Modifier = Modifier,
) {
    val bgBrush = Brush.linearGradient(
        colors = listOf(Color(0xFFE6ECF7), Color(0xFFD5DFF0)),
    )

    Box(
        modifier = modifier
            .clip(RoundedCornerShape(22.dp))
            .background(bgBrush),
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            if (size.width <= 0f || size.height <= 0f) return@Canvas
            val metrics = BigFolderGeometry.compute(
                folderWidth = size.width.toDouble(),
                folderHeight = size.height.toDouble(),
                cols = cols,
                rows = rows,
                edgePercent = edgePercent,
                innerPercent = innerPercent,
                smallInnerPercent = smallInnerPercent,
            )
            val alpha = if (dimmed) 0.35f else 1f
            metrics.slots.forEachIndexed { idx, slot ->
                val iconSize = slot.size.toFloat()
                val corner = iconSize * if (slot.isMiniIcon) 0.26f else 0.24f
                drawRoundRect(
                    color = PREVIEW_ICON_PALETTE[idx % PREVIEW_ICON_PALETTE.size].copy(alpha = alpha),
                    topLeft = Offset(slot.left.toFloat(), slot.top.toFloat()),
                    size = Size(iconSize, iconSize),
                    cornerRadius = CornerRadius(corner, corner),
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Layout4x4Card(
    settings: BigFolderSettings,
    onUpdateSettings: ((BigFolderSettings) -> BigFolderSettings) -> Unit,
) {
    val active = settings.enabled && settings.enable4x4

    Card(modifier = Modifier.padding(horizontal = 12.dp)) {
        SuperSwitch(
            checked = settings.enable4x4,
            onCheckedChange = { checked ->
                onUpdateSettings { it.copy(enable4x4 = checked) }
            },
            title = "启用 4×4 大文件夹",
            summary = "15 个直达大图标 + 第 16 格 2×2 四合一缩略小图标（满 16 个应用时第 16 格自动显示大图标）",
            enabled = settings.enabled,
        )

        HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "替换目标样式槽位",
                style = MiuixTheme.textStyles.headline1,
                fontWeight = FontWeight.Medium,
                color = MiuixTheme.colorScheme.onSurface,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Target4x4Slot.entries.forEach { slot ->
                    val selected = settings.target4x4 == slot
                    ChoiceChip(
                        text = slot.displayName,
                        selected = selected,
                        enabled = active,
                        onClick = {
                            onUpdateSettings { it.copy(target4x4 = slot) }
                        },
                    )
                }
            }
            Text(
                text = settings.target4x4.description,
                style = MiuixTheme.textStyles.body2,
                color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
            )
        }
    }
}

@Composable
private fun Layout4x2Card(
    settings: BigFolderSettings,
    onUpdateSettings: ((BigFolderSettings) -> BigFolderSettings) -> Unit,
) {
    val active = settings.enabled && settings.enable4x2

    Card(modifier = Modifier.padding(horizontal = 12.dp)) {
        SuperSwitch(
            checked = settings.enable4x2,
            onCheckedChange = { checked ->
                onUpdateSettings { it.copy(enable4x2 = checked) }
            },
            title = "启用 4×2 大文件夹",
            summary = "7 个直达大图标 + 第 8 格 2×2 四合一缩略小图标（满 8 个应用时第 8 格自动显示大图标）",
            enabled = settings.enabled,
        )

        HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))

        SuperSwitch(
            checked = settings.map4x2Grid10,
            onCheckedChange = { checked ->
                onUpdateSettings { it.copy(map4x2Grid10 = checked) }
            },
            title = "映射 4x2Grid10 → 4×2（默认）",
            summary = "在开启「平板端强制开启大文件夹布局」后，把 4x2Grid10 样式渲染为 4×2 网格",
            enabled = active,
        )

        HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))

        SuperSwitch(
            checked = settings.map2x1Grid10,
            onCheckedChange = { checked ->
                onUpdateSettings { it.copy(map2x1Grid10 = checked) }
            },
            title = "映射 2x1Grid10 → 4×2（默认）",
            summary = "适配平板原生 2×1 大文件夹样式，直接呈现 4×2 网格",
            enabled = active,
        )

        HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))

        SuperSwitch(
            checked = settings.map2x1,
            onCheckedChange = { checked ->
                onUpdateSettings { it.copy(map2x1 = checked) }
            },
            title = "映射 2x1 → 4×2（默认）",
            summary = "将 7 种布局中的 2×1 样式同步改为 4×2（关闭后可恢复 3 图标横排样式）",
            enabled = active,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SpacingTuningCard(
    settings: BigFolderSettings,
    onUpdateSettings: ((BigFolderSettings) -> BigFolderSettings) -> Unit,
) {
    val active = settings.enabled

    Card(modifier = Modifier.padding(horizontal = 12.dp)) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = "快速比例预设",
                style = MiuixTheme.textStyles.headline1,
                fontWeight = FontWeight.Medium,
                color = MiuixTheme.colorScheme.onSurface,
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                SpacingPreset.entries.forEach { preset ->
                    val selected =
                        kotlin.math.abs(settings.edge4x4 - preset.edge4x4) < 0.002 &&
                            kotlin.math.abs(settings.inner4x4 - preset.inner4x4) < 0.002 &&
                            kotlin.math.abs(settings.edge4x2 - preset.edge4x2) < 0.002
                    ChoiceChip(
                        text = preset.displayName,
                        selected = selected,
                        enabled = active,
                        onClick = {
                            onUpdateSettings { it.withPreset(preset) }
                        },
                    )
                }
            }

            HorizontalDivider()

            RatioSliderRow(
                label = "4×4 外边距比例",
                value = settings.edge4x4,
                range = BigFolderSettings.MIN_EDGE.toFloat()..BigFolderSettings.MAX_EDGE.toFloat(),
                enabled = active && settings.enable4x4,
                onValueChange = { v -> onUpdateSettings { it.copy(edge4x4 = v.toDouble()) } },
            )
            RatioSliderRow(
                label = "4×4 图标间距比例",
                value = settings.inner4x4,
                range = BigFolderSettings.MIN_INNER.toFloat()..BigFolderSettings.MAX_INNER.toFloat(),
                enabled = active && settings.enable4x4,
                onValueChange = { v -> onUpdateSettings { it.copy(inner4x4 = v.toDouble()) } },
            )

            HorizontalDivider()

            RatioSliderRow(
                label = "4×2 外边距比例",
                value = settings.edge4x2,
                range = BigFolderSettings.MIN_EDGE.toFloat()..BigFolderSettings.MAX_EDGE.toFloat(),
                enabled = active && settings.enable4x2,
                onValueChange = { v -> onUpdateSettings { it.copy(edge4x2 = v.toDouble()) } },
            )
            RatioSliderRow(
                label = "4×2 图标间距比例",
                value = settings.inner4x2,
                range = BigFolderSettings.MIN_INNER.toFloat()..BigFolderSettings.MAX_INNER.toFloat(),
                enabled = active && settings.enable4x2,
                onValueChange = { v -> onUpdateSettings { it.copy(inner4x2 = v.toDouble()) } },
            )
        }
    }
}

@Composable
private fun RatioSliderRow(
    label: String,
    value: Double,
    range: ClosedFloatingPointRange<Float>,
    enabled: Boolean,
    onValueChange: (Float) -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                style = MiuixTheme.textStyles.body2,
                color = MiuixTheme.colorScheme.onSurface,
            )
            Text(
                text = String.format(Locale.US, "%.1f%%", value * 100.0),
                style = MiuixTheme.textStyles.body2,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Medium,
                color = if (enabled) MiuixTheme.colorScheme.primary else MiuixTheme.colorScheme.disabledOnSurface,
            )
        }
        Slider(
            value = value.toFloat().coerceIn(range.start, range.endInclusive),
            onValueChange = onValueChange,
            valueRange = range,
            enabled = enabled,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun ChoiceChip(
    text: String,
    selected: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    val bgColor = when {
        !enabled -> MiuixTheme.colorScheme.secondaryContainer.copy(alpha = 0.45f)
        selected -> MiuixTheme.colorScheme.primary
        else -> MiuixTheme.colorScheme.secondaryContainer
    }
    val fgColor = when {
        !enabled -> MiuixTheme.colorScheme.disabledOnSurface
        selected -> MiuixTheme.colorScheme.onPrimary
        else -> MiuixTheme.colorScheme.onSecondaryContainer
    }
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = bgColor,
        onClick = { if (enabled) onClick() },
    ) {
        Text(
            text = text,
            style = MiuixTheme.textStyles.body2,
            fontWeight = if (selected) FontWeight.Medium else FontWeight.Normal,
            color = fgColor,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FolderBehaviorCard(
    settings: BigFolderSettings,
    onUpdateSettings: ((BigFolderSettings) -> BigFolderSettings) -> Unit,
) {
    val masterOn = settings.enabled

    Card(modifier = Modifier.padding(horizontal = 12.dp)) {
        SuperSwitch(
            checked = settings.forcePadBigFolder,
            onCheckedChange = { checked ->
                onUpdateSettings { it.copy(forcePadBigFolder = checked) }
            },
            title = "平板端强制开启大文件夹布局",
            summary = "在平板端开放完整 7 种手机/折叠屏同款大文件夹样式与跨格排版",
            enabled = masterOn,
        )

        HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))

        SuperSwitch(
            checked = settings.disableFolderCornerDrag,
            onCheckedChange = { checked ->
                onUpdateSettings { it.copy(disableFolderCornerDrag = checked) }
            },
            title = "删除文件夹右下角拖动修改功能",
            summary = "隐藏并移除桌面文件夹右下角的拖拽缩放把手，防止日常误触改变文件夹尺寸",
            enabled = masterOn,
        )

        HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))

        SuperSwitch(
            checked = settings.enableFolderColumns,
            onCheckedChange = { checked ->
                onUpdateSettings { it.copy(enableFolderColumns = checked) }
            },
            title = "文件夹每行数量自定义",
            summary = "自定义展开文件夹后每行显示的应用数量（1~16，当前：${settings.folderColumns} 个/行）",
            enabled = masterOn,
        )

        HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "每行显示数量",
                    style = MiuixTheme.textStyles.body2,
                    color = MiuixTheme.colorScheme.onSurface,
                )
                Text(
                    text = "${settings.folderColumns} 列",
                    style = MiuixTheme.textStyles.body2,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Medium,
                    color = if (masterOn && settings.enableFolderColumns) {
                        MiuixTheme.colorScheme.primary
                    } else {
                        MiuixTheme.colorScheme.disabledOnSurface
                    },
                )
            }

            Slider(
                value = settings.folderColumns.toFloat(),
                onValueChange = { v ->
                    val cols = kotlin.math.round(v).toInt()
                        .coerceIn(BigFolderSettings.MIN_FOLDER_COLUMNS, BigFolderSettings.MAX_FOLDER_COLUMNS)
                    if (cols != settings.folderColumns) {
                        onUpdateSettings { it.copy(folderColumns = cols) }
                    }
                },
                valueRange = BigFolderSettings.MIN_FOLDER_COLUMNS.toFloat()..BigFolderSettings.MAX_FOLDER_COLUMNS.toFloat(),
                steps = BigFolderSettings.MAX_FOLDER_COLUMNS - BigFolderSettings.MIN_FOLDER_COLUMNS - 1,
                enabled = masterOn && settings.enableFolderColumns,
                modifier = Modifier.fillMaxWidth(),
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                listOf(3, 4, 5, 6, 8).forEach { presetCols ->
                    ChoiceChip(
                        text = "$presetCols 列",
                        selected = settings.folderColumns == presetCols,
                        enabled = masterOn && settings.enableFolderColumns,
                        onClick = {
                            onUpdateSettings { it.copy(folderColumns = presetCols) }
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun LauncherTweaksCard(
    settings: BigFolderSettings,
    onUpdateSettings: ((BigFolderSettings) -> BigFolderSettings) -> Unit,
) {
    val masterOn = settings.enabled

    Card(modifier = Modifier.padding(horizontal = 12.dp)) {
        SuperSwitch(
            checked = settings.disableWallpaperZoom,
            onCheckedChange = { checked ->
                onUpdateSettings { it.copy(disableWallpaperZoom = checked) }
            },
            title = "删除部分壁纸缩放效果",
            summary = "禁用系统桌面进入/返回主页、最近任务及文件夹开关时的壁纸缩放指令，减少手势掉帧",
            enabled = masterOn,
        )

        HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))

        SuperSwitch(
            checked = settings.enableShareMenu,
            onCheckedChange = { checked ->
                onUpdateSettings { it.copy(enableShareMenu = checked) }
            },
            title = "快捷菜单添加分享应用",
            summary = "长按桌面应用图标弹出快捷菜单时显示「分享」，点击后通过本模块内置桥接直接分享 APK",
            enabled = masterOn,
        )
    }
}

@Composable
private fun DiagnosticsCard(
    onCopyLogCmd: () -> Unit,
    onCopyStatusCmd: () -> Unit,
) {
    Card(modifier = Modifier.padding(horizontal = 12.dp)) {
        SuperArrow(
            title = "复制只读 ADB 日志命令",
            summary = ADB_LOG_CMD,
            onClick = onCopyLogCmd,
        )
        HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
        SuperArrow(
            title = "复制运行时状态查询命令",
            summary = "查看 libapp.so 动态解析的 CID、DispatchTable 与全部 7 项功能补丁状态",
            onClick = onCopyStatusCmd,
        )
        HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = "独立运行与版本适配说明",
                style = MiuixTheme.textStyles.body2,
                fontWeight = FontWeight.Medium,
                color = MiuixTheme.colorScheme.onSurface,
            )
            Text(
                text = "• 本模块已内置全部 7 项功能（4×4 / 4×2 布局 + 平板大文件夹 + 禁右下角拖动 + 自定义每行列数 + 去壁纸缩放 + 快捷菜单分享应用），无需再同时安装或启用 HomeTweaks。\n" +
                    "• 所有补丁站点均在加载 libapp.so 时通过 .gnu_debugdata 符号与指令语义动态解析，不硬编码版本偏移，可自动适配后续 HyperOS 系统桌面更新。\n" +
                    "• 首页「启用全部模块功能」为全局总开关，关闭后会临时跳过全部 7 项补丁（包括静态补丁与大文件夹重映射）。\n" +
                    "• 修改任意开关或每行列数后，需重启系统桌面（com.miui.home）生效。",
                style = MiuixTheme.textStyles.footnote1,
                color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
            )
        }
    }
}

private fun copyText(context: Context, label: String, text: String, toast: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, toast, Toast.LENGTH_SHORT).show()
}
