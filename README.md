# HyperOS-BigFolder

独立 LSPosed 模块（`libxposed` API 102 + Native AArch64 + Kotlin + Miuix `0.8.8`），为 **HyperOS 4 系统桌面（`com.miui.home` / Flutter AOT `libapp.so`）** 提供完整的 7 项桌面与大文件夹增强功能，无需依赖 `com.miui.home.tweaks` 即可独立运行并自动适配后续系统桌面更新：

1. **4×4 大文件夹（占 2×2 格）**：15 个直达大图标 + 第 16 格 2×2 四合一缩略图（满 16 个应用时自动显示大图标）。
2. **4×2 大文件夹（占 2×1 格）**：7 个直达大图标 + 第 8 格 2×2 四合一缩略图（满 8 个应用时自动显示大图标）。
3. **平板端强制开启大文件夹布局**：在平板端开放完整 7 种手机/折叠屏同款大文件夹样式与跨格排版。
4. **删除文件夹右下角拖动修改功能**：移除桌面文件夹右下角拖拽缩放包装，防止日常误触。
5. **文件夹每行数量自定义（1~16，默认 4）**：自定义展开文件夹后每行显示的应用数量，并在非 4 列时自动修正图标正方形比例。
6. **删除部分壁纸缩放效果**：禁用主页/应用/最近任务与文件夹开关时的壁纸缩放指令，提升桌面手势流畅度。
7. **快捷菜单添加分享应用**：长按桌面图标快捷菜单显示「分享」，跳过免责声明并通过本模块内置 `ShareActivity` + `ApkProvider` 桥接调用系统分享菜单发送 APK。

## 核心原理

1. **动态解析 `.gnu_debugdata`（XZ 压缩 mini-ELF）**：不硬编码任何版本偏移、字段偏移或 Dart Class ID，在 `libapp.so` 加载时一次性动态解析全部所需符号、Dart 布尔表示、`isPad` 字段偏移与 DispatchTable 选择子偏移。
2. **静态补丁立即生效（`OnLibAppLoaded`）**：壁纸缩放、快捷分享、平板大文件夹、防右下角误拖与自定义每行列数均在 `libapp.so` 加载时完成严格指令校验并就地修补（所有代码段按页 `mprotect(RWX -> RX)` + 清指令缓存；`.rodata` 仅临时 `RW -> R` 绝不附加执行权限）。
3. **一次性自还原入口跳板 + Dart AOT `DispatchTable` 精准重映射**：仅在 `FolderLayoutStrategy.getFolderLayoutStrategy` 首次执行时捕获 `x21`（Dart DispatchTable），立即还原原 16 字节函数头并精准重映射目标 `FolderLayout*` 子类虚方法槽位。

## 构建

```powershell
.\gradlew.bat --no-daemon testDebugUnitTest lintDebug assembleDebug assembleRelease
```
