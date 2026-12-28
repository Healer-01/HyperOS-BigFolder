package com.healer.hyperos.bigfolder.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ShareBridgeTest {
    @Test
    fun bridgeShareActionMatchesOriginalAndroidSendActionLengthExactly() {
        val original = "android.intent.action.SEND"
        assertEquals(26, original.length)
        assertEquals(original.length, ShareActivity.ACTION_SHARE_APP.length)
        assertEquals(26, ShareActivity.ACTION_SHARE_APP.toByteArray(Charsets.US_ASCII).size)
    }

    @Test
    fun packageNameValidationRejectsTraversalAndInvalidInputs() {
        assertTrue(ApkProvider.isValidPackageName("com.tencent.mm"))
        assertTrue(ApkProvider.isValidPackageName("com.miui.home"))
        assertTrue(ApkProvider.isValidPackageName("org.example_1.app2"))

        assertFalse(ApkProvider.isValidPackageName(""))
        assertFalse(ApkProvider.isValidPackageName("singleword"))
        assertFalse(ApkProvider.isValidPackageName("../etc/passwd"))
        assertFalse(ApkProvider.isValidPackageName("com.foo..bar"))
        assertFalse(ApkProvider.isValidPackageName("com.foo/bar"))
        assertFalse(ApkProvider.isValidPackageName("com.foo bar"))
        assertFalse(ApkProvider.isValidPackageName("com.foo.bar;rm"))
    }

    @Test
    fun shareFileNameSanitizesUnsafeCharactersAndHandlesMissingMetadata() {
        assertEquals(
            "微信_8.0.50.apk",
            ApkProvider.buildShareFileName("微信", "8.0.50", "com.tencent.mm"),
        )
        assertEquals(
            "A_B_C_1_2.apk",
            ApkProvider.buildShareFileName("A/B:C", "1*2", "com.example.app"),
        )
        assertEquals(
            "com.example.app.apk",
            ApkProvider.buildShareFileName("   ", null, "com.example.app"),
        )
        assertEquals(
            "MyApp.apk",
            ApkProvider.buildShareFileName("MyApp", "   ", "com.example.app"),
        )
    }

    @Test
    fun normalizePackageCandidateExtractsPackageFromComponentAndSchemeStrings() {
        assertEquals("com.tencent.mm", ShareActivity.normalizePackageCandidate("com.tencent.mm"))
        assertEquals("com.tencent.mm", ShareActivity.normalizePackageCandidate("  com.tencent.mm/.ui.LauncherUI "))
        assertEquals("com.miui.home", ShareActivity.normalizePackageCandidate("package:com.miui.home"))
        assertEquals("com.foo.bar", ShareActivity.normalizePackageCandidate("PACKAGE:com.foo.bar/.Main"))
        assertEquals("com.foo.bar", ShareActivity.normalizePackageCandidate("ComponentInfo{com.foo.bar/com.foo.bar.MainActivity}"))
        assertNull(ShareActivity.normalizePackageCandidate(null))
        assertNull(ShareActivity.normalizePackageCandidate("   "))
    }
}
