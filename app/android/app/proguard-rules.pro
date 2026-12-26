# CrossConnect Android R8 / ProGuard keep rules.
#
# Flutter 3.50.4 enables `isMinifyEnabled = true` and `isShrinkResources = true`
# for release builds in FlutterPlugin.kt. Rust JNI code looks up the classes and
# methods below by literal string name in `core/cc-core/src/ffi_bridge_android.rs`.
#
# Note: `androidx.annotation` is not currently a direct Gradle dependency, so
# we rely on explicit rules here rather than adding an extra `@Keep` dependency.

-keep class com.crossconnect.crossconnect_app.crossconnect.CrossConnectApplication {
    public <init>();
    public static boolean ensureNativeLibraryLoaded();
}

-keep class com.crossconnect.crossconnect_app.crossconnect.CcKeystore {
    public <init>(android.content.Context);
    public byte[] loadIdentitySeed();
    public boolean saveIdentitySeed(byte[]);
    public boolean deleteIdentitySeed();
}

-keep class com.crossconnect.crossconnect_app.crossconnect.CcPermissions {
    public <init>(android.content.Context);
    public java.lang.String snapshotCompact();
    public boolean openSettings(java.lang.String);
}

-keep class com.crossconnect.crossconnect_app.crossconnect.CrossConnectService {
    public <init>();
    public static void onNativeStatusChanged();
    public static boolean prepareHost(android.content.Context);
    private static native boolean nativeRegisterBridges(
        com.crossconnect.crossconnect_app.crossconnect.CcKeystore,
        com.crossconnect.crossconnect_app.crossconnect.CcPermissions
    );
    private static native boolean nativeSetHostBootstrap(java.lang.String, java.lang.String);
    private static native boolean nativeStartCore(java.lang.String, java.lang.String);
    private static native void nativeStopCore();
    private static native boolean nativeHasActiveOrPairedPeers();
    private static native java.lang.String nativeGetStatusSummary();
}

-keep class com.crossconnect.crossconnect_app.crossconnect.CrossConnectService$Companion {
    public void onNativeStatusChanged();
    public boolean prepareHost(android.content.Context);
}
