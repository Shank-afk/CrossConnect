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
    public void attachInputInjector(com.crossconnect.crossconnect_app.crossconnect.CrossConnectAccessibilityService);
    public void pushClipboardToNative(java.lang.String, byte[], boolean, boolean);
}

-keep class com.crossconnect.crossconnect_app.crossconnect.CcClipboard {
    public <init>(android.content.Context);
    public boolean readAndPushNow();
    public boolean writeRemoteItem(java.lang.String, byte[]);
}

-keep class com.crossconnect.crossconnect_app.crossconnect.CrossConnectAccessibilityService {
    public <init>();
    public boolean injectHidKey(int, int, boolean, int);
    public boolean injectMouseDelta(int, int, int, int, int);
    public boolean injectMouseAbs(int, int, int, int);
    public boolean injectMouseButton(int, boolean);
    public void releaseAll();
}

-keep interface com.crossconnect.crossconnect_app.crossconnect.CcAudioSink { *; }

-keep class com.crossconnect.crossconnect_app.crossconnect.CcAudioHub {
    public boolean start(int, int);
    public boolean writePcm(short[], int, long);
    public boolean setDucking(int);
    public void stop();
}

-keep class com.crossconnect.crossconnect_app.crossconnect.CcGamepadHub {
    public boolean setRumble(int, int, int, int);
}

-keepclassmembers class com.crossconnect.crossconnect_app.crossconnect.CrossConnectService {
    private static native boolean nativeRegisterClipboardBridge(com.crossconnect.crossconnect_app.crossconnect.CcClipboard);
    private static native boolean nativeRegisterInputInjectBridge(java.lang.Object);
    private static native int nativePushClipboardItem(java.lang.String, byte[], boolean, boolean);
    private static native void nativeTriggerLocalPanic();
    private static native void nativeOnNetworkChanged();
    private static native boolean nativeRegisterPhase3Bridges(com.crossconnect.crossconnect_app.crossconnect.CcAudioHub, com.crossconnect.crossconnect_app.crossconnect.CcGamepadHub);
    private static native void nativeUnregisterPhase3Bridges();
    private static native void nativePushGamepadState(int, int, int, int, int, int, int, int);
    private static native void nativeAnnounceGamepad(int, boolean, java.lang.String, boolean);
    private static native void nativeSendMediaCommand(int);
    private static native void nativeSetCallDucking(boolean, int);
}
