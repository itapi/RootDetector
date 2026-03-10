package com.iFilter.RootDetector;

public class NativeRootChecker {

    private boolean nativeLoaded = false;

    public NativeRootChecker() {
        try {
            System.loadLibrary("rootdetect");
            nativeLoaded = true;
        } catch (UnsatisfiedLinkError e) {
            nativeLoaded = false;
        }
    }

    public boolean isNativeLoaded() {
        return nativeLoaded;
    }

    public native boolean checkSuBinary();
    public native boolean checkMagiskNative();
    public native boolean checkBuildTags();
    public native boolean checkDangerousProps();
    public native boolean checkWritablePaths();
    public native boolean checkHooksNative();
    public native boolean checkRWSystem();
    public native boolean checkSELinuxPermissive();
    public native boolean checkXposedInMaps();
    public native boolean checkRiruZygiskNative();
    public native boolean checkXposedSharedLibs();
    public native boolean checkTracerPid();
}
