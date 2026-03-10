package com.iFilter.RootDetector;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Scanner;
import java.util.Set;

public class RootChecker {

    private static final String[] SU_PATHS = {
            "/data/local/",
            "/data/local/bin/",
            "/data/local/xbin/",
            "/sbin/",
            "/su/bin/",
            "/system/bin/",
            "/system/bin/.ext/",
            "/system/bin/failsafe/",
            "/system/sd/xbin/",
            "/system/usr/we-need-root/",
            "/system/xbin/",
            "/cache/",
            "/data/",
            "/dev/",
            "/vendor/bin/",
    };

    private static final String[] ROOT_MANAGEMENT_APPS = {
            "com.noshufou.android.su",
            "com.noshufou.android.su.elite",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "com.thirdparty.superuser",
            "com.yellowes.su",
            "com.topjohnwu.magisk",
            "me.phh.superuser",
            "com.kingouser.com",
            "com.android.vending.billing.InAppBillingService.COIN",
            "io.github.vvb2060.magisk",
    };

    private static final String[] ROOT_CLOAKING_APPS = {
            "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus",
            "de.robv.android.xposed.installer",
            "com.saurik.substrate",
            "com.zachspong.temprootremovejb",
            "com.amphoras.hidemyroot",
            "com.amphoras.hidemyrootadfree",
            "com.formyhm.hiderootPremium",
            "com.formyhm.hideroot",
            "org.lsposed.manager",
            "io.github.lsposed.manager",
    };

    private static final String[] DANGEROUS_APPS = {
            "com.koushikdutta.rommanager",
            "com.koushikdutta.rommanager.license",
            "com.dimonvideo.luckypatcher",
            "com.chelpus.lackypatch",
            "com.ramdroid.appquarantine",
            "com.ramdroid.appquarantinepro",
            "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus",
            "de.robv.android.xposed.installer",
            "com.saurik.substrate",
            "com.amphoras.hidemyroot",
            "com.amphoras.hidemyrootadfree",
    };

    private static final String[] ROOT_BINARIES = {
            "/system/xbin/su",
            "/system/bin/su",
            "/sbin/su",
            "/system/su",
            "/system/bin/.ext/.su",
            "/system/usr/we-need-root/su",
            "/system/xbin/mu",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/data/local/su",
            "/su/bin/su",
            "/vendor/bin/su",
            "/cache/su",
            "/data/su",
            "/dev/su",
    };

    private static final String[] WRITABLE_PATHS = {
            "/system",
            "/system/bin",
            "/system/sbin",
            "/system/xbin",
            "/vendor/bin",
            "/sbin",
            "/etc",
            "/sys",
            "/proc",
            "/data",
    };

    private static final String[] HOOK_INDICATORS = {
            "/system/framework/XposedBridge.jar",
            "/system/lib/libxposed_art.so",
            "/system/lib64/libxposed_art.so",
            "/system/xposed.prop",
            "/data/misc/riru/modules/",
            "/data/adb/riru/modules/",
            "/data/adb/lspd/",
    };

    // --- Check Methods ---

    public static boolean checkTestKeys() {
        try {
            String tags = Build.TAGS;
            return tags != null && tags.contains("test-keys");
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean checkSuBinaryExists() {
        for (String path : ROOT_BINARIES) {
            if (new File(path).exists()) {
                return true;
            }
        }
        return false;
    }

    public static boolean checkSuExistsInPath() {
        for (String path : SU_PATHS) {
            if (new File(path, "su").exists()) {
                return true;
            }
        }
        return false;
    }

    public static boolean checkForSuWhichCommand() {
        return executeCommand("which su");
    }

    public static boolean checkForSuWhichSystemBin() {
        return executeCommand("/system/bin/which su");
    }

    public static boolean checkForSuWhichSystemXbin() {
        return executeCommand("/system/xbin/which su");
    }

    public static boolean checkForBusybox() {
        for (String path : SU_PATHS) {
            if (new File(path, "busybox").exists()) {
                return true;
            }
        }
        return executeCommand("which busybox");
    }

    public static boolean checkDangerousProps() {
        HashMap<String, String> dangerousProps = new HashMap<>();
        dangerousProps.put("ro.debuggable", "1");
        dangerousProps.put("ro.secure", "0");

        String[] props = getSystemProperties();
        if (props == null) return false;

        for (String line : props) {
            for (String key : dangerousProps.keySet()) {
                if (line.contains(key) && line.contains("[" + dangerousProps.get(key) + "]")) {
                    return true;
                }
            }
        }
        return false;
    }

    public static boolean checkRootManagementApps(Context context) {
        return checkForPackages(context, ROOT_MANAGEMENT_APPS);
    }

    public static boolean checkRootCloakingApps(Context context) {
        return checkForPackages(context, ROOT_CLOAKING_APPS);
    }

    public static boolean checkDangerousApps(Context context) {
        return checkForPackages(context, DANGEROUS_APPS);
    }

    public static boolean checkOTACertsNotPresent() {
        return !new File("/etc/security/otacerts.zip").exists();
    }

    public static boolean checkWritableSystemPaths() {
        for (String path : WRITABLE_PATHS) {
            File f = new File(path);
            if (f.exists() && f.canWrite()) {
                // /data is expected to be readable, skip for write check
                if (!path.equals("/data")) {
                    return true;
                }
            }
        }
        return false;
    }

    public static boolean checkRWSystemMount() {
        try {
            Process process = Runtime.getRuntime().exec("mount");
            BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.contains(" /system") && line.contains(" rw,")) {
                    reader.close();
                    process.destroy();
                    return true;
                }
            }
            reader.close();
            process.destroy();
        } catch (Exception e) {
            // ignore
        }
        return false;
    }

    public static boolean checkHookIndicators() {
        for (String path : HOOK_INDICATORS) {
            if (new File(path).exists()) {
                return true;
            }
        }
        return false;
    }

    public static boolean checkMagiskFiles() {
        String[] magiskPaths = {
                "/sbin/.magisk",
                "/sbin/magiskinit",
                "/data/adb/magisk",
                "/data/adb/magisk.img",
                "/data/adb/magisk.db",
                "/data/adb/modules",
                "/cache/.disable_magisk",
        };
        for (String path : magiskPaths) {
            if (new File(path).exists()) {
                return true;
            }
        }
        return false;
    }

    public static boolean checkSuperuserApk() {
        String[] apkPaths = {
                "/system/app/Superuser.apk",
                "/system/app/SuperSU.apk",
                "/system/app/SuperSU/SuperSU.apk",
                "/system/app/Superuser/Superuser.apk",
        };
        for (String path : apkPaths) {
            if (new File(path).exists()) {
                return true;
            }
        }
        return false;
    }

    // --- Xposed / LSPosed Active Injection Detection ---

    /**
     * Throw an exception and inspect the stack trace for Xposed/LSPosed frames.
     * When Xposed hooks a method, its bridge classes appear in the call stack.
     */
    public static boolean checkXposedInStackTrace() {
        try {
            throw new Exception("stack trace check");
        } catch (Exception e) {
            for (StackTraceElement element : e.getStackTrace()) {
                String cls = element.getClassName();
                if (cls.contains("de.robv.android.xposed") ||
                        cls.contains("EdHooker") ||
                        cls.contains("LSPHooker") ||
                        cls.contains("XposedBridge") ||
                        cls.contains("lspd")) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Try to load Xposed bridge classes via reflection.
     * If LSPosed/Xposed is injected into this process, these classes are present
     * in the classloader even if the files don't exist on disk.
     */
    public static boolean checkXposedClassesLoaded() {
        String[] xposedClasses = {
                "de.robv.android.xposed.XposedBridge",
                "de.robv.android.xposed.XposedHelpers",
                "de.robv.android.xposed.XC_MethodHook",
                "de.robv.android.xposed.XC_MethodReplacement",
                "de.robv.android.xposed.callbacks.XC_LoadPackage",
                "de.robv.android.xposed.XposedInit",
                "io.github.lsposed.lspd.core.Main",
                "io.github.lsposed.lspd.nativebridge.NativeAPI",
                "org.lsposed.lspd.core.Main",
        };

        for (String className : xposedClasses) {
            try {
                Class.forName(className, false, ClassLoader.getSystemClassLoader());
                return true;
            } catch (ClassNotFoundException ignored) {}
            try {
                // Also try the thread context classloader (where LSPosed typically injects)
                ClassLoader cl = Thread.currentThread().getContextClassLoader();
                if (cl != null) {
                    Class.forName(className, false, cl);
                    return true;
                }
            } catch (ClassNotFoundException ignored) {}
        }
        return false;
    }

    /**
     * Check if XposedBridge.hookAllMethods or disableHooks field exists and is accessible.
     * If Xposed is active, the XposedBridge class has a static "disableHooks" field.
     */
    public static boolean checkXposedBridgeField() {
        try {
            Class<?> xposedBridge = Class.forName("de.robv.android.xposed.XposedBridge");
            Field disableHooks = xposedBridge.getDeclaredField("disableHooks");
            disableHooks.setAccessible(true);
            return true;
        } catch (Exception ignored) {}
        return false;
    }

    /**
     * Inspect the current thread's classloader chain for Xposed-injected classloaders.
     */
    public static boolean checkClassLoaderForXposed() {
        try {
            ClassLoader cl = MainActivity.class.getClassLoader();
            while (cl != null) {
                String clName = cl.getClass().getName();
                if (clName.contains("xposed") || clName.contains("lsposed") || clName.contains("lspd")) {
                    return true;
                }
                // Check parent
                cl = cl.getParent();
            }
        } catch (Exception ignored) {}
        return false;
    }

    /**
     * Check if any native methods in key system classes have been hooked.
     * Xposed replaces method implementations - we can detect this by checking
     * if methods that should be native are no longer native, or vice versa.
     */
    public static boolean checkMethodHooking() {
        try {
            // XposedBridge hooks replace the method entry point.
            // A known trick: check Runtime.exec or other critical methods for unexpected modifiers
            Method exec = Runtime.class.getDeclaredMethod("exec", String.class);
            // On a clean system, exec is a normal public method
            // Some hook frameworks change accessibility or add synthetic flags
            if ((exec.getModifiers() & Modifier.ABSTRACT) != 0) {
                return true;
            }
        } catch (Exception ignored) {}

        try {
            // Check if there are unexpected fields added to Thread class by hooking frameworks
            Field[] fields = Thread.class.getDeclaredFields();
            for (Field f : fields) {
                String name = f.getName().toLowerCase();
                if (name.contains("xposed") || name.contains("hook")) {
                    return true;
                }
            }
        } catch (Exception ignored) {}

        return false;
    }

    /**
     * Check global variables / system properties set by Xposed/LSPosed when active.
     */
    public static boolean checkXposedSystemProperties() {
        String[] props = getSystemProperties();
        if (props == null) return false;

        for (String line : props) {
            if (line.contains("ro.xposed") ||
                    line.contains("persist.riru") ||
                    line.contains("ro.lsposed") ||
                    line.contains("dalvik.vm.appbye")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Check for LSPosed/Xposed manager app packages, including randomized package names.
     * LSPosed can use a randomized package name, but the app label or specific
     * activities/services remain detectable.
     */
    public static boolean checkLSPosedManagerInstalled(Context context) {
        String[] lsposedPackages = {
                "org.lsposed.manager",
                "io.github.lsposed.manager",
                "com.android.shell.lsp",  // some builds
        };

        PackageManager pm = context.getPackageManager();

        // Direct package check
        for (String pkg : lsposedPackages) {
            try {
                pm.getPackageInfo(pkg, 0);
                return true;
            } catch (PackageManager.NameNotFoundException ignored) {}
        }

        // Scan all installed apps for LSPosed signatures in their source paths
        try {
            List<ApplicationInfo> apps = pm.getInstalledApplications(0);
            for (ApplicationInfo app : apps) {
                if (app.sourceDir != null) {
                    String src = app.sourceDir.toLowerCase();
                    if (src.contains("lsposed") || src.contains("edxposed")) {
                        return true;
                    }
                }
                // Check the native library directory for LSPosed .so files
                if (app.nativeLibraryDir != null) {
                    String nativeDir = app.nativeLibraryDir.toLowerCase();
                    if (nativeDir.contains("lsposed") || nativeDir.contains("edxposed")) {
                        return true;
                    }
                }
            }
        } catch (Exception ignored) {}

        return false;
    }

    /**
     * Read /proc/self/maps to detect Xposed/LSPosed .so libraries loaded into our process.
     * This is the most reliable Java-level check for active injection.
     */
    public static boolean checkProcMapsForXposed() {
        try {
            Process process = Runtime.getRuntime().exec("cat /proc/self/maps");
            BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
            String line;
            while ((line = reader.readLine()) != null) {
                String lower = line.toLowerCase();
                if (lower.contains("xposedbridge") ||
                        lower.contains("libxposed") ||
                        lower.contains("liblspd") ||
                        lower.contains("lspd.dex") ||
                        lower.contains("edxposed") ||
                        lower.contains("riru") ||
                        lower.contains("libriruloader") ||
                        lower.contains("zygisk") ||
                        lower.contains("libzygisk")) {
                    reader.close();
                    process.destroy();
                    return true;
                }
            }
            reader.close();
            process.destroy();
        } catch (Exception ignored) {}
        return false;
    }

    /**
     * Check for Riru and Zygisk modules - the injection mechanisms used by
     * LSPosed and EdXposed to load into app processes.
     */
    public static boolean checkRiruZygiskFiles() {
        String[] paths = {
                "/data/adb/riru",
                "/data/adb/riru/modules",
                "/data/adb/riru/modules/lsposed",
                "/data/adb/riru/modules/edxposed",
                "/data/adb/lspd",
                "/data/adb/modules/zygisk_lsposed",
                "/data/adb/modules/riru_lsposed",
                "/data/adb/modules/riru_edxposed",
                "/data/misc/riru",
                "/dev/riru64_",
                "/dev/riru_",
        };

        for (String path : paths) {
            if (new File(path).exists()) {
                return true;
            }
        }
        return false;
    }

    // --- Helper Methods ---

    private static boolean executeCommand(String command) {
        Process process = null;
        try {
            process = Runtime.getRuntime().exec(command);
            boolean result = new BufferedReader(new InputStreamReader(process.getInputStream())).readLine() != null;
            process.destroy();
            return result;
        } catch (Exception e) {
            if (process != null) process.destroy();
            return false;
        }
    }

    private static boolean checkForPackages(Context context, String[] packages) {
        PackageManager pm = context.getPackageManager();
        for (String pkg : packages) {
            try {
                pm.getPackageInfo(pkg, 0);
                return true;
            } catch (PackageManager.NameNotFoundException e) {
                // not installed
            }
        }
        return false;
    }

    private static String[] getSystemProperties() {
        try {
            InputStream is = Runtime.getRuntime().exec("getprop").getInputStream();
            if (is == null) return null;
            return new Scanner(is).useDelimiter("\\A").next().split("\n");
        } catch (IOException | NoSuchElementException e) {
            return null;
        }
    }
}
