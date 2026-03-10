#include <jni.h>
#include <string>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fstream>
#include <sstream>
#include <dlfcn.h>

static bool fileExists(const char* path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static bool canExecute(const char* path) {
    return access(path, X_OK) == 0;
}

static bool isPathWritable(const char* path) {
    return access(path, W_OK) == 0;
}

static std::string readFile(const char* path) {
    std::ifstream file(path);
    if (!file.is_open()) return "";
    std::stringstream ss;
    ss << file.rdbuf();
    return ss.str();
}

// Check if su binary exists in common paths
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkSuBinary(JNIEnv* env, jobject) {
    const char* paths[] = {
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
        "/system/app/Superuser.apk",
        "/system/app/SuperSU.apk",
        "/cache/su",
        "/data/su",
        "/dev/su",
        nullptr
    };

    for (int i = 0; paths[i] != nullptr; i++) {
        if (fileExists(paths[i])) {
            return JNI_TRUE;
        }
    }
    return JNI_FALSE;
}

// Check for Magisk indicators
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkMagiskNative(JNIEnv* env, jobject) {
    // Check common Magisk paths
    const char* magiskPaths[] = {
        "/sbin/.magisk",
        "/sbin/magiskinit",
        "/sbin/magiskpolicy",
        "/data/adb/magisk",
        "/data/adb/magisk.img",
        "/data/adb/magisk.db",
        "/data/adb/modules",
        "/cache/.disable_magisk",
        "/dev/.magisk.unblock",
        "/data/user_de/0/com.topjohnwu.magisk",
        nullptr
    };

    for (int i = 0; magiskPaths[i] != nullptr; i++) {
        if (fileExists(magiskPaths[i])) {
            return JNI_TRUE;
        }
    }

    // Check for MagiskHide mount namespace
    std::string mountInfo = readFile("/proc/self/mounts");
    if (mountInfo.find("magisk") != std::string::npos ||
        mountInfo.find("core/mirror") != std::string::npos ||
        mountInfo.find("core/img") != std::string::npos) {
        return JNI_TRUE;
    }

    return JNI_FALSE;
}

// Check build tags for test-keys
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkBuildTags(JNIEnv* env, jobject) {
    // Read build.prop directly
    const char* propFiles[] = {
        "/system/build.prop",
        "/system/default.prop",
        "/vendor/build.prop",
        "/vendor/default.prop",
        "/default.prop",
        nullptr
    };

    for (int i = 0; propFiles[i] != nullptr; i++) {
        std::string content = readFile(propFiles[i]);
        if (content.find("test-keys") != std::string::npos) {
            return JNI_TRUE;
        }
    }
    return JNI_FALSE;
}

// Check for dangerous properties (ro.debuggable=1, ro.secure=0)
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkDangerousProps(JNIEnv* env, jobject) {
    FILE* pipe = popen("getprop", "r");
    if (!pipe) return JNI_FALSE;

    char buffer[512];
    bool debuggable = false;
    bool notSecure = false;

    while (fgets(buffer, sizeof(buffer), pipe) != nullptr) {
        std::string line(buffer);
        if (line.find("ro.debuggable") != std::string::npos && line.find("[1]") != std::string::npos) {
            debuggable = true;
        }
        if (line.find("ro.secure") != std::string::npos && line.find("[0]") != std::string::npos) {
            notSecure = true;
        }
    }
    pclose(pipe);

    return (debuggable || notSecure) ? JNI_TRUE : JNI_FALSE;
}

// Check writable system paths
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkWritablePaths(JNIEnv* env, jobject) {
    const char* paths[] = {
        "/system",
        "/system/bin",
        "/system/sbin",
        "/system/xbin",
        "/vendor/bin",
        "/sbin",
        "/etc",
        nullptr
    };

    for (int i = 0; paths[i] != nullptr; i++) {
        if (isPathWritable(paths[i])) {
            return JNI_TRUE;
        }
    }
    return JNI_FALSE;
}

// Check for Xposed framework and hooking frameworks
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkHooksNative(JNIEnv* env, jobject) {
    // Check for Xposed
    const char* xposedPaths[] = {
        "/system/framework/XposedBridge.jar",
        "/system/lib/libxposed_art.so",
        "/system/lib64/libxposed_art.so",
        "/system/xposed.prop",
        "/data/misc/riru/modules/edxposed",
        "/data/adb/riru/modules/edxposed",
        "/data/adb/lspd",
        nullptr
    };

    for (int i = 0; xposedPaths[i] != nullptr; i++) {
        if (fileExists(xposedPaths[i])) {
            return JNI_TRUE;
        }
    }

    // Check loaded shared objects for hooking frameworks
    std::string maps = readFile("/proc/self/maps");
    if (maps.find("frida") != std::string::npos ||
        maps.find("xposed") != std::string::npos ||
        maps.find("substrate") != std::string::npos ||
        maps.find("EdXposed") != std::string::npos ||
        maps.find("lspd") != std::string::npos) {
        return JNI_TRUE;
    }

    // Check for Frida server
    const char* fridaPaths[] = {
        "/data/local/tmp/frida-server",
        "/data/local/tmp/re.frida.server",
        nullptr
    };
    for (int i = 0; fridaPaths[i] != nullptr; i++) {
        if (fileExists(fridaPaths[i])) {
            return JNI_TRUE;
        }
    }

    return JNI_FALSE;
}

// Check /proc/self/mounts for rw system partition
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkRWSystem(JNIEnv* env, jobject) {
    std::string mounts = readFile("/proc/self/mounts");
    if (mounts.empty()) return JNI_FALSE;

    std::istringstream stream(mounts);
    std::string line;
    while (std::getline(stream, line)) {
        // Look for /system mount with rw
        if (line.find(" /system ") != std::string::npos ||
            line.find(" /system/") != std::string::npos) {
            // Check mount options for rw
            size_t optStart = line.find(' ');
            if (optStart != std::string::npos) {
                std::string rest = line.substr(optStart);
                if (rest.find(" rw,") != std::string::npos || rest.find(" rw ") != std::string::npos) {
                    return JNI_TRUE;
                }
            }
        }
    }
    return JNI_FALSE;
}

// Detect Xposed/LSPosed/EdXposed injection via /proc/self/maps
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkXposedInMaps(JNIEnv* env, jobject) {
    std::string maps = readFile("/proc/self/maps");
    if (maps.empty()) return JNI_FALSE;

    // Convert to lowercase for case-insensitive matching
    std::string lower = maps;
    for (auto& c : lower) c = tolower(c);

    const char* signatures[] = {
        "xposedbridge",
        "libxposed",
        "liblspd",
        "lspd.dex",
        "edxposed",
        "riru",
        "libriruloader",
        "zygisk",
        "libzygisk",
        "lsposed",
        nullptr
    };

    for (int i = 0; signatures[i] != nullptr; i++) {
        if (lower.find(signatures[i]) != std::string::npos) {
            return JNI_TRUE;
        }
    }
    return JNI_FALSE;
}

// Detect Riru/Zygisk injection mechanism files (native stat, harder to fake)
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkRiruZygiskNative(JNIEnv* env, jobject) {
    const char* paths[] = {
        "/data/adb/riru",
        "/data/adb/riru/modules",
        "/data/adb/riru/modules/lsposed",
        "/data/adb/riru/modules/edxposed",
        "/data/adb/lspd",
        "/data/adb/modules/zygisk_lsposed",
        "/data/adb/modules/riru_lsposed",
        "/data/adb/modules/riru_edxposed",
        "/data/misc/riru",
        nullptr
    };

    for (int i = 0; paths[i] != nullptr; i++) {
        if (fileExists(paths[i])) {
            return JNI_TRUE;
        }
    }

    // Check /dev/ for riru socket files (pattern: /dev/riru64_xxx or /dev/riru_xxx)
    DIR* dir = opendir("/dev");
    if (dir) {
        struct dirent* entry;
        while ((entry = readdir(dir)) != nullptr) {
            if (strstr(entry->d_name, "riru") != nullptr) {
                closedir(dir);
                return JNI_TRUE;
            }
        }
        closedir(dir);
    }

    return JNI_FALSE;
}

// Try to dlopen known Xposed/LSPosed shared libraries - if they resolve, they're loaded
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkXposedSharedLibs(JNIEnv* env, jobject) {
    const char* libs[] = {
        "libxposed_art.so",
        "liblspd.so",
        "libwhale.so",        // hooking engine used by some Xposed variants
        "libsandhook.so",     // SandHook used by EdXposed/LSPosed
        "libpine.so",         // Pine hooking framework used by LSPosed
        nullptr
    };

    for (int i = 0; libs[i] != nullptr; i++) {
        // RTLD_NOLOAD: only check if already loaded, don't actually load it
        void* handle = dlopen(libs[i], RTLD_NOLOAD);
        if (handle != nullptr) {
            dlclose(handle);
            return JNI_TRUE;
        }
    }
    return JNI_FALSE;
}

// Check if our process is being traced (common with Frida/debugger attachment)
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkTracerPid(JNIEnv* env, jobject) {
    std::string status = readFile("/proc/self/status");
    if (status.empty()) return JNI_FALSE;

    std::istringstream stream(status);
    std::string line;
    while (std::getline(stream, line)) {
        if (line.find("TracerPid:") != std::string::npos) {
            // Extract the pid value
            size_t pos = line.find(':');
            if (pos != std::string::npos) {
                std::string val = line.substr(pos + 1);
                // Trim whitespace
                size_t start = val.find_first_not_of(" \t");
                if (start != std::string::npos) {
                    val = val.substr(start);
                }
                // If TracerPid != 0, something is tracing us
                if (!val.empty() && val != "0") {
                    return JNI_TRUE;
                }
            }
        }
    }
    return JNI_FALSE;
}

// Check for SELinux being disabled or permissive
extern "C" JNIEXPORT jboolean JNICALL
Java_com_iFilter_RootDetector_NativeRootChecker_checkSELinuxPermissive(JNIEnv* env, jobject) {
    // Check getenforce
    FILE* pipe = popen("getenforce", "r");
    if (pipe) {
        char buffer[64];
        if (fgets(buffer, sizeof(buffer), pipe) != nullptr) {
            std::string result(buffer);
            pclose(pipe);
            if (result.find("Permissive") != std::string::npos ||
                result.find("Disabled") != std::string::npos) {
                return JNI_TRUE;
            }
            return JNI_FALSE;
        }
        pclose(pipe);
    }

    // Fallback: check /sys/fs/selinux/enforce
    std::string enforce = readFile("/sys/fs/selinux/enforce");
    if (!enforce.empty() && enforce[0] == '0') {
        return JNI_TRUE;
    }

    return JNI_FALSE;
}
