#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <android/log.h>

#include <string>
#include <vector>
#include <set>
#include <fstream>
#include <sstream>

#include "zygisk.hpp"

#define LOG_TAG "MapsGuard"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// ============================================================================
// Intercept type
// ============================================================================
enum InterceptType {
    INTERCEPT_NONE,
    INTERCEPT_MAPS,
    INTERCEPT_MOUNTS
};

// ============================================================================
// Filter keywords for /proc/self/maps
// ============================================================================
static const char* MAPS_FILTER[] = {
    "xposedbridge", "libxposed", "xposed",
    "lsposed", "liblspd", "lspd", "libpine",
    "edxposed", "libsandhook", "libwhale",
    "libriru", "libriruloader", "riru",
    "zygisk_lsposed", "zygisk_edxposed",
    "frida", "libfrida", "frida-agent",
    "substrate", "libsubstrate",
    nullptr
};

// ============================================================================
// Filter keywords for /proc/self/mounts
// ============================================================================
static const char* MOUNTS_FILTER[] = {
    "magisk", "core/mirror", "core/img",
    "lsposed", "riru", "xposed",
    nullptr
};

// ============================================================================
// Utility
// ============================================================================
static bool containsIgnoreCase(const std::string& haystack, const char* needle) {
    std::string h = haystack;
    for (auto& c : h) c = (char)tolower(c);
    std::string n(needle);
    for (auto& c : n) c = (char)tolower(c);
    return h.find(n) != std::string::npos;
}

static bool shouldFilter(const std::string& line, InterceptType type) {
    const char** kw = (type == INTERCEPT_MAPS) ? MAPS_FILTER : MOUNTS_FILTER;
    for (int i = 0; kw[i]; i++) {
        if (containsIgnoreCase(line, kw[i])) return true;
    }
    return false;
}

static InterceptType getInterceptType(const char* path) {
    if (!path) return INTERCEPT_NONE;
    char buf[64];

    if (strcmp(path, "/proc/self/maps") == 0) return INTERCEPT_MAPS;
    snprintf(buf, sizeof(buf), "/proc/%d/maps", getpid());
    if (strcmp(path, buf) == 0) return INTERCEPT_MAPS;

    if (strcmp(path, "/proc/self/smaps") == 0) return INTERCEPT_MAPS;
    snprintf(buf, sizeof(buf), "/proc/%d/smaps", getpid());
    if (strcmp(path, buf) == 0) return INTERCEPT_MAPS;

    if (strcmp(path, "/proc/self/mounts") == 0) return INTERCEPT_MOUNTS;
    snprintf(buf, sizeof(buf), "/proc/%d/mounts", getpid());
    if (strcmp(path, buf) == 0) return INTERCEPT_MOUNTS;
    if (strcmp(path, "/proc/mounts") == 0) return INTERCEPT_MOUNTS;

    // Also catch mount/mountinfo variants
    if (strcmp(path, "/proc/self/mountinfo") == 0) return INTERCEPT_MOUNTS;
    snprintf(buf, sizeof(buf), "/proc/%d/mountinfo", getpid());
    if (strcmp(path, buf) == 0) return INTERCEPT_MOUNTS;

    return INTERCEPT_NONE;
}

// ============================================================================
// Original function pointers
// ============================================================================
static FILE* (*o_fopen)(const char*, const char*) = nullptr;
static int   (*o_open)(const char*, int, ...) = nullptr;

// ============================================================================
// Read real file and return filtered content via an anonymous fd
// ============================================================================
static int createFilteredFd(const char* realPath, InterceptType type) {
    // Read the real file via original fopen
    FILE* f = o_fopen ? o_fopen(realPath, "r") : fopen(realPath, "r");
    if (!f) return -1;

    std::string result;
    char buf[1024];
    while (fgets(buf, sizeof(buf), f)) {
        std::string line(buf);
        if (!shouldFilter(line, type)) {
            result += line;
        }
    }
    fclose(f);

    // Create anonymous fd
    int fd = (int)syscall(__NR_memfd_create, "filtered", 0u);
    if (fd < 0) {
        // Fallback
        char tmp[] = "/data/local/tmp/.mg_XXXXXX";
        fd = mkstemp(tmp);
        if (fd >= 0) unlink(tmp);
    }
    if (fd < 0) return -1;

    const char* data = result.c_str();
    size_t len = result.size();
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n < 0) { if (errno == EINTR) continue; close(fd); return -1; }
        written += n;
    }
    lseek(fd, 0, SEEK_SET);
    return fd;
}

// ============================================================================
// Hooked fopen
// ============================================================================
static FILE* h_fopen(const char* path, const char* mode) {
    InterceptType type = getInterceptType(path);
    if (type != INTERCEPT_NONE) {
        LOGD("fopen intercepted: %s", path);
        const char* real = (type == INTERCEPT_MAPS) ? "/proc/self/maps" : "/proc/self/mounts";
        int fd = createFilteredFd(real, type);
        if (fd >= 0) return fdopen(fd, "r");
        LOGE("createFilteredFd failed for %s", path);
    }
    return o_fopen(path, mode);
}

// ============================================================================
// Hooked open
// ============================================================================
static int h_open(const char* path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    InterceptType type = getInterceptType(path);
    if (type != INTERCEPT_NONE) {
        LOGD("open intercepted: %s", path);
        const char* real = (type == INTERCEPT_MAPS) ? "/proc/self/maps" : "/proc/self/mounts";
        int fd = createFilteredFd(real, type);
        if (fd >= 0) return fd;
        LOGE("createFilteredFd failed for %s", path);
    }

    return (flags & O_CREAT) ? o_open(path, flags, mode) : o_open(path, flags);
}

// ============================================================================
// Parse /proc/self/maps to collect all unique dev:inode pairs of loaded ELFs
// We need these to register PLT hooks on all loaded libraries
// ============================================================================
struct MapEntry {
    dev_t dev;
    ino_t inode;
    bool operator<(const MapEntry& o) const {
        return dev < o.dev || (dev == o.dev && inode < o.inode);
    }
};

static std::set<MapEntry> parseMapsForHooking() {
    std::set<MapEntry> entries;
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return entries;

    char buf[512];
    while (fgets(buf, sizeof(buf), f)) {
        // Format: addr-addr perms offset dev inode pathname
        char perms[5], dev_str[12], pathname[256] = "";
        unsigned long addr_start, addr_end, offset, inode;
        unsigned int dev_major, dev_minor;

        int n = sscanf(buf, "%lx-%lx %4s %lx %x:%x %lu %255s",
                       &addr_start, &addr_end, perms, &offset,
                       &dev_major, &dev_minor, &inode, pathname);

        if (n >= 7 && inode != 0) {
            MapEntry e;
            e.dev = makedev(dev_major, dev_minor);
            e.inode = (ino_t)inode;
            entries.insert(e);
        }
    }
    fclose(f);
    return entries;
}

// ============================================================================
// Zygisk Module
// ============================================================================
class MapsGuardModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api;
        this->env = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        const char* name = env->GetStringUTFChars(args->nice_name, nullptr);
        if (name) {
            processName = name;
            env->ReleaseStringUTFChars(args->nice_name, name);
        }
    }

    void postAppSpecialize([[maybe_unused]] const zygisk::AppSpecializeArgs *args) override {
        LOGI("MapsGuard activating for: %s", processName.c_str());

        // Get all loaded ELF dev:inode pairs and register hooks on each
        auto entries = parseMapsForHooking();
        LOGI("Found %zu unique mapped ELFs", entries.size());

        for (const auto& e : entries) {
            api->pltHookRegister(e.dev, e.inode, "fopen", (void*)h_fopen, (void**)&o_fopen);
            api->pltHookRegister(e.dev, e.inode, "open", (void*)h_open, (void**)&o_open);
        }

        bool ok = api->pltHookCommit();
        LOGI("MapsGuard hooks %s for: %s", ok ? "installed" : "FAILED", processName.c_str());
    }

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
    std::string processName;
};

REGISTER_ZYGISK_MODULE(MapsGuardModule)
