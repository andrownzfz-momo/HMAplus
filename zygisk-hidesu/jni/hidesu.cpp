// HMAHideSu — Zygisk module that hides root traces from selected apps at the
// libc boundary. GOT/PLT slots of the target process are redirected for file and
// property APIs so native checks see no su binary, no /data/adb and user builds.
//
// Design notes:
// - Everything is resolved up-front (preload) so no hook ever calls dlsym while
//   the process is still initialising; that recursion crashed apps.
// - Hooks fall back to raw syscalls if a symbol could not be resolved.
// - Only objects that are real shared libraries are patched, and every pointer
//   read from the dynamic section is sanity-checked before use.

#include <jni.h>
#include <android/log.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <atomic>
#include <thread>

#include "zygisk.hpp"

#define LOG_TAG "HMAHideSu"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

namespace {

constexpr const char *kTargetsFile = "/data/adb/hma-hide/targets.txt";
constexpr size_t kPkgMax = 256;
constexpr uintptr_t kMinPtr = 0x1000;
constexpr uintptr_t kMaxPtr = 0x7fffffffffffULL;

const char *const kDefaultTargets[] = {
    "com.citiccard.mobilebank",
    "com.chinamworld.main",
    "com.android.bankabc",
    "com.ecitic.bank.mobile",
    "com.iss.rizhaobank",
    "com.unionpay",
    "com.unionpay.tsmservice.mi",
    "com.xiaomi.payment",
    "com.miui.nextpay",
    "com.eg.android.AlipayGphone",
    "com.paypal.android.p2pmobile",
};

char g_pkg[kPkgMax] = {0};
bool g_active = false;

const char *const kHiddenExact[] = {
    "/su", "/sbin/su", "/system/bin/su", "/system/xbin/su", "/system/sbin/su",
    "/vendor/bin/su", "/system/bin/.ext/su", "/system/xbin/.ext/su",
    "/system/app/Superuser.apk", "/system/app/SuperSU.apk", "/system/app/SuperSU",
    "/sdcard/SuperSU.apk", "/system/xbin/daemonsu", "/system/bin/daemonsu",
    "/system/etc/init.d", "/system/xbin/busybox", "/system/bin/busybox",
    "/sbin/magisk", "/system/bin/magisk", "/system/xbin/magisk",
    "/system/bin/ksud", "/data/adb", "/data/adb/ksu", "/data/adb/ksud",
    "/data/adb/magisk", "/data/adb/magisk.db", "/data/adb/modules",
    "/sbin/.magisk", "/dev/.magisk", "/cache/.disable_magisk",
    "/init.magisk.rc", "/debug_ramdisk",
};

const char *const kHiddenPrefixes[] = {
    "/data/adb/", "/sbin/.magisk/", "/debug_ramdisk/",
};

const char *const kSpoofedProps[] = {
    "ro.debuggable", "ro.secure", "ro.adb.secure", "ro.build.type",
    "ro.build.tags", "service.adb.root", "init.svc.su", "init.svc.magiskd",
    "init.svc.ksud", "sys.oem_unlock_allowed", "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked", "ro.boot.vbmeta.device_state",
};

bool plausible(uintptr_t p) { return p > kMinPtr && p < kMaxPtr; }

bool isHiddenPath(const char *path) {
    if (path == nullptr || *path == '\0') return false;
    for (const char *p : kHiddenExact) {
        if (strcmp(path, p) == 0) return true;
    }
    for (const char *p : kHiddenPrefixes) {
        if (strncmp(path, p, strlen(p)) == 0) return true;
    }
    if (strstr(path, "magisk") || strstr(path, "Magisk") ||
        strstr(path, "kernelsu") || strstr(path, "KernelSU") ||
        strstr(path, "apatch") || strstr(path, "APatch")) {
        return true;
    }
    return false;
}

bool isSpoofedProp(const char *key) {
    if (key == nullptr) return false;
    for (const char *p : kSpoofedProps) {
        if (strcmp(key, p) == 0) return true;
    }
    return false;
}

const char *spoofValue(const char *key) {
    if (strcmp(key, "ro.debuggable") == 0) return "0";
    if (strcmp(key, "ro.secure") == 0) return "1";
    if (strcmp(key, "ro.adb.secure") == 0) return "1";
    if (strcmp(key, "ro.build.type") == 0) return "user";
    if (strcmp(key, "ro.build.tags") == 0) return "release-keys";
    if (strcmp(key, "ro.boot.verifiedbootstate") == 0) return "green";
    if (strcmp(key, "ro.boot.flash.locked") == 0) return "1";
    if (strcmp(key, "ro.boot.vbmeta.device_state") == 0) return "locked";
    return "";
}

// ---------- resolved originals ----------

using access_t = int (*)(const char *, int);
using faccessat_t = int (*)(int, const char *, int, int);
using stat_t = int (*)(const char *, struct stat *);
using lstat_t = int (*)(const char *, struct stat *);
using open_t = int (*)(const char *, int, ...);
using openat_t = int (*)(int, const char *, int, ...);
using fopen_t = FILE *(*)(const char *, const char *);
using opendir_t = void *(*)(const char *);
using prop_get_t = int (*)(const char *, char *);
using readlink_t = ssize_t (*)(const char *, char *, size_t);
using dlopen_t = void *(*)(const char *, int);
using adlopen_t = void *(*)(const char *, int, const void *, void *);

access_t o_access;
faccessat_t o_faccessat;
stat_t o_stat;
lstat_t o_lstat;
open_t o_open;
openat_t o_openat;
fopen_t o_fopen;
opendir_t o_opendir;
prop_get_t o_prop_get;
readlink_t o_readlink;
dlopen_t o_dlopen;
adlopen_t o_adlopen;

void *lookup(const char *name) {
    void *p = dlsym(RTLD_NEXT, name);
    if (p == nullptr) p = dlsym(RTLD_DEFAULT, name);
    return p;
}

void preload() {
    o_access = reinterpret_cast<access_t>(lookup("access"));
    o_faccessat = reinterpret_cast<faccessat_t>(lookup("faccessat"));
    o_stat = reinterpret_cast<stat_t>(lookup("stat"));
    o_lstat = reinterpret_cast<lstat_t>(lookup("lstat"));
    o_open = reinterpret_cast<open_t>(lookup("open"));
    o_openat = reinterpret_cast<openat_t>(lookup("openat"));
    o_fopen = reinterpret_cast<fopen_t>(lookup("fopen"));
    o_opendir = reinterpret_cast<opendir_t>(lookup("opendir"));
    o_prop_get = reinterpret_cast<prop_get_t>(lookup("__system_property_get"));
    o_readlink = reinterpret_cast<readlink_t>(lookup("readlink"));
    o_dlopen = reinterpret_cast<dlopen_t>(lookup("dlopen"));
    o_adlopen = reinterpret_cast<adlopen_t>(lookup("android_dlopen_ext"));
}

// ---------- hooks (never call dlsym) ----------

int h_access(const char *path, int mode) {
    if (isHiddenPath(path)) {
        errno = ENOENT;
        return -1;
    }
    if (o_access) return o_access(path, mode);
    return static_cast<int>(syscall(SYS_faccessat, AT_FDCWD, path, mode, 0));
}

int h_faccessat(int dirfd, const char *path, int mode, int flags) {
    if (isHiddenPath(path)) {
        errno = ENOENT;
        return -1;
    }
    if (o_faccessat) return o_faccessat(dirfd, path, mode, flags);
    return static_cast<int>(syscall(SYS_faccessat, dirfd, path, mode, flags));
}

int h_stat(const char *path, struct stat *buf) {
    if (isHiddenPath(path)) {
        errno = ENOENT;
        return -1;
    }
    if (o_stat) return o_stat(path, buf);
    return static_cast<int>(syscall(SYS_newfstatat, AT_FDCWD, path, buf, 0));
}

int h_lstat(const char *path, struct stat *buf) {
    if (isHiddenPath(path)) {
        errno = ENOENT;
        return -1;
    }
    if (o_lstat) return o_lstat(path, buf);
    return static_cast<int>(syscall(SYS_newfstatat, AT_FDCWD, path, buf, AT_SYMLINK_NOFOLLOW));
}

int h_open(const char *path, int flags, ...) {
    if (isHiddenPath(path)) {
        errno = ENOENT;
        return -1;
    }
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    if (o_open) return o_open(path, flags, mode);
    return static_cast<int>(syscall(SYS_openat, AT_FDCWD, path, flags, mode));
}

int h_openat(int dirfd, const char *path, int flags, ...) {
    if (isHiddenPath(path)) {
        errno = ENOENT;
        return -1;
    }
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    if (o_openat) return o_openat(dirfd, path, flags, mode);
    return static_cast<int>(syscall(SYS_openat, dirfd, path, flags, mode));
}

FILE *h_fopen(const char *path, const char *mode) {
    if (isHiddenPath(path)) {
        errno = ENOENT;
        return nullptr;
    }
    if (o_fopen) return o_fopen(path, mode);
    errno = ENOENT;
    return nullptr;
}

void *h_opendir(const char *path) {
    if (isHiddenPath(path)) {
        errno = ENOENT;
        return nullptr;
    }
    if (o_opendir) return o_opendir(path);
    errno = ENOENT;
    return nullptr;
}

int h_prop_get(const char *key, char *value) {
    if (isSpoofedProp(key)) {
        const char *v = spoofValue(key);
        if (value != nullptr) strcpy(value, v);
        return static_cast<int>(strlen(v));
    }
    if (o_prop_get) return o_prop_get(key, value);
    return 0;
}

ssize_t h_readlink(const char *path, char *buf, size_t size) {
    if (isHiddenPath(path)) {
        errno = ENOENT;
        return -1;
    }
    if (o_readlink) return o_readlink(path, buf, size);
    return static_cast<ssize_t>(syscall(SYS_readlinkat, AT_FDCWD, path, buf, size));
}

/** Re-patch after new libraries are loaded (security SDKs dlopen late). */
void repatchAsync();

void *h_dlopen(const char *name, int flags) {
    void *handle = o_dlopen ? o_dlopen(name, flags) : nullptr;
    if (handle != nullptr) repatchAsync();
    return handle;
}

void *h_adlopen(const char *name, int flags, const void *ext, void *caller) {
    void *handle = o_adlopen ? o_adlopen(name, flags, ext, caller) : nullptr;
    if (handle != nullptr) repatchAsync();
    return handle;
}


struct PatchEntry {
    const char *name;
    void *replacement;
};

const PatchEntry kPatches[] = {
    {"access", reinterpret_cast<void *>(h_access)},
    {"faccessat", reinterpret_cast<void *>(h_faccessat)},
    {"stat", reinterpret_cast<void *>(h_stat)},
    {"lstat", reinterpret_cast<void *>(h_lstat)},
    {"open", reinterpret_cast<void *>(h_open)},
    {"openat", reinterpret_cast<void *>(h_openat)},
    {"__openat", reinterpret_cast<void *>(h_openat)},
    {"fopen", reinterpret_cast<void *>(h_fopen)},
    {"fopen64", reinterpret_cast<void *>(h_fopen)},
    {"opendir", reinterpret_cast<void *>(h_opendir)},
    {"__system_property_get", reinterpret_cast<void *>(h_prop_get)},
    {"readlink", reinterpret_cast<void *>(h_readlink)},
    {"dlopen", reinterpret_cast<void *>(h_dlopen)},
    {"android_dlopen_ext", reinterpret_cast<void *>(h_adlopen)},
};

void *replacementFor(const char *symName) {
    if (symName == nullptr) return nullptr;
    for (const auto &p : kPatches) {
        if (strcmp(p.name, symName) == 0) return p.replacement;
    }
    return nullptr;
}

// ---------- GOT patching ----------

struct PatchCtx {
    int patched;
    int objects;
    int visited;
};

int patchGotOfObject(struct dl_phdr_info *info, size_t, void *data);

int patchGotOfObject(struct dl_phdr_info *info, size_t, void *data) {
    auto *ctx = static_cast<PatchCtx *>(data);
    if (info == nullptr) return 0;
    const char *objName = info->dlpi_name;
    bool diag = ctx->visited < 12;
    ++ctx->visited;
    if (objName == nullptr || *objName == '\0') {
        if (diag) LOGI("obj[main] no name, skip");
        return 0;
    }
    if (strstr(objName, "linker") != nullptr) return 0;
    // Only touch the application's own native libraries. Patching ART/framework
    // objects during start-up proved to be unstable.
    bool appLib = strstr(objName, "/data/app/") != nullptr ||
                  strstr(objName, "/data/data/") != nullptr;
    // Exception: the loader itself, but only so late library loads can be noticed.
    bool loaderLib = strstr(objName, "libnativeloader") != nullptr ||
                     strstr(objName, "libdl.so") != nullptr;
    if (!appLib && !loaderLib) return 0;

    ElfW(Addr) base = info->dlpi_addr;
    const ElfW(Phdr) *dyn = nullptr;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = &info->dlpi_phdr[i];
            break;
        }
    }
    if (dyn == nullptr || dyn->p_vaddr == 0) {
        if (diag) LOGI("obj %s: no PT_DYNAMIC", objName);
        return 0;
    }

    auto *dynPtr = reinterpret_cast<ElfW(Dyn) *>(base + dyn->p_vaddr);
    if (!plausible(reinterpret_cast<uintptr_t>(dynPtr))) {
        if (diag) LOGI("obj %s: dyn ptr implausible", objName);
        return 0;
    }

    uintptr_t jmprel = 0, symtab = 0, strtab = 0, hash = 0;
    size_t jmprelSz = 0, strsz = 0;
    bool isRela = true;
    for (auto *d = dynPtr; d->d_tag != DT_NULL; ++d) {
        switch (d->d_tag) {
            case DT_JMPREL: jmprel = d->d_un.d_ptr; break;
            case DT_PLTRELSZ: jmprelSz = d->d_un.d_val; break;
            case DT_SYMTAB: symtab = d->d_un.d_ptr; break;
            case DT_STRTAB: strtab = d->d_un.d_ptr; break;
            case DT_STRSZ: strsz = d->d_un.d_val; break;
            case DT_HASH: hash = d->d_un.d_ptr; break;
            case DT_PLTREL: isRela = (d->d_un.d_val == DT_RELA); break;
            default: break;
        }
    }
    if (diag) {
        LOGI("obj %s: jmprel=%lx sz=%zu sym=%lx str=%lx strsz=%zu rela=%d",
             objName, static_cast<unsigned long>(jmprel), jmprelSz,
             static_cast<unsigned long>(symtab), static_cast<unsigned long>(strtab),
             strsz, isRela ? 1 : 0);
    }
    if (jmprel == 0 || jmprelSz == 0 || symtab == 0 || strtab == 0) return 0;
    if (!isRela) return 0;
    if (strsz == 0 || strsz > (1u << 24)) return 0;

    // Dynamic entries and relocation offsets are virtual addresses; on PIE objects
    // (everything on Android) they must be biased by the load address.
    ElfW(Addr) bias = info->dlpi_addr;
    jmprel += bias;
    symtab += bias;
    strtab += bias;
    if (hash != 0) hash += bias;
    if (!plausible(jmprel) || !plausible(symtab) || !plausible(strtab)) {
        if (diag) LOGI("obj %s: biased pointer implausible", objName);
        return 0;
    }

    // Symbol count from DT_HASH when available, to keep indexing in bounds.
    size_t symCount = 0;
    if (hash != 0 && plausible(hash)) {
        auto *words = reinterpret_cast<uint32_t *>(hash);
        symCount = words[1];  // nchain == number of symbols
    }

    auto *rela = reinterpret_cast<ElfW(Rela) *>(jmprel);
    auto *syms = reinterpret_cast<ElfW(Sym) *>(symtab);
    auto *strs = reinterpret_cast<const char *>(strtab);
    size_t count = jmprelSz / sizeof(ElfW(Rela));
    if (count > 200000) return 0;
    ++ctx->objects;

    for (size_t i = 0; i < count; ++i) {
        ElfW(Rela) &r = rela[i];
        uint32_t type = ELF64_R_TYPE(r.r_info);
        if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT) continue;
        size_t symIdx = r.r_info >> 32;
        if (symIdx == 0) continue;
        if (symCount != 0 && symIdx >= symCount) continue;

        const char *name = strs + syms[symIdx].st_name;
        if (syms[symIdx].st_name >= strsz) continue;

        void *repl = replacementFor(name);
        if (repl == nullptr) continue;
        if (!appLib && strcmp(name, "dlopen") != 0 && strcmp(name, "android_dlopen_ext") != 0) {
            continue;
        }

        uintptr_t slotAddr = bias + r.r_offset;
        if (!plausible(slotAddr)) continue;
        auto **slot = reinterpret_cast<void **>(slotAddr);
        if (*slot == repl || *slot == nullptr) continue;

        long pageSize = sysconf(_SC_PAGESIZE);
        uintptr_t pageStart = slotAddr & ~(static_cast<uintptr_t>(pageSize) - 1);
        uintptr_t pageEnd = (slotAddr + sizeof(void *) - 1) & ~(static_cast<uintptr_t>(pageSize) - 1);
        size_t len = pageEnd - pageStart + pageSize;
        if (mprotect(reinterpret_cast<void *>(pageStart), len,
                     PROT_READ | PROT_WRITE | PROT_EXEC) != 0) continue;
        *slot = repl;
        mprotect(reinterpret_cast<void *>(pageStart), len, PROT_READ | PROT_WRITE);
        ++ctx->patched;
    }
    return 0;
}

void installHooks() {
    preload();
    PatchCtx ctx{0, 0, 0};
    dl_iterate_phdr(patchGotOfObject, &ctx);
    LOGI("hooks installed for %s: visited %d, patched objects %d, slots %d",
         g_pkg, ctx.visited, ctx.objects, ctx.patched);
}

std::atomic<int> g_repatchPending{0};

/**
 * Runs right after dlopen returned, so the linker lock is free again; the guard
 * keeps library constructors from re-entering us while we walk the objects.
 */
void repatchAsync() {
    if (g_repatchPending.exchange(1) != 0) return;
    PatchCtx c{0, 0, 0};
    dl_iterate_phdr(patchGotOfObject, &c);
    if (c.patched > 0) {
        LOGI("late patch: %d slots in %d objects", c.patched, c.objects);
    }
    g_repatchPending.store(0);
}

bool isTargetPackage(const char *pkg) {
    FILE *f = fopen(kTargetsFile, "re");
    if (f == nullptr) {
        for (const char *p : kDefaultTargets) {
            if (strcmp(p, pkg) == 0) {
                LOGI("target (builtin): %s", pkg);
                return true;
            }
        }
        return false;
    }
    char line[kPkgMax];
    bool found = false;
    while (fgets(line, sizeof(line), f) != nullptr) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t') ++p;
        if (*p == '\0' || *p == '#') continue;
        if (strcmp(p, pkg) == 0) { found = true; break; }
    }
    fclose(f);
    return found;
}

}  // namespace

class HideSuModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *, JNIEnv *env) override { env_ = env; }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        g_active = false;
        g_pkg[0] = '\0';
        if (args == nullptr || env_ == nullptr || args->nice_name == nullptr) return;
        const char *name = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (name == nullptr) return;
        strncpy(g_pkg, name, kPkgMax - 1);
        env_->ReleaseStringUTFChars(args->nice_name, name);
        g_active = isTargetPackage(g_pkg);
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!g_active) return;
        installHooks();
    }

private:
    JNIEnv *env_ = nullptr;
};

static HideSuModule g_module;

REGISTER_ZYGISK_MODULE(HideSuModule)
