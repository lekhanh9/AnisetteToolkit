#include "ADISandboxHooks.hpp"

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <CoreFoundation/CoreFoundation.h>

namespace atk {

std::string g_storage_dir;
std::string g_custom_udid;

namespace {

std::atomic<bool> g_log_enabled{false};

void ensure_parent_dirs(const std::string &file_path) {
    size_t pos = 0;
    while ((pos = file_path.find('/', pos + 1)) != std::string::npos) {
        std::string sub = file_path.substr(0, pos);
        if (!sub.empty()) {
            ::mkdir(sub.c_str(), 0755);
        }
    }
}

std::string resolve_isolated_adi_path(const char *path) {
    if (!path || g_storage_dir.empty()) return "";
    if (std::strncmp(path, g_storage_dir.c_str(), g_storage_dir.size()) == 0) {
        return "";
    }
    const char *base = std::strrchr(path, '/');
    const char *fname = base ? (base + 1) : path;
    if (std::strstr(fname, "adi") != nullptr && std::strstr(fname, ".pb") != nullptr) {
        ::mkdir(g_storage_dir.c_str(), 0755);
        return g_storage_dir + "/" + fname;
    }
    return "";
}

void *(*orig_MGCopyAnswer)(void *) = nullptr;
int (*orig_open)(const char *, int, ...) = nullptr;

} // namespace

void set_logging(bool enabled) {
    g_log_enabled.store(enabled, std::memory_order_relaxed);
}

bool logging_enabled() {
    return g_log_enabled.load(std::memory_order_relaxed);
}

void log_msg(const char *fmt, ...) {
    if (!g_log_enabled.load(std::memory_order_relaxed)) return;
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(stderr, fmt, ap);
    va_end(ap);
}

mach_port_t get_or_create_local_adid_port() {
    static mach_port_t s_port = MACH_PORT_NULL;
    if (s_port == MACH_PORT_NULL) {
        mach_port_t p = MACH_PORT_NULL;
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p) == KERN_SUCCESS) {
            mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
            s_port = p;
        }
    }
    return s_port;
}

char *hook_container_system_path(const char * /*ident*/, uint64_t *err) {
    if (!g_storage_dir.empty()) {
        ensure_parent_dirs(g_storage_dir + "/_");
        ::mkdir(g_storage_dir.c_str(), 0755);
    }
    if (err) *err = 1; // CONTAINER_ERROR_NONE = 1
    return strdup(g_storage_dir.c_str());
}

void hook_CFRunLoopRun(void) {
    // Intercepted directly in MachOUnicornEngine::handle_svc
}

int hook_ptrace(int request, int pid, void *addr, int data) {
    if (request == 31) return 0; // PT_DENY_ATTACH
    auto orig = reinterpret_cast<int (*)(int, int, void *, int)>(dlsym(RTLD_DEFAULT, "ptrace"));
    if (orig && orig != &hook_ptrace) {
        return orig(request, pid, addr, data);
    }
    return 0;
}

void *hook_SecTaskCreate(void * /*allocator*/, void * /*token*/) {
    using FnSelf = void *(*)(CFAllocatorRef);
    static FnSelf fn_self = reinterpret_cast<FnSelf>(dlsym(RTLD_DEFAULT, "SecTaskCreateFromSelf"));
    if (fn_self) {
        if (void *task = fn_self(kCFAllocatorDefault)) return task;
    }
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    return reinterpret_cast<void *>(dict);
}

void *hook_SecTaskCopyEntitlement(void * /*task*/, void *entitlement, void *error) {
    if (error) {
        *reinterpret_cast<CFErrorRef *>(error) = nullptr;
    }
    if (entitlement) {
        CFStringRef ent_str = reinterpret_cast<CFStringRef>(entitlement);
        if (CFGetTypeID(ent_str) == CFStringGetTypeID()) {
            char buf[256] = {0};
            if (CFStringGetCString(ent_str, buf, sizeof(buf), kCFStringEncodingUTF8)) {
                if (std::strcmp(buf, "adi-client") == 0) {
                    CFStringRef val = CFSTR("572356293");
                    CFRetain(val);
                    return const_cast<void *>(reinterpret_cast<const void *>(val));
                }
            }
        }
    }
    CFRetain(kCFBooleanTrue);
    return const_cast<void *>(reinterpret_cast<const void *>(kCFBooleanTrue));
}

void *hook_MGCopyAnswer(void *key) {
    if (key) {
        CFStringRef key_str = reinterpret_cast<CFStringRef>(key);
        if (CFGetTypeID(key_str) == CFStringGetTypeID()) {
            char buf[128] = {0};
            if (CFStringGetCString(key_str, buf, sizeof(buf), kCFStringEncodingUTF8)) {
                if (!g_custom_udid.empty() && std::strcmp(buf, "UniqueDeviceID") == 0) {
                    return const_cast<void *>(reinterpret_cast<const void *>(
                        CFStringCreateWithCString(kCFAllocatorDefault, g_custom_udid.c_str(), kCFStringEncodingUTF8)));
                }
            }
        }
    }
    if (!orig_MGCopyAnswer) {
        orig_MGCopyAnswer = reinterpret_cast<void *(*)(void *)>(dlsym(RTLD_DEFAULT, "MGCopyAnswer"));
        if (!orig_MGCopyAnswer) {
            if (void *mg = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY | RTLD_GLOBAL)) {
                orig_MGCopyAnswer = reinterpret_cast<void *(*)(void *)>(dlsym(mg, "MGCopyAnswer"));
            }
        }
    }
    if (orig_MGCopyAnswer && orig_MGCopyAnswer != &hook_MGCopyAnswer) {
        return orig_MGCopyAnswer(key);
    }
    return nullptr;
}

int hook_open_direct(const char *path, int flags, int mode) {
    if (!orig_open) {
        orig_open = reinterpret_cast<int (*)(const char *, int, ...)>(dlsym(RTLD_DEFAULT, "open"));
    }
    mode_t eff_mode = (flags & O_CREAT) ? (mode ? static_cast<mode_t>(mode) : 0644) : 0;
    std::string redir = resolve_isolated_adi_path(path);
    const char *target = redir.empty() ? path : redir.c_str();
    if (!redir.empty()) {
        ensure_parent_dirs(redir);
    } else if (target && (flags & O_CREAT) && !g_storage_dir.empty() &&
               std::strncmp(target, g_storage_dir.c_str(), g_storage_dir.size()) == 0) {
        ensure_parent_dirs(target);
    }
    if (orig_open && orig_open != &hook_open) {
        return orig_open(target, flags, eff_mode);
    }
    return ::open(target, flags, eff_mode);
}

int hook_open_dprotected_direct(const char *path, int flags, int /*cls*/, int /*dpflags*/, int mode) {
    mode_t eff_mode = (flags & O_CREAT) ? (mode ? static_cast<mode_t>(mode) : 0644) : 0;
    return hook_open_direct(path, flags, static_cast<int>(eff_mode));
}

int hook_open(const char *path, int flags, ...) {
    int mode = 0644;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        int m = va_arg(ap, int);
        va_end(ap);
        if (m != 0) mode = m;
    }
    return hook_open_direct(path, flags, mode);
}

int hook_open_dprotected_np(const char *path, int flags, int cls, int dpflags, ...) {
    int mode = 0644;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, dpflags);
        int m = va_arg(ap, int);
        va_end(ap);
        if (m != 0) mode = m;
    }
    return hook_open_dprotected_direct(path, flags, cls, dpflags, mode);
}

int hook_bootstrap_check_in(mach_port_t /*bp*/, const char * /*name*/, mach_port_t *sp) {
    mach_port_t port = get_or_create_local_adid_port();
    if (port == MACH_PORT_NULL) return KERN_FAILURE;
    if (sp) *sp = port;
    return KERN_SUCCESS;
}

int hook_bootstrap_look_up(mach_port_t bp, const char *service_name, mach_port_t *sp) {
    if (service_name && std::strstr(service_name, "adid") != nullptr) {
        mach_port_t port = get_or_create_local_adid_port();
        if (port == MACH_PORT_NULL) return KERN_FAILURE;
        mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_SEND, 1);
        if (sp) *sp = port;
        return KERN_SUCCESS;
    }
    auto orig = reinterpret_cast<int (*)(mach_port_t, const char *, mach_port_t *)>(
        dlsym(RTLD_DEFAULT, "bootstrap_look_up"));
    if (orig && orig != &hook_bootstrap_look_up) {
        return orig(bp, service_name, sp);
    }
    return KERN_FAILURE;
}

void *hook_xpc_connection_create_mach_service(const char *name, void *tq, uint64_t flags) {
    auto orig = reinterpret_cast<void *(*)(const char *, void *, uint64_t)>(
        dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service"));
    if (orig && orig != &hook_xpc_connection_create_mach_service) {
        return orig(name, tq, flags);
    }
    return nullptr;
}

void hook_mig_deallocate(vm_address_t addr, vm_size_t size) {
    if (addr != 0 && size != 0) {
        vm_deallocate(mach_task_self(), addr, size);
    }
}

mach_msg_return_t hook_mach_msg(
    mach_msg_header_t *msg,
    mach_msg_option_t option,
    mach_msg_size_t send_size,
    mach_msg_size_t recv_size,
    mach_port_t recv_name,
    mach_msg_timeout_t timeout,
    mach_port_t notify
) {
    auto orig = reinterpret_cast<mach_msg_return_t (*)(
        mach_msg_header_t *, mach_msg_option_t, mach_msg_size_t, mach_msg_size_t,
        mach_port_t, mach_msg_timeout_t, mach_port_t)>(dlsym(RTLD_DEFAULT, "mach_msg"));
    if (orig && orig != &hook_mach_msg) {
        return orig(msg, option, send_size, recv_size, recv_name, timeout, notify);
    }
    return MACH_MSG_SUCCESS;
}

int hook_cxa_atexit(void (* /*func*/)(void *), void * /*arg*/, void * /*dso_handle*/) {
    // Never register non-executable Unicorn RW guest pointers into host libsystem_c exit handlers.
    return 0;
}

int hook_atexit(void (* /*func*/)(void)) {
    return 0;
}

static const HookEntry s_hooks[] = {
    {"___cxa_atexit",                         reinterpret_cast<void *>(&hook_cxa_atexit)},
    {"_atexit",                               reinterpret_cast<void *>(&hook_atexit)},
    {"_atexit_b",                             reinterpret_cast<void *>(&hook_atexit)},
    {"_container_system_path_for_identifier", reinterpret_cast<void *>(&hook_container_system_path)},
    {"_CFRunLoopRun",                         reinterpret_cast<void *>(&hook_CFRunLoopRun)},
    {"_ptrace",                               reinterpret_cast<void *>(&hook_ptrace)},
    {"_SecTaskCreateWithAuditToken",          reinterpret_cast<void *>(&hook_SecTaskCreate)},
    {"_SecTaskCopyValueForEntitlement",       reinterpret_cast<void *>(&hook_SecTaskCopyEntitlement)},
    {"_MGCopyAnswer",                         reinterpret_cast<void *>(&hook_MGCopyAnswer)},
    {"_open_dprotected_np",                   reinterpret_cast<void *>(&hook_open_dprotected_np)},
    {"_open",                                 reinterpret_cast<void *>(&hook_open)},
    {"_bootstrap_check_in",                   reinterpret_cast<void *>(&hook_bootstrap_check_in)},
    {"_bootstrap_look_up",                    reinterpret_cast<void *>(&hook_bootstrap_look_up)},
    {"_xpc_connection_create_mach_service",   reinterpret_cast<void *>(&hook_xpc_connection_create_mach_service)},
    {"_mig_deallocate",                       reinterpret_cast<void *>(&hook_mig_deallocate)},
    {"_mach_msg",                             reinterpret_cast<void *>(&hook_mach_msg)},
};

const HookEntry *get_hook_table(size_t *out_count) {
    if (out_count) *out_count = sizeof(s_hooks) / sizeof(s_hooks[0]);
    return s_hooks;
}

} // namespace atk
