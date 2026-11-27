#ifndef ATK_ADI_SANDBOX_HOOKS_HPP
#define ATK_ADI_SANDBOX_HOOKS_HPP

#include <cstddef>
#include <cstdint>
#include <mach/mach.h>
#include <string>

namespace atk {

struct HookEntry {
    const char *symbol_name;
    void *hook_fn;
};

extern std::string g_storage_dir;
extern std::string g_custom_udid;

void set_logging(bool enabled);
bool logging_enabled();
void log_msg(const char *fmt, ...);

mach_port_t get_or_create_local_adid_port();

char *hook_container_system_path(const char *ident, uint64_t *err);
void hook_CFRunLoopRun(void);
int hook_ptrace(int request, int pid, void *addr, int data);
void *hook_SecTaskCreate(void *allocator, void *token);
void *hook_SecTaskCopyEntitlement(void *task, void *entitlement, void *error);
void *hook_MGCopyAnswer(void *key);
int hook_open_direct(const char *path, int flags, int mode);
int hook_open_dprotected_direct(const char *path, int flags, int cls, int dpflags, int mode);
int hook_open(const char *path, int flags, ...);
int hook_open_dprotected_np(const char *path, int flags, int cls, int dpflags, ...);
int hook_bootstrap_check_in(mach_port_t bp, const char *name, mach_port_t *sp);
int hook_bootstrap_look_up(mach_port_t bp, const char *service_name, mach_port_t *sp);
void *hook_xpc_connection_create_mach_service(const char *name, void *tq, uint64_t flags);
void hook_mig_deallocate(vm_address_t addr, vm_size_t size);
mach_msg_return_t hook_mach_msg(
    mach_msg_header_t *msg,
    mach_msg_option_t option,
    mach_msg_size_t send_size,
    mach_msg_size_t recv_size,
    mach_port_t recv_name,
    mach_msg_timeout_t timeout,
    mach_port_t notify
);

int hook_cxa_atexit(void (*func)(void *), void *arg, void *dso_handle);
int hook_atexit(void (*func)(void));

const HookEntry *get_hook_table(size_t *out_count);

} // namespace atk

#endif /* ATK_ADI_SANDBOX_HOOKS_HPP */
