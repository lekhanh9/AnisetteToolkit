#include "MachOUnicornEngine.hpp"
#include "ADISandboxHooks.hpp"

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonDigest.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/fixup-chains.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

extern "C" kern_return_t mach_vm_region(
    vm_map_read_t target_task,
    mach_vm_address_t *address,
    mach_vm_size_t *size,
    vm_region_flavor_t flavor,
    vm_region_info_t info,
    mach_msg_type_number_t *infoCnt,
    mach_port_t *object_name);

namespace atk {

namespace {

constexpr uint64_t kAdidMainFallbackOffset       = 0xdeb98ULL;
constexpr uint64_t kAdidMigDemuxFallbackOffset   = 0x14d4ULL;
constexpr uint64_t kAdidFpEncryptFallbackOffset  = 0x12a988ULL;
constexpr uint64_t kAdidFpDecryptFallbackOffset  = 0x107860ULL;
constexpr uint32_t kMigCmpPattern                = 0x7112c01fU;
constexpr uint32_t kMigCmpMask                   = 0xfffffc1fU;

// Verified iOS 16 ARM64 AKADIProxy fallback offsets (used only if ObjC scan misses a method)
constexpr uint64_t kFallbackGetRoutingInfo     = 0x91e24ULL;
constexpr uint64_t kFallbackSetRoutingInfo     = 0xac1b4ULL;
constexpr uint64_t kFallbackRequestOTP         = 0xa50dcULL;
constexpr uint64_t kFallbackDispose            = 0xa8fccULL;
constexpr uint64_t kFallbackIsProvisioned      = 0xa2e08ULL;
constexpr uint64_t kFallbackStartProvisioning  = 0x98f94ULL;
constexpr uint64_t kFallbackEndProvisioning    = 0xa028cULL;
constexpr uint64_t kFallbackDestroySession     = 0x9bffcULL;
constexpr uint64_t kFallbackSynchronize        = 0xa901cULL;
constexpr uint64_t kFallbackEraseProvisioning  = 0x9de4cULL;

#pragma pack(push, 4)
struct CoreADIMigRequestPacket {
    mach_msg_header_t hdr;          // 24 bytes
    mach_msg_body_t body;           //  4 bytes
    mach_msg_ool_descriptor_t ool;  // 16 bytes
    NDR_record_t ndr;               //  8 bytes
    mach_msg_type_number_t count;   //  4 bytes -> 56 bytes
};
#pragma pack(pop)
static_assert(sizeof(CoreADIMigRequestPacket) == 56, "CoreADI MIG packet must be 56 bytes");

struct MigGuestState {
    alignas(16) uint8_t req_buf[2048]{};
    alignas(16) uint8_t rep_buf[4096]{};
    mach_msg_header_t *orig_msg = nullptr;
    mach_msg_option_t option = 0;
    mach_msg_size_t send_size = 0;
    mach_msg_size_t recv_size = 0;
    mach_port_t recv_name = MACH_PORT_NULL;
    mach_port_t client_reply_port = MACH_PORT_NULL;
    std::vector<std::pair<vm_address_t, vm_size_t>> ool_copies;
};

struct Ret128 {
    uint64_t x0;
    uint64_t x1;
};

using HostBridgeFn16 = Ret128 (*)(
    uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t);

const int kXRegIds[31] = {
    UC_ARM64_REG_X0,  UC_ARM64_REG_X1,  UC_ARM64_REG_X2,  UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,  UC_ARM64_REG_X5,  UC_ARM64_REG_X6,  UC_ARM64_REG_X7,
    UC_ARM64_REG_X8,  UC_ARM64_REG_X9,  UC_ARM64_REG_X10, UC_ARM64_REG_X11,
    UC_ARM64_REG_X12, UC_ARM64_REG_X13, UC_ARM64_REG_X14, UC_ARM64_REG_X15,
    UC_ARM64_REG_X16, UC_ARM64_REG_X17, UC_ARM64_REG_X18, UC_ARM64_REG_X19,
    UC_ARM64_REG_X20, UC_ARM64_REG_X21, UC_ARM64_REG_X22, UC_ARM64_REG_X23,
    UC_ARM64_REG_X24, UC_ARM64_REG_X25, UC_ARM64_REG_X26, UC_ARM64_REG_X27,
    UC_ARM64_REG_X28, UC_ARM64_REG_X29, UC_ARM64_REG_X30
};

const int kQRegIds[32] = {
    UC_ARM64_REG_Q0,  UC_ARM64_REG_Q1,  UC_ARM64_REG_Q2,  UC_ARM64_REG_Q3,
    UC_ARM64_REG_Q4,  UC_ARM64_REG_Q5,  UC_ARM64_REG_Q6,  UC_ARM64_REG_Q7,
    UC_ARM64_REG_Q8,  UC_ARM64_REG_Q9,  UC_ARM64_REG_Q10, UC_ARM64_REG_Q11,
    UC_ARM64_REG_Q12, UC_ARM64_REG_Q13, UC_ARM64_REG_Q14, UC_ARM64_REG_Q15,
    UC_ARM64_REG_Q16, UC_ARM64_REG_Q17, UC_ARM64_REG_Q18, UC_ARM64_REG_Q19,
    UC_ARM64_REG_Q20, UC_ARM64_REG_Q21, UC_ARM64_REG_Q22, UC_ARM64_REG_Q23,
    UC_ARM64_REG_Q24, UC_ARM64_REG_Q25, UC_ARM64_REG_Q26, UC_ARM64_REG_Q27,
    UC_ARM64_REG_Q28, UC_ARM64_REG_Q29, UC_ARM64_REG_Q30, UC_ARM64_REG_Q31
};

bool pread_all(int fd, void *buf, size_t count, off_t offset) {
    auto *p = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < count) {
        ssize_t n = ::pread(fd, p + done, count - done, offset + static_cast<off_t>(done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool is_fake_xpc_handle(uint64_t val) {
    return val == 0xAD1D0001ULL || val == 0xAD1D0002ULL || val == 0xAD1D0003ULL;
}

void preload_macho_dependencies(int fd) {
    struct mach_header_64 mh{};
    if (!pread_all(fd, &mh, sizeof(mh), 0) || mh.magic != MH_MAGIC_64) return;
    uint32_t offset = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        struct load_command lc{};
        if (!pread_all(fd, &lc, sizeof(lc), offset)) break;
        if (lc.cmd == LC_LOAD_DYLIB || lc.cmd == LC_LOAD_WEAK_DYLIB || lc.cmd == LC_REEXPORT_DYLIB) {
            uint8_t cmd_buf[512];
            size_t rsz = std::min<size_t>(lc.cmdsize, sizeof(cmd_buf) - 1);
            if (pread_all(fd, cmd_buf, rsz, offset)) {
                cmd_buf[rsz] = 0;
                auto *dc = reinterpret_cast<struct dylib_command *>(cmd_buf);
                if (dc->dylib.name.offset < rsz) {
                    const char *dylib_path = reinterpret_cast<const char *>(cmd_buf + dc->dylib.name.offset);
                    dlopen(dylib_path, RTLD_LAZY | RTLD_GLOBAL);
                }
            }
        }
        offset += lc.cmdsize;
    }
    dlopen("/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit", RTLD_LAZY | RTLD_GLOBAL);
}

uint64_t find_lc_main_entry_offset(int fd) {
    struct mach_header_64 mh{};
    if (!pread_all(fd, &mh, sizeof(mh), 0) || mh.magic != MH_MAGIC_64) return 0;
    uint32_t offset = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        struct load_command lc{};
        if (!pread_all(fd, &lc, sizeof(lc), offset)) break;
        if (lc.cmd == LC_MAIN) {
            struct entry_point_command ep{};
            if (pread_all(fd, &ep, sizeof(ep), offset)) {
                return ep.entryoff;
            }
        }
        offset += lc.cmdsize;
    }
    return 0;
}

uintptr_t scan_mig_demux_in_buf(const void *text_base, size_t text_size) {
    const auto *code = static_cast<const uint32_t *>(text_base);
    const size_t count = text_size / 4;
    for (size_t i = 2; i < count; ++i) {
        if ((code[i] & kMigCmpMask) == (kMigCmpPattern & kMigCmpMask)) {
            for (size_t back = 1; back < 16 && back <= i; ++back) {
                if ((code[i - back] & 0xFFC003E0U) == 0xA98003E0U) {
                    return reinterpret_cast<uintptr_t>(text_base) + (i - back) * 4;
                }
            }
        }
    }
    return 0;
}

// Dynamically locate adid's twin FairPlayIOKit storage wrappers (encrypt & decrypt)
// Signature: sub sp, sp, #0x40; stp x29, x30, [sp, #0x30]; add x29, sp, #0x30
// followed by cmp x1, #0; ccmp x2, #0, #4, ne; cset w8, eq.
// Decrypt places cmp x1, #0 at +7 insns; Encrypt places a mov/movk w9 before cmp (+9 insns).
void scan_fairplay_storage_wrappers(
    const void *text_base,
    size_t text_size,
    uint64_t *out_encrypt_addr,
    uint64_t *out_decrypt_addr
) {
    *out_encrypt_addr = 0;
    *out_decrypt_addr = 0;
    const auto *code = static_cast<const uint32_t *>(text_base);
    const size_t count = text_size / 4;
    const uint64_t base = reinterpret_cast<uint64_t>(text_base);

    for (size_t i = 0; i + 16 < count; ++i) {
        if (code[i] == 0xD10103FFU && code[i + 1] == 0xA9037BFDU && code[i + 2] == 0x9100C3FDU) {
            for (size_t j = 3; j < 14; ++j) {
                if (code[i + j] == 0xF100003FU &&
                    code[i + j + 1] == 0xFA401844U &&
                    code[i + j + 2] == 0x1A9F07E8U) {
                    uint64_t fn_addr = base + static_cast<uint64_t>(i) * 4ULL;
                    if (j == 7 && *out_decrypt_addr == 0) {
                        *out_decrypt_addr = fn_addr;
                    } else if (j >= 8 && *out_encrypt_addr == 0) {
                        *out_encrypt_addr = fn_addr;
                    }
                    break;
                }
            }
        }
    }
}

uint32_t read_u32_addr(uint64_t addr) {
    if (addr == 0) return 0;
    uint32_t v = 0;
    std::memcpy(&v, reinterpret_cast<const void *>(addr), sizeof(v));
    return v;
}

uint64_t read_u64_addr(uint64_t addr) {
    if (addr == 0) return 0;
    uint64_t v = 0;
    std::memcpy(&v, reinterpret_cast<const void *>(addr), sizeof(v));
    return v;
}

} // namespace

MachOUnicornEngine::MachOUnicornEngine() = default;

MachOUnicornEngine::~MachOUnicornEngine() {
    for (const auto &kv : pending_ool_copies_) {
        if (kv.first != 0 && kv.second != 0) {
            vm_deallocate(mach_task_self(), kv.first, kv.second);
        }
    }
    pending_ool_copies_.clear();

    if (uc_) {
        uc_close(uc_);
        uc_ = nullptr;
    }
    if (stack_mem_) munmap(stack_mem_, kStackSize);
    if (thunk_mem_) munmap(thunk_mem_, kThunkSize);
    if (magic_ret_mem_) munmap(magic_ret_mem_, kMagicRetSize);
    if (akd_mem_ && akd_span_ > 0) munmap(akd_mem_, akd_span_);
    if (adid_mem_ && adid_span_ > 0) munmap(adid_mem_, adid_span_);
    initialized_ = false;
}

bool MachOUnicornEngine::ensure_vm_initialized(std::string &err_out) {
    if (uc_) return true;

    thunk_mem_ = mmap(nullptr, kThunkSize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (thunk_mem_ == MAP_FAILED) { thunk_mem_ = nullptr; err_out = "mmap thunk table failed"; return false; }
    thunk_cursor_ = reinterpret_cast<uint64_t>(thunk_mem_);

    magic_ret_mem_ = mmap(nullptr, kMagicRetSize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (magic_ret_mem_ == MAP_FAILED) { magic_ret_mem_ = nullptr; err_out = "mmap magic ret page failed"; return false; }
    magic_ret_addr_ = reinterpret_cast<uint64_t>(magic_ret_mem_);
    uint32_t nop_instr = 0xD503201FU;
    std::memcpy(magic_ret_mem_, &nop_instr, 4);

    stack_mem_ = mmap(nullptr, kStackSize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (stack_mem_ == MAP_FAILED) { stack_mem_ = nullptr; err_out = "mmap VM stack failed"; return false; }
    sp_top_ = reinterpret_cast<uint64_t>(stack_mem_) + kStackSize - 0x1000ULL;

    uc_err err = uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc_);
    if (err != UC_ERR_OK) {
        err_out = std::string("uc_open(ARM64) failed: ") + uc_strerror(err);
        uc_ = nullptr;
        return false;
    }

    // Limit TCG/TCI translation buffer to 16 MiB (Unicorn defaults to 1 GiB on 64-bit,
    // which fails mmap with ENOMEM inside free-signed iOS apps without extended-virtual-addressing).
    uc_ctl_set_tcg_buffer_size(uc_, 16U * 1024U * 1024U);

    // Enable ARM64 FP/NEON (CPACR_EL1.FPEN = 0b11)
    uint64_t cpacr = 0;
    uc_reg_read(uc_, UC_ARM64_REG_CPACR_EL1, &cpacr);
    cpacr |= (3ULL << 20);
    uc_reg_write(uc_, UC_ARM64_REG_CPACR_EL1, &cpacr);

    frame_ret_thunk_addr_ = create_svc_thunk(kSvcFrameReturn);
    setup_hook_thunks();

    map_host_range_in_vm(stack_mem_, kStackSize, UC_PROT_ALL);
    map_host_range_in_vm(thunk_mem_, kThunkSize, UC_PROT_ALL);
    map_host_range_in_vm(magic_ret_mem_, kMagicRetSize, UC_PROT_ALL);

    uc_hook_add(uc_, &intr_hook_, UC_HOOK_INTR,
                reinterpret_cast<void *>(&MachOUnicornEngine::on_interrupt), this, 1, 0);
    uc_hook_add(uc_, &mem_hook_, UC_HOOK_MEM_UNMAPPED,
                reinterpret_cast<void *>(&MachOUnicornEngine::on_mem_unmapped), this, 1, 0);
    return true;
}

bool MachOUnicornEngine::map_host_range_in_vm(void *ptr, size_t size, uint32_t perms) {
    if (!uc_ || !ptr || size == 0) return false;
    uint64_t start = reinterpret_cast<uint64_t>(ptr) & ~0xFFFULL;
    uint64_t end   = (reinterpret_cast<uint64_t>(ptr) + size + 0xFFFULL) & ~0xFFFULL;

    uint64_t run_start = 0;
    for (uint64_t page = start; page <= end; page += 0x1000ULL) {
        bool need_map = (page < end) && (mapped_pages_.find(page) == mapped_pages_.end());
        if (need_map) {
            if (run_start == 0) run_start = page;
        } else if (run_start != 0) {
            uint64_t run_size = page - run_start;
            uc_err err = uc_mem_map_ptr(uc_, run_start, static_cast<size_t>(run_size),
                                        perms, reinterpret_cast<void *>(run_start));
            if (err == UC_ERR_OK || err == UC_ERR_MAP) {
                for (uint64_t p = run_start; p < page; p += 0x1000ULL) mapped_pages_.insert(p);
            } else {
                for (uint64_t p = run_start; p < page; p += 0x1000ULL) {
                    uc_err perr = uc_mem_map_ptr(uc_, p, 0x1000ULL, perms, reinterpret_cast<void *>(p));
                    if (perr == UC_ERR_OK || perr == UC_ERR_MAP) mapped_pages_.insert(p);
                    else return false;
                }
            }
            run_start = 0;
        }
    }
    return true;
}

bool MachOUnicornEngine::is_executable_host_symbol(void *addr) {
    if (!addr) return false;
    Dl_info dli{};
    if (dladdr(addr, &dli) == 0 || !dli.dli_fbase) return false;
    const auto *mh = static_cast<const struct mach_header_64 *>(dli.dli_fbase);
    if (mh->magic != MH_MAGIC_64) return false;

    uintptr_t uaddr = reinterpret_cast<uintptr_t>(addr);
    intptr_t slide = 0;
    const uint8_t *cmd_ptr = reinterpret_cast<const uint8_t *>(mh) + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh->ncmds; ++i) {
        const auto *lc = reinterpret_cast<const struct load_command *>(cmd_ptr);
        if (lc->cmd == LC_SEGMENT_64) {
            const auto *seg = reinterpret_cast<const struct segment_command_64 *>(cmd_ptr);
            if (std::strcmp(seg->segname, "__TEXT") == 0) {
                slide = reinterpret_cast<intptr_t>(dli.dli_fbase) - static_cast<intptr_t>(seg->vmaddr);
                break;
            }
        }
        cmd_ptr += lc->cmdsize;
    }

    cmd_ptr = reinterpret_cast<const uint8_t *>(mh) + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh->ncmds; ++i) {
        const auto *lc = reinterpret_cast<const struct load_command *>(cmd_ptr);
        if (lc->cmd == LC_SEGMENT_64) {
            const auto *seg = reinterpret_cast<const struct segment_command_64 *>(cmd_ptr);
            const auto *sects = reinterpret_cast<const struct section_64 *>(cmd_ptr + sizeof(struct segment_command_64));
            for (uint32_t s = 0; s < seg->nsects; ++s) {
                uint64_t s_start = sects[s].addr + slide;
                uint64_t s_end   = s_start + sects[s].size;
                if (uaddr >= s_start && uaddr < s_end) {
                    return (sects[s].flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) != 0;
                }
            }
        }
        cmd_ptr += lc->cmdsize;
    }
    return false;
}

uint64_t MachOUnicornEngine::create_svc_thunk(uint16_t svc_id) {
    uint64_t limit = reinterpret_cast<uint64_t>(thunk_mem_) + kThunkSize;
    if (thunk_cursor_ + 16 > limit) {
        log_msg("[AnisetteToolkit] ERROR: SVC thunk table exhausted\n");
        return 0;
    }
    uint32_t svc_instr = 0xD4000001U | (static_cast<uint32_t>(svc_id) << 5);
    uint32_t ret_instr = 0xD65F03C0U;
    uint64_t addr = thunk_cursor_;
    std::memcpy(reinterpret_cast<void *>(addr), &svc_instr, 4);
    std::memcpy(reinterpret_cast<void *>(addr + 4), &ret_instr, 4);
    thunk_cursor_ += 16;
    return addr;
}

void MachOUnicornEngine::setup_hook_thunks() {
    size_t hook_count = 0;
    const HookEntry *hooks = get_hook_table(&hook_count);
    for (size_t i = 0; i < hook_count; ++i) {
        uint16_t svc_id = next_svc_id_++;
        uint64_t thunk_addr = create_svc_thunk(svc_id);
        SvcHookEntry entry;
        entry.svc_id = svc_id;
        entry.symbol_name = hooks[i].symbol_name;
        entry.host_fn = hooks[i].hook_fn;
        entry.is_custom_hook = true;
        svc_dispatch_[svc_id] = entry;
        symbol_thunks_[hooks[i].symbol_name] = thunk_addr;
    }
}

uint64_t MachOUnicornEngine::resolve_symbol_1to1(const char *symbol_name) {
    auto it = symbol_thunks_.find(symbol_name);
    if (it != symbol_thunks_.end()) return it->second;

    const char *bare = (symbol_name[0] == '_') ? (symbol_name + 1) : symbol_name;
    if (std::strcmp(bare, "dyld_stub_binder") == 0) return 0;

    void *host_sym = dlsym(RTLD_DEFAULT, bare);
    if (!host_sym) return 0;

    if (!is_executable_host_symbol(host_sym)) {
        return reinterpret_cast<uint64_t>(host_sym);
    }

    uint16_t svc_id = next_svc_id_++;
    uint64_t thunk_addr = create_svc_thunk(svc_id);
    SvcHookEntry entry;
    entry.svc_id = svc_id;
    entry.symbol_name = symbol_name;
    entry.host_fn = host_sym;
    entry.is_custom_hook = false;
    svc_dispatch_[svc_id] = entry;
    symbol_thunks_[symbol_name] = thunk_addr;
    return thunk_addr;
}

bool MachOUnicornEngine::on_mem_unmapped(
    uc_engine * /*uc*/, uc_mem_type type, uint64_t address, int /*size*/, int64_t /*value*/, void *user_data
) {
    auto *self = static_cast<MachOUnicornEngine *>(user_data);
    if (!self || address < 0x10000ULL) return false;

    uint64_t page_base = address & ~0xFFFULL;
    mach_vm_address_t region_addr = page_base;
    mach_vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info{};
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj_name = MACH_PORT_NULL;

    kern_return_t kr = mach_vm_region(
        mach_task_self(), &region_addr, &region_size,
        VM_REGION_BASIC_INFO_64, reinterpret_cast<vm_region_info_t>(&info),
        &count, &obj_name);
    if (obj_name != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), obj_name);
    }

    if (kr == KERN_SUCCESS && page_base >= region_addr &&
        page_base < region_addr + region_size &&
        (info.protection & VM_PROT_READ)) {
        uint32_t perms = UC_PROT_READ | UC_PROT_EXEC;
        if (info.protection & VM_PROT_WRITE) perms |= UC_PROT_WRITE;
        return self->map_host_range_in_vm(reinterpret_cast<void *>(page_base), 0x1000ULL, perms);
    }

    uint64_t pc = 0, sp = 0;
    uc_reg_read(self->uc_, UC_ARM64_REG_PC, &pc);
    uc_reg_read(self->uc_, UC_ARM64_REG_SP, &sp);
    log_msg("[AnisetteToolkit] Unmapped fault: PC=0x%llx addr=0x%llx SP=0x%llx type=%d\n",
            static_cast<unsigned long long>(pc),
            static_cast<unsigned long long>(address),
            static_cast<unsigned long long>(sp),
            static_cast<int>(type));
    return false;
}

void MachOUnicornEngine::push_guest_call(
    uint64_t target_pc, uint64_t a0, uint64_t a1,
    std::function<void(uint64_t ret_x0, SavedRegs &saved)> on_done
) {
    GuestCallFrame frame{};
    for (int i = 0; i < 31; ++i) uc_reg_read(uc_, kXRegIds[i], &frame.saved.x[i]);
    uc_reg_read(uc_, UC_ARM64_REG_SP, &frame.saved.sp);
    uc_reg_read(uc_, UC_ARM64_REG_PC, &frame.saved.pc);
    uc_reg_read(uc_, UC_ARM64_REG_NZCV, &frame.saved.nzcv);
    for (int i = 0; i < 32; ++i) uc_reg_read(uc_, kQRegIds[i], frame.saved.q[i]);
    frame.on_done = std::move(on_done);

    uint64_t new_sp = (frame.saved.sp - 0x400ULL) & ~0xFULL;
    call_stack_.push_back(std::move(frame));

    uint64_t zero = 0;
    uc_reg_write(uc_, UC_ARM64_REG_X0, &a0);
    uc_reg_write(uc_, UC_ARM64_REG_X1, &a1);
    uc_reg_write(uc_, UC_ARM64_REG_X2, &zero);
    uc_reg_write(uc_, UC_ARM64_REG_X3, &zero);
    uc_reg_write(uc_, UC_ARM64_REG_SP, &new_sp);
    uc_reg_write(uc_, UC_ARM64_REG_X30, &frame_ret_thunk_addr_);
    uc_reg_write(uc_, UC_ARM64_REG_PC, &target_pc);
}

uint64_t MachOUnicornEngine::clone_guest_block(uint64_t block_ptr) {
    if (!block_ptr) return 0;
    uint64_t desc_ptr = read_u64_addr(block_ptr + 24);
    uint64_t blk_size = desc_ptr ? read_u64_addr(desc_ptr + 8) : 32ULL;
    blk_size = std::clamp<uint64_t>(blk_size, 32ULL, 4096ULL);

    auto copy = std::make_unique<std::vector<uint8_t>>(static_cast<size_t>(blk_size));
    std::memcpy(copy->data(), reinterpret_cast<const void *>(block_ptr), static_cast<size_t>(blk_size));
    uint64_t copy_addr = reinterpret_cast<uint64_t>(copy->data());
    map_host_range_in_vm(copy->data(), copy->size(), UC_PROT_ALL);
    cloned_blocks_.push_back(std::move(copy));
    return copy_addr;
}

void MachOUnicornEngine::on_interrupt(uc_engine *uc, uint32_t intno, void *user_data) {
    auto *self = static_cast<MachOUnicornEngine *>(user_data);
    if (intno != 2 || !self) {
        uint64_t pc = 0, lr = 0, sp = 0, x16 = 0;
        uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
        uc_reg_read(uc, UC_ARM64_REG_X30, &lr);
        uc_reg_read(uc, UC_ARM64_REG_SP, &sp);
        uc_reg_read(uc, UC_ARM64_REG_X16, &x16);
        uint32_t insn = read_u32_addr(pc);
        log_msg("[AnisetteToolkit] Non-SVC interrupt intno=%u at PC=0x%llx (adid+0x%llx) LR=0x%llx (adid+0x%llx) X16=0x%llx insn=0x%08x\n",
                intno,
                static_cast<unsigned long long>(pc),
                self && self->adid_mem_ ? static_cast<unsigned long long>(pc - reinterpret_cast<uint64_t>(self->adid_mem_)) : 0ULL,
                static_cast<unsigned long long>(lr),
                self && self->adid_mem_ ? static_cast<unsigned long long>(lr - reinterpret_cast<uint64_t>(self->adid_mem_)) : 0ULL,
                static_cast<unsigned long long>(x16),
                insn);
        uc_emu_stop(uc);
        return;
    }
    uint64_t pc = 0;
    uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
    uint32_t instr = read_u32_addr(pc - 4);
    uint16_t svc_imm = static_cast<uint16_t>((instr >> 5) & 0xFFFFU);
    self->handle_svc(svc_imm);
}

void MachOUnicornEngine::handle_svc(uint16_t svc_imm) {
    if (svc_imm == kSvcFairPlayEncrypt || svc_imm == kSvcFairPlayDecrypt) {
        const bool is_decrypt = (svc_imm == kSvcFairPlayDecrypt);
        uint64_t x0 = 0, x1 = 0, x2 = 0, x3 = 0;
        uc_reg_read(uc_, UC_ARM64_REG_X0, &x0);
        uc_reg_read(uc_, UC_ARM64_REG_X1, &x1);
        uc_reg_read(uc_, UC_ARM64_REG_X2, &x2);
        uc_reg_read(uc_, UC_ARM64_REG_X3, &x3);

        const auto *in_buf = reinterpret_cast<const uint8_t *>(x1);
        auto *out_buf = reinterpret_cast<uint8_t *>(x2);
        auto *io_len = reinterpret_cast<uint32_t *>(x3);
        uint32_t len = io_len ? *io_len : 0;

        uint64_t ret = static_cast<uint64_t>(-1);
        if (in_buf && out_buf && len > 0 && (len % 16) == 0 && len <= 65536) {
            std::string seed = "AnisetteToolkit-SW-FairPlay-v1:" + g_custom_udid;
            uint8_t digest[CC_SHA256_DIGEST_LENGTH] = {0};
            CC_SHA256(seed.data(), static_cast<CC_LONG>(seed.size()), digest);
            uint8_t iv[16] = {0};
            std::memcpy(iv, digest + 16, 16);

            CCOperation cc_op = is_decrypt ? kCCDecrypt : kCCEncrypt;
            std::vector<uint8_t> tmp(len);
            size_t moved = 0;
            CCCryptorStatus st = CCCrypt(
                cc_op, kCCAlgorithmAES128, 0,
                digest, 16, iv,
                in_buf, len, tmp.data(), len, &moved);
            if (st == kCCSuccess && moved == len) {
                std::memcpy(out_buf, tmp.data(), len);
                ret = 0;
            }
            log_msg("[AnisetteToolkit] SW-FairPlay %s (x0=%llu, len=%u) -> rc=%lld\n",
                    is_decrypt ? "DECRYPT" : "ENCRYPT",
                    static_cast<unsigned long long>(x0), len, static_cast<long long>(ret));
        }
        uc_reg_write(uc_, UC_ARM64_REG_X0, &ret);
        return;
    }

    if (svc_imm == kSvcFrameReturn) {
        if (call_stack_.empty()) {
            uc_emu_stop(uc_);
            return;
        }
        uint64_t ret_x0 = 0;
        uc_reg_read(uc_, UC_ARM64_REG_X0, &ret_x0);
        GuestCallFrame frame = std::move(call_stack_.back());
        call_stack_.pop_back();
        if (frame.on_done) frame.on_done(ret_x0, frame.saved);

        for (int i = 0; i < 31; ++i) uc_reg_write(uc_, kXRegIds[i], &frame.saved.x[i]);
        for (int i = 0; i < 32; ++i) uc_reg_write(uc_, kQRegIds[i], frame.saved.q[i]);
        uc_reg_write(uc_, UC_ARM64_REG_SP, &frame.saved.sp);
        uc_reg_write(uc_, UC_ARM64_REG_NZCV, &frame.saved.nzcv);
        uc_reg_write(uc_, UC_ARM64_REG_PC, &frame.saved.pc);
        return;
    }

    auto it = svc_dispatch_.find(svc_imm);
    if (it == svc_dispatch_.end()) {
        log_msg("[AnisetteToolkit] Unknown SVC #0x%x\n", svc_imm);
        uc_emu_stop(uc_);
        return;
    }

    const SvcHookEntry &entry = it->second;

    if (entry.symbol_name == "_CFRunLoopRun") {
        uc_emu_stop(uc_);
        return;
    }

    // Apple ARM64 special-ABI compiler/ARC helpers:
    // 1. ___chkstk_darwin takes stack probe size in x9 and preserves all registers.
    //    Calling host ___chkstk_darwin via the C ABI bridge passes garbage in x9 and walks
    //    off the host thread stack into the guard page. Our VM stack is flat pre-mapped RW.
    if (entry.symbol_name == "___chkstk_darwin" ||
        entry.symbol_name == "__chkstk_darwin" ||
        entry.symbol_name == "___chkstk_darwin_probe") {
        return;
    }

    // 2. _objc_retain_xN / _objc_release_xN pass the object in guest register xN (not x0)
    //    and preserve all other registers including x0/x1.
    if (entry.symbol_name.rfind("_objc_retain_x", 0) == 0) {
        const char *num = entry.symbol_name.c_str() + 14;
        if (*num >= '0' && *num <= '9') {
            int reg_idx = std::atoi(num);
            if (reg_idx >= 0 && reg_idx <= 28) {
                static auto fn_retain = reinterpret_cast<void *(*)(void *)>(dlsym(RTLD_DEFAULT, "objc_retain"));
                uint64_t val = 0;
                uc_reg_read(uc_, kXRegIds[reg_idx], &val);
                if (val != 0 && fn_retain) {
                    val = reinterpret_cast<uint64_t>(fn_retain(reinterpret_cast<void *>(val)));
                    uc_reg_write(uc_, kXRegIds[reg_idx], &val);
                }
                return;
            }
        }
    }
    if (entry.symbol_name.rfind("_objc_release_x", 0) == 0) {
        const char *num = entry.symbol_name.c_str() + 15;
        if (*num >= '0' && *num <= '9') {
            int reg_idx = std::atoi(num);
            if (reg_idx >= 0 && reg_idx <= 28) {
                static auto fn_release = reinterpret_cast<void (*)(void *)>(dlsym(RTLD_DEFAULT, "objc_release"));
                uint64_t val = 0;
                uc_reg_read(uc_, kXRegIds[reg_idx], &val);
                if (val != 0 && fn_release) {
                    fn_release(reinterpret_cast<void *>(val));
                }
                return;
            }
        }
    }

    uint64_t x[8] = {0};
    for (int i = 0; i < 8; ++i) uc_reg_read(uc_, kXRegIds[i], &x[i]);
    uint64_t sp = 0;
    uc_reg_read(uc_, UC_ARM64_REG_SP, &sp);
    uint64_t s[8] = {0};
    if (sp != 0) std::memcpy(s, reinterpret_cast<const void *>(sp), sizeof(s));

    if (entry.symbol_name == "_pthread_once") {
        if (executed_once_.find(x[0]) != executed_once_.end()) {
            uint64_t zero = 0;
            uc_reg_write(uc_, UC_ARM64_REG_X0, &zero);
            return;
        }
        executed_once_.insert(x[0]);
        push_guest_call(x[1], 0, 0, [](uint64_t, SavedRegs &saved) { saved.x[0] = 0; });
        return;
    }

    if (entry.symbol_name == "_mach_msg" && x[0] != 0) {
        auto *msg = reinterpret_cast<mach_msg_header_t *>(x[0]);
        auto option = static_cast<mach_msg_option_t>(x[1]);
        auto send_size = static_cast<mach_msg_size_t>(x[2]);
        auto recv_size = static_cast<mach_msg_size_t>(x[3]);
        auto recv_name = static_cast<mach_port_t>(x[4]);

        if ((option & MACH_SEND_MSG) &&
            msg->msgh_id >= 1200 && msg->msgh_id <= 1209 &&
            mig_demux_addr_ != 0) {

            auto state = std::make_shared<MigGuestState>();
            state->orig_msg = msg;
            state->option = option;
            state->send_size = send_size;
            state->recv_size = recv_size;
            state->recv_name = recv_name;
            state->client_reply_port = (option & MACH_RCV_MSG) ? recv_name : msg->msgh_local_port;

            mach_msg_size_t exact_req_size = (send_size >= sizeof(mach_msg_header_t)) ? send_size : msg->msgh_size;
            if ((msg->msgh_bits & MACH_MSGH_BITS_COMPLEX) && exact_req_size < sizeof(CoreADIMigRequestPacket)) {
                exact_req_size = sizeof(CoreADIMigRequestPacket);
            }
            if (exact_req_size > 1024) exact_req_size = 1024;

            std::memcpy(state->req_buf, msg, exact_req_size);
            auto *req_hdr = reinterpret_cast<mach_msg_header_t *>(state->req_buf);
            req_hdr->msgh_size = exact_req_size;

            if ((req_hdr->msgh_bits & MACH_MSGH_BITS_COMPLEX) &&
                exact_req_size >= sizeof(mach_msg_header_t) + sizeof(mach_msg_body_t)) {
                auto *body = reinterpret_cast<mach_msg_body_t *>(state->req_buf + sizeof(mach_msg_header_t));
                uint32_t desc_count = body->msgh_descriptor_count;
                size_t off = sizeof(mach_msg_header_t) + sizeof(mach_msg_body_t);
                for (uint32_t d = 0; d < desc_count && off + sizeof(mach_msg_ool_descriptor_t) <= exact_req_size; ++d) {
                    auto *ool = reinterpret_cast<mach_msg_ool_descriptor_t *>(state->req_buf + off);
                    if (ool->type == MACH_MSG_OOL_DESCRIPTOR &&
                        ool->address != nullptr &&
                        ool->size > 0 &&
                        !ool->deallocate) {
                        vm_address_t copy_addr = 0;
                        if (vm_allocate(mach_task_self(), &copy_addr, ool->size, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
                            std::memcpy(reinterpret_cast<void *>(copy_addr), ool->address, ool->size);
                            ool->address = reinterpret_cast<void *>(copy_addr);
                            ool->copy = MACH_MSG_VIRTUAL_COPY;
                            state->ool_copies.emplace_back(copy_addr, ool->size);
                            pending_ool_copies_[copy_addr] = ool->size;
                            map_host_range_in_vm(reinterpret_cast<void *>(copy_addr), ool->size, UC_PROT_ALL);
                        }
                    }
                    off += sizeof(mach_msg_ool_descriptor_t);
                }
            }

            mach_msg_bits_t req_complex = req_hdr->msgh_bits & MACH_MSGH_BITS_COMPLEX;
            req_hdr->msgh_local_port = get_or_create_local_adid_port();
            req_hdr->msgh_remote_port = state->client_reply_port;
            req_hdr->msgh_voucher_port = MACH_PORT_NULL;
            req_hdr->msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_PORT_SEND_ONCE, MACH_MSG_TYPE_PORT_SEND) | req_complex;

            size_t aligned_req_sz = (static_cast<size_t>(req_hdr->msgh_size) + 3ULL) & ~3ULL;
            auto *req_trailer = reinterpret_cast<mach_msg_max_trailer_t *>(state->req_buf + aligned_req_sz);
            req_trailer->msgh_trailer_type = MACH_MSG_TRAILER_FORMAT_0;
            req_trailer->msgh_trailer_size = sizeof(mach_msg_max_trailer_t);
            mach_msg_type_number_t audit_cnt = TASK_AUDIT_TOKEN_COUNT;
            if (task_info(mach_task_self(), TASK_AUDIT_TOKEN,
                          reinterpret_cast<task_info_t>(&req_trailer->msgh_audit),
                          &audit_cnt) != KERN_SUCCESS) {
                req_trailer->msgh_audit.val[5] = static_cast<unsigned int>(getpid());
            }

            map_host_range_in_vm(state->req_buf, sizeof(state->req_buf), UC_PROT_ALL);
            map_host_range_in_vm(state->rep_buf, sizeof(state->rep_buf), UC_PROT_ALL);

            push_guest_call(
                mig_demux_addr_,
                reinterpret_cast<uint64_t>(state->req_buf),
                reinterpret_cast<uint64_t>(state->rep_buf),
                [this, state](uint64_t, SavedRegs &saved) {
                    for (const auto &ool_copy : state->ool_copies) {
                        auto ool_it = pending_ool_copies_.find(ool_copy.first);
                        if (ool_it != pending_ool_copies_.end()) {
                            vm_deallocate(mach_task_self(), ool_it->first, ool_it->second);
                            pending_ool_copies_.erase(ool_it);
                        }
                    }

                    auto *req = reinterpret_cast<mach_msg_header_t *>(state->req_buf);
                    auto *rep = reinterpret_cast<mach_msg_header_t *>(state->rep_buf);
                    log_msg("[AnisetteToolkit] MIG id=%d req_sz=%u ools=%zu -> rep_id=%d rep_sz=%u\n",
                            req->msgh_id, req->msgh_size, state->ool_copies.size(),
                            rep->msgh_id, rep->msgh_size);
                    mach_msg_bits_t rep_complex = rep->msgh_bits & MACH_MSGH_BITS_COMPLEX;
                    rep->msgh_bits = MACH_MSGH_BITS(0, MACH_MSGH_BITS_REMOTE(req->msgh_bits)) | rep_complex;
                    rep->msgh_local_port = state->client_reply_port;
                    rep->msgh_remote_port = MACH_PORT_NULL;

                    size_t aligned_rep_sz = (static_cast<size_t>(rep->msgh_size) + 3ULL) & ~3ULL;
                    if (aligned_rep_sz + sizeof(mach_msg_trailer_t) <= sizeof(state->rep_buf)) {
                        auto *rep_trailer = reinterpret_cast<mach_msg_trailer_t *>(state->rep_buf + aligned_rep_sz);
                        rep_trailer->msgh_trailer_type = MACH_MSG_TRAILER_FORMAT_0;
                        rep_trailer->msgh_trailer_size = sizeof(mach_msg_trailer_t);
                    }

                    if (state->option & MACH_RCV_MSG) {
                        mach_msg_size_t copy_size = static_cast<mach_msg_size_t>(aligned_rep_sz + sizeof(mach_msg_trailer_t));
                        if (copy_size > state->recv_size) copy_size = state->recv_size;
                        if (copy_size < rep->msgh_size && rep->msgh_size <= state->recv_size) copy_size = rep->msgh_size;
                        std::memcpy(state->orig_msg, rep, copy_size);
                    }
                    saved.x[0] = MACH_MSG_SUCCESS;
                });
            return;
        }
    }

    if (entry.symbol_name == "_mig_deallocate") {
        auto addr = static_cast<vm_address_t>(x[0]);
        auto sz = static_cast<vm_size_t>(x[1]);
        if (addr != 0 && sz != 0) {
            pending_ool_copies_.erase(addr);
            vm_deallocate(mach_task_self(), addr, sz);
        }
        return;
    }

    // Synchronous in-thread XPC loopback for com.apple.adid.xpc
    if (entry.symbol_name == "_xpc_connection_create_mach_service") {
        const char *name = reinterpret_cast<const char *>(x[0]);
        if (name && std::strstr(name, "adid") != nullptr) {
            uint64_t handle = (x[2] & 1ULL) ? kFakeXpcListener : kFakeXpcClient;
            uc_reg_write(uc_, UC_ARM64_REG_X0, &handle);
            return;
        }
    }
    if (entry.symbol_name == "_xpc_connection_set_event_handler") {
        if (x[0] == kFakeXpcListener) { xpc_listener_block_ = clone_guest_block(x[1]); return; }
        if (x[0] == kFakeXpcPeer)     { xpc_peer_block_ = clone_guest_block(x[1]); return; }
        if (x[0] == kFakeXpcClient)   { return; }
    }
    if (entry.symbol_name == "_xpc_connection_resume" || entry.symbol_name == "_xpc_connection_activate") {
        if (x[0] == kFakeXpcListener) {
            if (xpc_listener_block_ != 0 && !xpc_peer_initialized_) {
                xpc_peer_initialized_ = true;
                uint64_t invoke = read_u64_addr(xpc_listener_block_ + 16);
                push_guest_call(invoke, xpc_listener_block_, kFakeXpcPeer, [](uint64_t, SavedRegs &) {});
            }
            return;
        }
        if (is_fake_xpc_handle(x[0])) return;
    }
    if (entry.symbol_name == "_xpc_connection_set_target_queue" ||
        entry.symbol_name == "_xpc_connection_cancel" ||
        entry.symbol_name == "_xpc_release") {
        if (is_fake_xpc_handle(x[0])) return;
    }
    if (entry.symbol_name == "_xpc_get_type" && is_fake_xpc_handle(x[0])) {
        static void *s_conn_type = dlsym(RTLD_DEFAULT, "_xpc_type_connection");
        uint64_t t = reinterpret_cast<uint64_t>(s_conn_type);
        uc_reg_write(uc_, UC_ARM64_REG_X0, &t);
        return;
    }
    if (entry.symbol_name == "_xpc_dictionary_get_audit_token" && x[1] != 0) {
        auto *tok = reinterpret_cast<audit_token_t *>(x[1]);
        mach_msg_type_number_t cnt = TASK_AUDIT_TOKEN_COUNT;
        if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, reinterpret_cast<task_info_t>(tok), &cnt) != KERN_SUCCESS) {
            std::memset(tok, 0, sizeof(*tok));
            tok->val[5] = static_cast<unsigned int>(getpid());
        }
        return;
    }
    if (entry.symbol_name == "_xpc_dictionary_create_reply" && in_sync_xpc_call_) {
        static auto fn_empty = reinterpret_cast<void *(*)()>(dlsym(RTLD_DEFAULT, "xpc_dictionary_create_empty"));
        uint64_t rep = fn_empty ? reinterpret_cast<uint64_t>(fn_empty()) : 0;
        uc_reg_write(uc_, UC_ARM64_REG_X0, &rep);
        return;
    }
    if (entry.symbol_name == "_xpc_dictionary_send_reply" && in_sync_xpc_call_) {
        static auto fn_retain = reinterpret_cast<void *(*)(void *)>(dlsym(RTLD_DEFAULT, "xpc_retain"));
        void *reply_dict = reinterpret_cast<void *>(x[0]);
        captured_xpc_reply_ = (reply_dict && fn_retain) ? fn_retain(reply_dict) : reply_dict;
        return;
    }
    if (entry.symbol_name == "_xpc_connection_send_message_with_reply_sync" &&
        x[0] == kFakeXpcClient && xpc_peer_block_ != 0) {
        in_sync_xpc_call_ = true;
        captured_xpc_reply_ = nullptr;
        uint64_t invoke = read_u64_addr(xpc_peer_block_ + 16);
        push_guest_call(invoke, xpc_peer_block_, x[1], [this](uint64_t, SavedRegs &saved) {
            in_sync_xpc_call_ = false;
            saved.x[0] = reinterpret_cast<uint64_t>(captured_xpc_reply_);
            captured_xpc_reply_ = nullptr;
        });
        return;
    }

    // Suppress os_log variadic noise
    if (entry.symbol_name == "__os_log_type_enabled" || entry.symbol_name == "_os_log_type_enabled") {
        uint64_t zero = 0;
        uc_reg_write(uc_, UC_ARM64_REG_X0, &zero);
        return;
    }
    if (entry.symbol_name == "__os_log_impl" || entry.symbol_name == "__os_log_error_impl" ||
        entry.symbol_name == "__os_log_fault_impl") {
        return;
    }

    // Darwin ARM64 variadics (variadic args start at [SP + 0])
    if (entry.symbol_name == "_open") {
        int res = hook_open_direct(reinterpret_cast<const char *>(x[0]), static_cast<int>(x[1]), static_cast<int>(s[0]));
        uint64_t ret = static_cast<uint64_t>(static_cast<int64_t>(res));
        uc_reg_write(uc_, UC_ARM64_REG_X0, &ret);
        return;
    }
    if (entry.symbol_name == "_open_dprotected_np") {
        int res = hook_open_dprotected_direct(
            reinterpret_cast<const char *>(x[0]), static_cast<int>(x[1]),
            static_cast<int>(x[2]), static_cast<int>(x[3]), static_cast<int>(s[0]));
        uint64_t ret = static_cast<uint64_t>(static_cast<int64_t>(res));
        uc_reg_write(uc_, UC_ARM64_REG_X0, &ret);
        return;
    }
    if (entry.symbol_name == "_fcntl") {
        int res = ::fcntl(static_cast<int>(x[0]), static_cast<int>(x[1]), reinterpret_cast<void *>(s[0]));
        uint64_t ret = static_cast<uint64_t>(static_cast<int64_t>(res));
        uc_reg_write(uc_, UC_ARM64_REG_X0, &ret);
        return;
    }

    // Generic 1:1 ARM64 host call
    auto fn = reinterpret_cast<HostBridgeFn16>(entry.host_fn);
    Ret128 ret = fn(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7],
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]);
    uc_reg_write(uc_, UC_ARM64_REG_X0, &ret.x0);
    uc_reg_write(uc_, UC_ARM64_REG_X1, &ret.x1);
}

bool MachOUnicornEngine::map_macho_rw_1to1(
    int fd, void **out_base, size_t *out_span, intptr_t *out_slide,
    std::vector<MachOSegment> &segments, std::string &err_out
) {
    struct mach_header_64 mh{};
    if (!pread_all(fd, &mh, sizeof(mh), 0) || mh.magic != MH_MAGIC_64) {
        err_out = "Invalid 64-bit Mach-O header";
        return false;
    }

    uint32_t offset = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        struct load_command lc{};
        if (!pread_all(fd, &lc, sizeof(lc), offset)) break;
        if (lc.cmd == LC_SEGMENT_64) {
            struct segment_command_64 seg{};
            if (pread_all(fd, &seg, sizeof(seg), offset)) {
                MachOSegment si;
                si.name = std::string(seg.segname, strnlen(seg.segname, 16));
                si.vmaddr = seg.vmaddr;
                si.vmsize = seg.vmsize;
                si.fileoff = seg.fileoff;
                si.filesize = seg.filesize;
                si.maxprot = seg.maxprot;
                si.initprot = seg.initprot;
                segments.push_back(si);
            }
        }
        offset += lc.cmdsize;
    }

    uint64_t min_addr = UINT64_MAX, max_addr = 0;
    for (const auto &s : segments) {
        if (s.vmsize == 0 || s.name.find("__PAGEZERO") != std::string::npos) continue;
        min_addr = std::min(min_addr, s.vmaddr);
        max_addr = std::max(max_addr, s.vmaddr + s.vmsize);
    }
    if (min_addr == UINT64_MAX || max_addr <= min_addr) {
        err_out = "No mappable Mach-O segments found";
        return false;
    }

    size_t span = static_cast<size_t>((max_addr - min_addr + 0x3FFFULL) & ~0x3FFFULL);
    void *base = mmap(nullptr, span, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (base == MAP_FAILED) {
        err_out = "mmap RW Mach-O span failed";
        return false;
    }

    intptr_t slide = static_cast<intptr_t>(reinterpret_cast<uintptr_t>(base) - min_addr);
    for (const auto &s : segments) {
        if (s.vmsize == 0 || s.name.find("__PAGEZERO") != std::string::npos) continue;
        if (s.filesize > 0) {
            void *dst = reinterpret_cast<void *>(s.vmaddr + slide);
            if (!pread_all(fd, dst, static_cast<size_t>(s.filesize), static_cast<off_t>(s.fileoff))) {
                munmap(base, span);
                err_out = "Failed reading Mach-O segment " + s.name;
                return false;
            }
        }
    }

    *out_base = base;
    *out_span = span;
    *out_slide = slide;
    return true;
}

bool MachOUnicornEngine::apply_rebase_1to1(int fd, intptr_t slide, const std::vector<MachOSegment> &segments) {
    struct mach_header_64 mh{};
    if (!pread_all(fd, &mh, sizeof(mh), 0)) return false;
    uint32_t offset = sizeof(struct mach_header_64);
    uint32_t rebase_off = 0, rebase_size = 0;

    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        struct load_command lc{};
        if (!pread_all(fd, &lc, sizeof(lc), offset)) break;
        if (lc.cmd == LC_DYLD_INFO_ONLY || lc.cmd == LC_DYLD_INFO) {
            struct dyld_info_command dic{};
            if (pread_all(fd, &dic, sizeof(dic), offset)) {
                rebase_off = dic.rebase_off;
                rebase_size = dic.rebase_size;
            }
            break;
        }
        offset += lc.cmdsize;
    }
    if (rebase_off == 0 || rebase_size == 0) return true;

    std::vector<uint8_t> data(rebase_size);
    if (!pread_all(fd, data.data(), rebase_size, rebase_off)) return false;
    const uint8_t *p = data.data();
    const uint8_t *end = p + rebase_size;
    uint8_t seg_index = 0;
    uint64_t seg_offset = 0;

    auto read_uleb = [&]() -> uint64_t {
        uint64_t val = 0; unsigned shift = 0;
        while (p < end) {
            uint8_t b = *p++;
            if (shift < 64) val |= static_cast<uint64_t>(b & 0x7f) << shift;
            if (!(b & 0x80)) break;
            shift += 7;
        }
        return val;
    };
    auto do_rebase = [&]() {
        if (seg_index < segments.size()) {
            auto *slot = reinterpret_cast<uint64_t *>(segments[seg_index].vmaddr + seg_offset + slide);
            *slot += slide;
        }
    };

    while (p < end) {
        uint8_t byte = *p++;
        uint8_t opcode = byte & 0xF0;
        uint8_t imm = byte & 0x0F;
        switch (opcode) {
            case 0x00: return true;
            case 0x10: break;
            case 0x20: seg_index = imm; seg_offset = read_uleb(); break;
            case 0x30: seg_offset += read_uleb(); break;
            case 0x40: seg_offset += static_cast<uint64_t>(imm) * 8; break;
            case 0x50: for (uint8_t j = 0; j < imm; ++j) { do_rebase(); seg_offset += 8; } break;
            case 0x60: { uint64_t n = read_uleb(); for (uint64_t j = 0; j < n; ++j) { do_rebase(); seg_offset += 8; } break; }
            case 0x70: do_rebase(); seg_offset += 8 + read_uleb(); break;
            case 0x80: { uint64_t n = read_uleb(), sk = read_uleb(); for (uint64_t j = 0; j < n; ++j) { do_rebase(); seg_offset += 8 + sk; } break; }
            default: break;
        }
    }
    return true;
}

bool MachOUnicornEngine::apply_bind_1to1(int fd, intptr_t slide, const std::vector<MachOSegment> &segments) {
    struct mach_header_64 mh{};
    if (!pread_all(fd, &mh, sizeof(mh), 0)) return false;
    uint32_t offset = sizeof(struct mach_header_64);
    uint32_t bind_off = 0, bind_size = 0, lazy_off = 0, lazy_size = 0;

    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        struct load_command lc{};
        if (!pread_all(fd, &lc, sizeof(lc), offset)) break;
        if (lc.cmd == LC_DYLD_INFO_ONLY || lc.cmd == LC_DYLD_INFO) {
            struct dyld_info_command dic{};
            if (pread_all(fd, &dic, sizeof(dic), offset)) {
                bind_off = dic.bind_off; bind_size = dic.bind_size;
                lazy_off = dic.lazy_bind_off; lazy_size = dic.lazy_bind_size;
            }
            break;
        }
        offset += lc.cmdsize;
    }

    auto run_table = [&](uint32_t boff, uint32_t bsize, bool is_lazy) {
        if (boff == 0 || bsize == 0) return;
        std::vector<uint8_t> data(bsize);
        if (!pread_all(fd, data.data(), bsize, boff)) return;
        const uint8_t *p = data.data();
        const uint8_t *end = p + bsize;
        uint8_t seg_index = 0;
        uint64_t seg_offset = 0;
        int64_t addend = 0;
        std::string sym_name;

        auto read_uleb = [&]() -> uint64_t {
            uint64_t val = 0; unsigned shift = 0;
            while (p < end) {
                uint8_t b = *p++;
                if (shift < 64) val |= static_cast<uint64_t>(b & 0x7f) << shift;
                if (!(b & 0x80)) break;
                shift += 7;
            }
            return val;
        };
        auto read_sleb = [&]() -> int64_t {
            int64_t val = 0; unsigned shift = 0; uint8_t b = 0;
            do {
                if (p >= end) break;
                b = *p++;
                if (shift < 64) val |= static_cast<int64_t>(b & 0x7f) << shift;
                shift += 7;
            } while (b & 0x80);
            if (shift < 64 && (b & 0x40)) val |= -(1LL << shift);
            return val;
        };
        auto do_bind = [&]() {
            if (seg_index >= segments.size()) return;
            auto *slot = reinterpret_cast<uint64_t *>(segments[seg_index].vmaddr + seg_offset + slide);
            uint64_t target = resolve_symbol_1to1(sym_name.c_str());
            *slot = target ? (target + addend) : 0;
        };

        while (p < end) {
            uint8_t byte = *p++;
            uint8_t opcode = byte & 0xF0;
            uint8_t imm = byte & 0x0F;
            switch (opcode) {
                case 0x00: if (is_lazy) break; return;
                case 0x10: break;
                case 0x20: read_uleb(); break;
                case 0x30: break;
                case 0x40:
                    sym_name.clear();
                    while (p < end && *p) sym_name += static_cast<char>(*p++);
                    if (p < end) ++p;
                    break;
                case 0x50: break;
                case 0x60: addend = read_sleb(); break;
                case 0x70: seg_index = imm; seg_offset = read_uleb(); break;
                case 0x80: seg_offset += read_uleb(); break;
                case 0x90: do_bind(); seg_offset += 8; break;
                case 0xA0: do_bind(); seg_offset += 8 + read_uleb(); break;
                case 0xB0: do_bind(); seg_offset += 8 + static_cast<uint64_t>(imm) * 8; break;
                case 0xC0: { uint64_t n = read_uleb(), sk = read_uleb(); for (uint64_t j = 0; j < n; ++j) { do_bind(); seg_offset += 8 + sk; } break; }
                default: break;
            }
        }
    };

    run_table(bind_off, bind_size, false);
    run_table(lazy_off, lazy_size, true);
    return true;
}

bool MachOUnicornEngine::apply_chained_fixups_1to1(int fd, intptr_t slide, const std::vector<MachOSegment> &segments) {
    struct mach_header_64 mh{};
    if (!pread_all(fd, &mh, sizeof(mh), 0)) return false;
    uint32_t offset = sizeof(struct mach_header_64);
    uint32_t fixup_off = 0, fixup_size = 0;

    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        struct load_command lc{};
        if (!pread_all(fd, &lc, sizeof(lc), offset)) break;
        if (lc.cmd == LC_DYLD_CHAINED_FIXUPS) {
            struct linkedit_data_command ldc{};
            if (pread_all(fd, &ldc, sizeof(ldc), offset)) {
                fixup_off = ldc.dataoff;
                fixup_size = ldc.datasize;
            }
            break;
        }
        offset += lc.cmdsize;
    }
    if (fixup_off == 0 || fixup_size == 0) return true;

    std::vector<uint8_t> fixup_data(fixup_size);
    if (!pread_all(fd, fixup_data.data(), fixup_size, fixup_off)) return false;

    auto *header = reinterpret_cast<struct dyld_chained_fixups_header *>(fixup_data.data());
    const char *syms = reinterpret_cast<const char *>(fixup_data.data() + header->symbols_offset);
    auto *starts = reinterpret_cast<struct dyld_chained_starts_in_image *>(fixup_data.data() + header->starts_offset);

    uint64_t min_addr = 0;
    for (const auto &seg : segments) {
        if (seg.vmsize > 0 && seg.name.find("__PAGEZERO") == std::string::npos) {
            min_addr = seg.vmaddr;
            break;
        }
    }

    auto read_import = [&](uint32_t ordinal, const char **out_name, int64_t *out_addend) -> bool {
        *out_name = nullptr;
        *out_addend = 0;
        const uint8_t *imp_base = fixup_data.data() + header->imports_offset;
        if (header->imports_format == DYLD_CHAINED_IMPORT) {
            auto *arr = reinterpret_cast<const struct dyld_chained_import *>(imp_base);
            *out_name = syms + arr[ordinal].name_offset;
            return true;
        }
        if (header->imports_format == DYLD_CHAINED_IMPORT_ADDEND) {
            auto *arr = reinterpret_cast<const struct dyld_chained_import_addend *>(imp_base);
            *out_name = syms + arr[ordinal].name_offset;
            *out_addend = arr[ordinal].addend;
            return true;
        }
        if (header->imports_format == DYLD_CHAINED_IMPORT_ADDEND64) {
            auto *arr = reinterpret_cast<const struct dyld_chained_import_addend64 *>(imp_base);
            *out_name = syms + arr[ordinal].name_offset;
            *out_addend = static_cast<int64_t>(arr[ordinal].addend);
            return true;
        }
        return false;
    };

    for (uint32_t si = 0; si < starts->seg_count && si < segments.size(); ++si) {
        if (starts->seg_info_offset[si] == 0) continue;
        if (segments[si].vmsize == 0 || segments[si].name.find("__PAGEZERO") != std::string::npos) continue;

        auto *seg_starts = reinterpret_cast<struct dyld_chained_starts_in_segment *>(
            reinterpret_cast<uint8_t *>(starts) + starts->seg_info_offset[si]);
        uint16_t ptr_fmt = seg_starts->pointer_format;
        uint32_t page_size = seg_starts->page_size;

        for (uint16_t page = 0; page < seg_starts->page_count; ++page) {
            uint16_t page_start = seg_starts->page_start[page];
            if (page_start == 0xFFFF) continue;

            uint64_t page_addr = segments[si].vmaddr + static_cast<uint64_t>(page) * page_size + slide;
            auto *slot = reinterpret_cast<uint64_t *>(page_addr + page_start);

            while (true) {
                uint64_t raw = *slot;
                if (ptr_fmt == DYLD_CHAINED_PTR_64_OFFSET || ptr_fmt == DYLD_CHAINED_PTR_64) {
                    uint64_t is_bind = (raw >> 63) & 1ULL;
                    uint64_t next = (raw >> 51) & 0xFFFULL;
                    if (is_bind) {
                        uint32_t ordinal = static_cast<uint32_t>(raw & 0xFFFFFFULL);
                        int64_t inline_addend = static_cast<int64_t>((raw >> 24) & 0xFFULL); // unsigned 0..255
                        const char *sym_name = nullptr;
                        int64_t imp_addend = 0;
                        if (read_import(ordinal, &sym_name, &imp_addend) && sym_name) {
                            uint64_t target = resolve_symbol_1to1(sym_name);
                            *slot = target ? (target + static_cast<uint64_t>(imp_addend + inline_addend)) : 0;
                        } else {
                            *slot = 0;
                        }
                    } else {
                        uint64_t target = raw & 0xFFFFFFFFFULL;
                        uint64_t high8 = ((raw >> 36) & 0xFFULL) << 56;
                        uint64_t rebased = (ptr_fmt == DYLD_CHAINED_PTR_64_OFFSET)
                            ? (target + min_addr + slide)
                            : (target + slide);
                        *slot = rebased | high8;
                    }
                    if (next == 0) break;
                    slot = reinterpret_cast<uint64_t *>(reinterpret_cast<uint8_t *>(slot) + next * 4);
                } else {
                    break;
                }
            }
        }
    }
    return true;
}

void MachOUnicornEngine::resolve_ak_adi_proxy_methods() {
    addrs_ = AKADIProxyAddresses{};
    const uint64_t base_u = reinterpret_cast<uint64_t>(akd_mem_);
    const auto *mh = static_cast<const struct mach_header_64 *>(akd_mem_);

    if (mh && mh->magic == MH_MAGIC_64) {
        uint64_t classlist_addr = 0, classlist_size = 0;
        const uint8_t *cmd_ptr = reinterpret_cast<const uint8_t *>(mh) + sizeof(struct mach_header_64);
        for (uint32_t i = 0; i < mh->ncmds; ++i) {
            const auto *lc = reinterpret_cast<const struct load_command *>(cmd_ptr);
            if (lc->cmd == LC_SEGMENT_64) {
                const auto *seg = reinterpret_cast<const struct segment_command_64 *>(cmd_ptr);
                const auto *sects = reinterpret_cast<const struct section_64 *>(cmd_ptr + sizeof(struct segment_command_64));
                for (uint32_t s = 0; s < seg->nsects; ++s) {
                    if (std::strncmp(sects[s].sectname, "__objc_classlist", 16) == 0) {
                        classlist_addr = sects[s].addr + akd_slide_;
                        classlist_size = sects[s].size;
                        break;
                    }
                }
            }
            if (classlist_addr) break;
            cmd_ptr += lc->cmdsize;
        }

        if (classlist_addr && classlist_size >= 8) {
            const auto *classes = reinterpret_cast<const uint64_t *>(classlist_addr);
            const size_t nclasses = static_cast<size_t>(classlist_size / 8);
            for (size_t c = 0; c < nclasses; ++c) {
                uint64_t cls = classes[c];
                if (!cls) continue;
                uint64_t ro = read_u64_addr(cls + 32) & ~7ULL;
                if (!ro) continue;
                uint64_t cname_ptr = read_u64_addr(ro + 24);
                if (!cname_ptr) continue;
                if (std::strcmp(reinterpret_cast<const char *>(cname_ptr), "AKADIProxy") != 0) continue;

                uint64_t metaclass = read_u64_addr(cls);
                if (!metaclass) break;
                uint64_t meta_ro = read_u64_addr(metaclass + 32) & ~7ULL;
                if (!meta_ro) break;
                uint64_t mlist = read_u64_addr(meta_ro + 32);
                if (!mlist) break;

                uint32_t entsize_flags = read_u32_addr(mlist);
                uint32_t mcount = read_u32_addr(mlist + 4);
                bool is_relative = (entsize_flags & 0x80000000U) != 0;
                uint64_t cur = mlist + 8;

                for (uint32_t m = 0; m < mcount; ++m) {
                    uint64_t sel_ptr = 0, imp = 0;
                    if (is_relative) {
                        int32_t name_rel = static_cast<int32_t>(read_u32_addr(cur));
                        int32_t imp_rel = static_cast<int32_t>(read_u32_addr(cur + 8));
                        uint64_t sel_ref = static_cast<uint64_t>(static_cast<int64_t>(cur) + name_rel);
                        sel_ptr = read_u64_addr(sel_ref);
                        imp = static_cast<uint64_t>(static_cast<int64_t>(cur + 8) + imp_rel);
                        cur += 12;
                    } else {
                        sel_ptr = read_u64_addr(cur);
                        imp = read_u64_addr(cur + 16);
                        cur += 24;
                    }
                    if (!sel_ptr || !imp) continue;
                    const char *sel = reinterpret_cast<const char *>(sel_ptr);

                    uint64_t target = imp;
                    for (int step = 0; step < 16; ++step) {
                        uint64_t ins_addr = imp + static_cast<uint64_t>(step * 4);
                        uint32_t ins = read_u32_addr(ins_addr);
                        if ((ins & 0xFC000000U) == 0x14000000U) {
                            int32_t imm26 = static_cast<int32_t>(ins & 0x03FFFFFFU);
                            if (imm26 & (1 << 25)) imm26 -= (1 << 26);
                            target = static_cast<uint64_t>(static_cast<int64_t>(ins_addr) + static_cast<int64_t>(imm26) * 4);
                            break;
                        }
                    }

                    if (std::strcmp(sel, "getIDMSRoutingInfo:forDSID:") == 0) addrs_.getRoutingInfo = target;
                    else if (std::strcmp(sel, "setIDMSRoutingInfo:forDSID:") == 0) addrs_.setRoutingInfo = target;
                    else if (std::strncmp(sel, "requestOTPForDSID:", 18) == 0) addrs_.requestOTP = target;
                    else if (std::strcmp(sel, "dispose:") == 0) addrs_.dispose = target;
                    else if (std::strcmp(sel, "isMachineProvisioned:") == 0) addrs_.isMachineProvisioned = target;
                    else if (std::strncmp(sel, "startProvisioningWithDSID:", 26) == 0) addrs_.startProvisioning = target;
                    else if (std::strncmp(sel, "endProvisioningWithSession:", 27) == 0) addrs_.endProvisioning = target;
                    else if (std::strcmp(sel, "destroyProvisioningSession:") == 0) addrs_.destroySession = target;
                    else if (std::strncmp(sel, "synchronizeWithDSID:", 20) == 0) addrs_.synchronize = target;
                    else if (std::strcmp(sel, "eraseProvisioningForDSID:") == 0) addrs_.eraseProvisioning = target;
                }
                break;
            }
        }
    }

    if (!addrs_.getRoutingInfo)       addrs_.getRoutingInfo = base_u + kFallbackGetRoutingInfo;
    if (!addrs_.setRoutingInfo)       addrs_.setRoutingInfo = base_u + kFallbackSetRoutingInfo;
    if (!addrs_.requestOTP)           addrs_.requestOTP = base_u + kFallbackRequestOTP;
    if (!addrs_.dispose)              addrs_.dispose = base_u + kFallbackDispose;
    if (!addrs_.isMachineProvisioned) addrs_.isMachineProvisioned = base_u + kFallbackIsProvisioned;
    if (!addrs_.startProvisioning)    addrs_.startProvisioning = base_u + kFallbackStartProvisioning;
    if (!addrs_.endProvisioning)      addrs_.endProvisioning = base_u + kFallbackEndProvisioning;
    if (!addrs_.destroySession)       addrs_.destroySession = base_u + kFallbackDestroySession;
    if (!addrs_.synchronize)          addrs_.synchronize = base_u + kFallbackSynchronize;
    if (!addrs_.eraseProvisioning)    addrs_.eraseProvisioning = base_u + kFallbackEraseProvisioning;
}

bool MachOUnicornEngine::load_adid(const std::string &adid_path, std::string &err_out) {
    if (!ensure_vm_initialized(err_out)) return false;

    int fd = ::open(adid_path.c_str(), O_RDONLY);
    if (fd < 0) {
        err_out = "Cannot open adid binary at " + adid_path;
        return false;
    }

    preload_macho_dependencies(fd);
    std::vector<MachOSegment> segments;
    if (!map_macho_rw_1to1(fd, &adid_mem_, &adid_span_, &adid_slide_, segments, err_out)) {
        ::close(fd);
        return false;
    }

    apply_rebase_1to1(fd, adid_slide_, segments);
    apply_bind_1to1(fd, adid_slide_, segments);
    uint64_t entry_off = find_lc_main_entry_offset(fd);
    ::close(fd);

    map_host_range_in_vm(adid_mem_, adid_span_, UC_PROT_ALL);
    map_host_range_in_vm(thunk_mem_, kThunkSize, UC_PROT_ALL);

    size_t text_sz = 0x198000;
    for (const auto &seg : segments) {
        if (seg.name == "__TEXT") {
            text_sz = std::min<size_t>(static_cast<size_t>(seg.vmsize), adid_span_);
            break;
        }
    }

    // Patch FairPlayIOKit storage crypto wrappers (encrypt & decrypt) with pure-software AES-128-CBC SVC hooks
    // so non-jailbroken sideload apps require ZERO FairPlayIOKitUserClient private entitlements and ZERO JIT.
    uint64_t fp_enc_addr = 0, fp_dec_addr = 0;
    scan_fairplay_storage_wrappers(adid_mem_, text_sz, &fp_enc_addr, &fp_dec_addr);
    if (!fp_enc_addr) fp_enc_addr = reinterpret_cast<uint64_t>(adid_mem_) + kAdidFpEncryptFallbackOffset;
    if (!fp_dec_addr) fp_dec_addr = reinterpret_cast<uint64_t>(adid_mem_) + kAdidFpDecryptFallbackOffset;
    {
        uint32_t ret_instr = 0xD65F03C0U;
        uint32_t svc_enc = 0xD4000001U | (static_cast<uint32_t>(kSvcFairPlayEncrypt) << 5);
        uint32_t svc_dec = 0xD4000001U | (static_cast<uint32_t>(kSvcFairPlayDecrypt) << 5);
        std::memcpy(reinterpret_cast<void *>(fp_enc_addr), &svc_enc, 4);
        std::memcpy(reinterpret_cast<void *>(fp_enc_addr + 4), &ret_instr, 4);
        std::memcpy(reinterpret_cast<void *>(fp_dec_addr), &svc_dec, 4);
        std::memcpy(reinterpret_cast<void *>(fp_dec_addr + 4), &ret_instr, 4);
    }

    uintptr_t scanned = scan_mig_demux_in_buf(adid_mem_, text_sz);
    mig_demux_addr_ = scanned
        ? static_cast<uint64_t>(scanned)
        : (reinterpret_cast<uint64_t>(adid_mem_) + kAdidMigDemuxFallbackOffset);
    adid_main_addr_ = reinterpret_cast<uint64_t>(adid_mem_) + (entry_off ? entry_off : kAdidMainFallbackOffset);

    log_msg("[AnisetteToolkit] adid mapped 1:1 at %p (entry=0x%llx, mig_demux=0x%llx, fp_enc=0x%llx, fp_dec=0x%llx)\n",
            adid_mem_,
            static_cast<unsigned long long>(adid_main_addr_),
            static_cast<unsigned long long>(mig_demux_addr_),
            static_cast<unsigned long long>(fp_enc_addr),
            static_cast<unsigned long long>(fp_dec_addr));
    return true;
}

bool MachOUnicornEngine::run_adid_main(std::string &err_out) {
    if (!uc_ || adid_main_addr_ == 0) {
        err_out = "adid not loaded";
        return false;
    }
    static char arg0[] = "adid";
    char *fake_argv[2] = {arg0, nullptr};
    map_host_range_in_vm(arg0, sizeof(arg0), UC_PROT_ALL);
    map_host_range_in_vm(fake_argv, sizeof(fake_argv), UC_PROT_ALL);

    uint64_t args[2] = {1ULL, reinterpret_cast<uint64_t>(fake_argv)};
    execute_top_level(adid_main_addr_, args, 2);
    initialized_ = true;
    log_msg("[AnisetteToolkit] adid_main initialized cleanly on Unicorn ARM64 TCI\n");
    return true;
}

bool MachOUnicornEngine::load_akd(const std::string &akd_path, std::string &err_out) {
    if (!ensure_vm_initialized(err_out)) return false;

    int fd = ::open(akd_path.c_str(), O_RDONLY);
    if (fd < 0) {
        err_out = "Cannot open akd binary at " + akd_path;
        return false;
    }

    preload_macho_dependencies(fd);
    std::vector<MachOSegment> segments;
    if (!map_macho_rw_1to1(fd, &akd_mem_, &akd_span_, &akd_slide_, segments, err_out)) {
        ::close(fd);
        return false;
    }

    apply_chained_fixups_1to1(fd, akd_slide_, segments);
    ::close(fd);

    map_host_range_in_vm(akd_mem_, akd_span_, UC_PROT_ALL);
    map_host_range_in_vm(thunk_mem_, kThunkSize, UC_PROT_ALL);
    resolve_ak_adi_proxy_methods();

    log_msg("[AnisetteToolkit] akd mapped 1:1 at %p (requestOTP=0x%llx)\n",
            akd_mem_, static_cast<unsigned long long>(addrs_.requestOTP));
    return true;
}

uint64_t MachOUnicornEngine::execute_top_level(uint64_t fn_addr, const uint64_t *args, int nargs) {
    if (!uc_ || fn_addr == 0) return static_cast<uint64_t>(-1);

    call_stack_.clear();

#if defined(__aarch64__)
    uint64_t tpidrro = 0, tpidr = 0;
    __asm__ volatile("mrs %0, tpidrro_el0" : "=r"(tpidrro));
    __asm__ volatile("mrs %0, tpidr_el0"   : "=r"(tpidr));
    uc_reg_write(uc_, UC_ARM64_REG_TPIDRRO_EL0, &tpidrro);
    uc_reg_write(uc_, UC_ARM64_REG_TPIDR_EL0, &tpidr);
#endif

    uint64_t sp = sp_top_ & ~0xFULL;
    uc_reg_write(uc_, UC_ARM64_REG_SP, &sp);

    for (int i = 0; i < 8; ++i) {
        uint64_t val = (args && i < nargs) ? args[i] : 0;
        uc_reg_write(uc_, kXRegIds[i], &val);
    }

    uint64_t lr = magic_ret_addr_;
    uc_reg_write(uc_, UC_ARM64_REG_X30, &lr);

    uc_err err = uc_emu_start(uc_, fn_addr, magic_ret_addr_, 0, 0);
    if (err != UC_ERR_OK) {
        uint64_t pc = 0;
        uc_reg_read(uc_, UC_ARM64_REG_PC, &pc);
        log_msg("[AnisetteToolkit] uc_emu_start error: %s at PC=0x%llx\n",
                uc_strerror(err), static_cast<unsigned long long>(pc));
    }

    uint64_t ret = 0;
    uc_reg_read(uc_, UC_ARM64_REG_X0, &ret);
    return ret;
}

uint64_t MachOUnicornEngine::call_akd(uint64_t fn_addr, const uint64_t *args, int nargs) {
    return execute_top_level(fn_addr, args, nargs);
}

} // namespace atk
