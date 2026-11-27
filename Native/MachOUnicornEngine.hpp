#ifndef ATK_MACHO_UNICORN_ENGINE_HPP
#define ATK_MACHO_UNICORN_ENGINE_HPP

#include <cstddef>
#include <cstdint>
#include <functional>
#include <mach/mach.h>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <unicorn/unicorn.h>

namespace atk {

struct MachOSegment {
    std::string name;
    uint64_t vmaddr = 0;
    uint64_t vmsize = 0;
    uint64_t fileoff = 0;
    uint64_t filesize = 0;
    int32_t maxprot = 0;
    int32_t initprot = 0;
};

struct AKADIProxyAddresses {
    uint64_t getRoutingInfo = 0;
    uint64_t setRoutingInfo = 0;
    uint64_t requestOTP = 0;
    uint64_t dispose = 0;
    uint64_t isMachineProvisioned = 0;
    uint64_t startProvisioning = 0;
    uint64_t endProvisioning = 0;
    uint64_t destroySession = 0;
    uint64_t synchronize = 0;
    uint64_t eraseProvisioning = 0;
};

struct SvcHookEntry {
    uint16_t svc_id = 0;
    std::string symbol_name;
    void *host_fn = nullptr;
    bool is_custom_hook = false;
};

class MachOUnicornEngine {
public:
    MachOUnicornEngine();
    ~MachOUnicornEngine();

    MachOUnicornEngine(const MachOUnicornEngine &) = delete;
    MachOUnicornEngine &operator=(const MachOUnicornEngine &) = delete;

    bool load_adid(const std::string &adid_path, std::string &err_out);
    bool run_adid_main(std::string &err_out);
    bool load_akd(const std::string &akd_path, std::string &err_out);

    uint64_t call_akd(uint64_t fn_addr, const uint64_t *args, int nargs);

    const AKADIProxyAddresses &addresses() const { return addrs_; }
    bool is_ready() const { return uc_ != nullptr && initialized_; }

private:
    static constexpr size_t kStackSize = 0x400000;    // 4 MB VM stack
    static constexpr size_t kThunkSize = 0x10000;     // 64 KB SVC thunk table
    static constexpr size_t kMagicRetSize = 0x4000;   // 16 KB return landing page
    static constexpr uint16_t kSvcBase = 0xAD10;
    static constexpr uint16_t kSvcFairPlayEncrypt = 0xADFD;
    static constexpr uint16_t kSvcFairPlayDecrypt = 0xADFE;
    static constexpr uint16_t kSvcFrameReturn = 0xADFF;

    static constexpr uint64_t kFakeXpcListener = 0xAD1D0001ULL;
    static constexpr uint64_t kFakeXpcPeer     = 0xAD1D0002ULL;
    static constexpr uint64_t kFakeXpcClient   = 0xAD1D0003ULL;

    struct SavedRegs {
        uint64_t x[31]{};
        uint64_t sp = 0;
        uint64_t pc = 0;
        uint64_t nzcv = 0;
        uint8_t q[32][16]{};
    };

    struct GuestCallFrame {
        SavedRegs saved;
        std::function<void(uint64_t ret_x0, SavedRegs &saved)> on_done;
    };

    bool ensure_vm_initialized(std::string &err_out);
    bool map_host_range_in_vm(void *ptr, size_t size, uint32_t perms);

    bool map_macho_rw_1to1(
        int fd,
        void **out_base,
        size_t *out_span,
        intptr_t *out_slide,
        std::vector<MachOSegment> &segments,
        std::string &err_out
    );
    bool apply_rebase_1to1(int fd, intptr_t slide, const std::vector<MachOSegment> &segments);
    bool apply_bind_1to1(int fd, intptr_t slide, const std::vector<MachOSegment> &segments);
    bool apply_chained_fixups_1to1(int fd, intptr_t slide, const std::vector<MachOSegment> &segments);
    void resolve_ak_adi_proxy_methods();

    uint64_t create_svc_thunk(uint16_t svc_id);
    void setup_hook_thunks();
    uint64_t resolve_symbol_1to1(const char *symbol_name);
    static bool is_executable_host_symbol(void *addr);

    uint64_t execute_top_level(uint64_t fn_addr, const uint64_t *args, int nargs);
    void push_guest_call(
        uint64_t target_pc,
        uint64_t a0,
        uint64_t a1,
        std::function<void(uint64_t ret_x0, SavedRegs &saved)> on_done
    );
    uint64_t clone_guest_block(uint64_t block_ptr);

    static void on_interrupt(uc_engine *uc, uint32_t intno, void *user_data);
    void handle_svc(uint16_t svc_imm);
    static bool on_mem_unmapped(
        uc_engine *uc,
        uc_mem_type type,
        uint64_t address,
        int size,
        int64_t value,
        void *user_data
    );

    uc_engine *uc_ = nullptr;
    uc_hook intr_hook_ = 0;
    uc_hook mem_hook_ = 0;
    bool initialized_ = false;

    void *stack_mem_ = nullptr;
    uint64_t sp_top_ = 0;
    std::unordered_set<uint64_t> mapped_pages_;

    void *adid_mem_ = nullptr;
    size_t adid_span_ = 0;
    intptr_t adid_slide_ = 0;

    void *akd_mem_ = nullptr;
    size_t akd_span_ = 0;
    intptr_t akd_slide_ = 0;

    void *thunk_mem_ = nullptr;
    uint64_t thunk_cursor_ = 0;
    uint64_t frame_ret_thunk_addr_ = 0;
    void *magic_ret_mem_ = nullptr;
    uint64_t magic_ret_addr_ = 0;

    uint64_t mig_demux_addr_ = 0;
    uint64_t adid_main_addr_ = 0;
    AKADIProxyAddresses addrs_{};

    uint16_t next_svc_id_ = kSvcBase;
    std::unordered_map<uint16_t, SvcHookEntry> svc_dispatch_;
    std::unordered_map<std::string, uint64_t> symbol_thunks_;

    std::vector<GuestCallFrame> call_stack_;
    std::unordered_set<uint64_t> executed_once_;
    std::unordered_map<vm_address_t, vm_size_t> pending_ool_copies_;

    std::vector<std::unique_ptr<std::vector<uint8_t>>> cloned_blocks_;
    uint64_t xpc_listener_block_ = 0;
    uint64_t xpc_peer_block_ = 0;
    bool xpc_peer_initialized_ = false;
    bool in_sync_xpc_call_ = false;
    void *captured_xpc_reply_ = nullptr;
};

} // namespace atk

#endif /* ATK_MACHO_UNICORN_ENGINE_HPP */
