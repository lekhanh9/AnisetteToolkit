#include "include/CAnisetteCore.h"
#include "ADISandboxHooks.hpp"
#include "MachOUnicornEngine.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <vector>
#include <zlib.h>

namespace {

struct CoreState {
    std::mutex mutex;
    std::unique_ptr<atk::MachOUnicornEngine> vm;
};

CoreState &core() {
    static CoreState instance;
    return instance;
}

void set_err(char **out_err, const std::string &msg) {
    if (out_err) *out_err = strdup(msg.c_str());
}

bool alloc_buf(atk_buffer_t *out, const void *src, size_t len) {
    if (!out) return true;
    out->data = nullptr;
    out->length = 0;
    if (len == 0 || !src) return true;
    auto *mem = static_cast<uint8_t *>(std::malloc(len));
    if (!mem) return false;
    std::memcpy(mem, src, len);
    out->data = mem;
    out->length = len;
    return true;
}

void dispose_locked(atk::MachOUnicornEngine &vm, void *ptr) {
    if (!ptr) return;
    uint64_t fn = vm.addresses().dispose;
    if (fn != 0) {
        uint64_t args[1] = {reinterpret_cast<uint64_t>(ptr)};
        (void)vm.call_akd(fn, args, 1);
    }
}

uint16_t read_u16_le(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t read_u32_le(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

} // namespace

extern "C" {

void atk_free_buffer(atk_buffer_t *buf) {
    if (!buf) return;
    if (buf->data) {
        std::free(buf->data);
        buf->data = nullptr;
    }
    buf->length = 0;
}

void atk_free_string(char *str) {
    if (str) std::free(str);
}

void atk_set_logging(int enabled) {
    atk::set_logging(enabled != 0);
}

int32_t atk_init(
    const char *adid_path,
    const char *akd_path,
    const char *storage_dir,
    const char *custom_udid,
    char **out_error
) {
    if (out_error) *out_error = nullptr;
    if (!adid_path || !akd_path || !storage_dir) {
        set_err(out_error, "adid_path, akd_path, and storage_dir are required");
        return ATK_ERR_INVALID_ARG;
    }

    auto &st = core();
    std::lock_guard<std::mutex> guard(st.mutex);

    ::mkdir(storage_dir, 0755);
    char *real = ::realpath(storage_dir, nullptr);
    atk::g_storage_dir = real ? std::string(real) : std::string(storage_dir);
    if (real) std::free(real);
    atk::g_custom_udid = custom_udid ? std::string(custom_udid) : std::string();

    auto vm = std::make_unique<atk::MachOUnicornEngine>();
    std::string err;
    if (!vm->load_adid(adid_path, err)) {
        set_err(out_error, err);
        return ATK_ERR_INIT_FAILED;
    }
    if (!vm->run_adid_main(err)) {
        set_err(out_error, err);
        return ATK_ERR_INIT_FAILED;
    }
    if (!vm->load_akd(akd_path, err)) {
        set_err(out_error, err);
        return ATK_ERR_INIT_FAILED;
    }

    st.vm = std::move(vm);
    return ATK_OK;
}

int32_t atk_is_ready(void) {
    auto &st = core();
    std::lock_guard<std::mutex> guard(st.mutex);
    return (st.vm && st.vm->is_ready()) ? 1 : 0;
}

int32_t atk_is_machine_provisioned(uint64_t dsid) {
    auto &st = core();
    std::lock_guard<std::mutex> guard(st.mutex);
    if (!st.vm || !st.vm->is_ready()) return ATK_ERR_NOT_INITIALIZED;
    uint64_t args[1] = {dsid};
    return static_cast<int32_t>(st.vm->call_akd(st.vm->addresses().isMachineProvisioned, args, 1));
}

int32_t atk_get_routing_info(uint64_t dsid, uint64_t *out_routing_info) {
    if (!out_routing_info) return ATK_ERR_INVALID_ARG;
    *out_routing_info = 0;
    auto &st = core();
    std::lock_guard<std::mutex> guard(st.mutex);
    if (!st.vm || !st.vm->is_ready()) return ATK_ERR_NOT_INITIALIZED;
    uint64_t rinfo = 0;
    uint64_t args[2] = {dsid, reinterpret_cast<uint64_t>(&rinfo)};
    int32_t rc = static_cast<int32_t>(st.vm->call_akd(st.vm->addresses().getRoutingInfo, args, 2));
    *out_routing_info = rinfo;
    return rc;
}

int32_t atk_set_routing_info(uint64_t dsid, uint64_t routing_info) {
    auto &st = core();
    std::lock_guard<std::mutex> guard(st.mutex);
    if (!st.vm || !st.vm->is_ready()) return ATK_ERR_NOT_INITIALIZED;
    uint64_t args[2] = {dsid, routing_info};
    return static_cast<int32_t>(st.vm->call_akd(st.vm->addresses().setRoutingInfo, args, 2));
}

int32_t atk_request_otp(
    uint64_t dsid,
    atk_buffer_t *out_mid,
    atk_buffer_t *out_otp,
    char **out_error
) {
    if (out_mid) { out_mid->data = nullptr; out_mid->length = 0; }
    if (out_otp) { out_otp->data = nullptr; out_otp->length = 0; }
    if (out_error) *out_error = nullptr;
    if (!out_mid || !out_otp) {
        set_err(out_error, "Invalid output buffer pointers");
        return ATK_ERR_INVALID_ARG;
    }

    auto &st = core();
    std::lock_guard<std::mutex> guard(st.mutex);
    if (!st.vm || !st.vm->is_ready()) {
        set_err(out_error, "AnisetteToolkit core is not initialized");
        return ATK_ERR_NOT_INITIALIZED;
    }

    uint8_t *mid_ptr = nullptr;
    uint32_t mid_sz = 0;
    uint8_t *otp_ptr = nullptr;
    uint32_t otp_sz = 0;

    uint64_t args[5] = {
        dsid,
        reinterpret_cast<uint64_t>(&mid_ptr),
        reinterpret_cast<uint64_t>(&mid_sz),
        reinterpret_cast<uint64_t>(&otp_ptr),
        reinterpret_cast<uint64_t>(&otp_sz)
    };
    int32_t rc = static_cast<int32_t>(st.vm->call_akd(st.vm->addresses().requestOTP, args, 5));
    if (rc != 0) {
        set_err(out_error, "CoreADI requestOTP returned " + std::to_string(rc));
        return rc;
    }

    bool ok = alloc_buf(out_mid, mid_ptr, mid_sz) && alloc_buf(out_otp, otp_ptr, otp_sz);
    dispose_locked(*st.vm, mid_ptr);
    dispose_locked(*st.vm, otp_ptr);
    if (!ok) {
        atk_free_buffer(out_mid);
        atk_free_buffer(out_otp);
        set_err(out_error, "Out of memory");
        return ATK_ERR_IO;
    }
    return ATK_OK;
}

int32_t atk_start_provisioning(
    uint64_t dsid,
    const uint8_t *spim,
    size_t spim_len,
    atk_buffer_t *out_cpim,
    uint32_t *out_session,
    char **out_error
) {
    if (out_cpim) { out_cpim->data = nullptr; out_cpim->length = 0; }
    if (out_session) *out_session = 0;
    if (out_error) *out_error = nullptr;
    if (!spim || spim_len == 0 || !out_cpim || !out_session) {
        set_err(out_error, "Invalid startProvisioning arguments");
        return ATK_ERR_INVALID_ARG;
    }

    auto &st = core();
    std::lock_guard<std::mutex> guard(st.mutex);
    if (!st.vm || !st.vm->is_ready()) {
        set_err(out_error, "AnisetteToolkit core is not initialized");
        return ATK_ERR_NOT_INITIALIZED;
    }

    uint8_t *cpim_ptr = nullptr;
    uint32_t cpim_sz = 0;
    uint32_t session = 0;

    uint64_t args[6] = {
        dsid,
        reinterpret_cast<uint64_t>(spim),
        static_cast<uint64_t>(spim_len),
        reinterpret_cast<uint64_t>(&cpim_ptr),
        reinterpret_cast<uint64_t>(&cpim_sz),
        reinterpret_cast<uint64_t>(&session)
    };
    int32_t rc = static_cast<int32_t>(st.vm->call_akd(st.vm->addresses().startProvisioning, args, 6));
    if (rc != 0) {
        set_err(out_error, "CoreADI startProvisioning returned " + std::to_string(rc));
        return rc;
    }

    bool ok = alloc_buf(out_cpim, cpim_ptr, cpim_sz);
    dispose_locked(*st.vm, cpim_ptr);
    if (!ok) {
        set_err(out_error, "Out of memory");
        return ATK_ERR_IO;
    }
    *out_session = session;
    return ATK_OK;
}

int32_t atk_end_provisioning(
    uint32_t session,
    const uint8_t *ptm,
    size_t ptm_len,
    const uint8_t *tk,
    size_t tk_len,
    char **out_error
) {
    if (out_error) *out_error = nullptr;
    if (!ptm || ptm_len == 0 || !tk || tk_len == 0) {
        set_err(out_error, "Invalid endProvisioning arguments");
        return ATK_ERR_INVALID_ARG;
    }

    auto &st = core();
    std::lock_guard<std::mutex> guard(st.mutex);
    if (!st.vm || !st.vm->is_ready()) {
        set_err(out_error, "AnisetteToolkit core is not initialized");
        return ATK_ERR_NOT_INITIALIZED;
    }

    uint64_t args[5] = {
        static_cast<uint64_t>(session),
        reinterpret_cast<uint64_t>(ptm),
        static_cast<uint64_t>(ptm_len),
        reinterpret_cast<uint64_t>(tk),
        static_cast<uint64_t>(tk_len)
    };
    int32_t rc = static_cast<int32_t>(st.vm->call_akd(st.vm->addresses().endProvisioning, args, 5));
    if (rc != 0) {
        set_err(out_error, "CoreADI endProvisioning returned " + std::to_string(rc));
    }
    return rc;
}

int32_t atk_destroy_session(uint32_t session) {
    auto &st = core();
    std::lock_guard<std::mutex> guard(st.mutex);
    if (!st.vm || !st.vm->is_ready()) return ATK_ERR_NOT_INITIALIZED;
    uint64_t args[1] = {static_cast<uint64_t>(session)};
    return static_cast<int32_t>(st.vm->call_akd(st.vm->addresses().destroySession, args, 1));
}

int32_t atk_synchronize(
    uint64_t dsid,
    const uint8_t *sim,
    size_t sim_len,
    atk_buffer_t *out_mid,
    atk_buffer_t *out_srm,
    char **out_error
) {
    if (out_mid) { out_mid->data = nullptr; out_mid->length = 0; }
    if (out_srm) { out_srm->data = nullptr; out_srm->length = 0; }
    if (out_error) *out_error = nullptr;
    if (!sim || sim_len == 0 || !out_mid || !out_srm) {
        set_err(out_error, "Invalid synchronize arguments");
        return ATK_ERR_INVALID_ARG;
    }

    auto &st = core();
    std::lock_guard<std::mutex> guard(st.mutex);
    if (!st.vm || !st.vm->is_ready()) {
        set_err(out_error, "AnisetteToolkit core is not initialized");
        return ATK_ERR_NOT_INITIALIZED;
    }

    uint8_t *mid_ptr = nullptr, *srm_ptr = nullptr;
    uint32_t mid_sz = 0, srm_sz = 0;
    uint64_t args[7] = {
        dsid,
        reinterpret_cast<uint64_t>(sim),
        static_cast<uint64_t>(sim_len),
        reinterpret_cast<uint64_t>(&mid_ptr),
        reinterpret_cast<uint64_t>(&mid_sz),
        reinterpret_cast<uint64_t>(&srm_ptr),
        reinterpret_cast<uint64_t>(&srm_sz)
    };
    int32_t rc = static_cast<int32_t>(st.vm->call_akd(st.vm->addresses().synchronize, args, 7));
    if (rc != 0) {
        set_err(out_error, "CoreADI synchronize returned " + std::to_string(rc));
        return rc;
    }

    bool ok = alloc_buf(out_mid, mid_ptr, mid_sz) && alloc_buf(out_srm, srm_ptr, srm_sz);
    dispose_locked(*st.vm, mid_ptr);
    dispose_locked(*st.vm, srm_ptr);
    if (!ok) {
        atk_free_buffer(out_mid);
        atk_free_buffer(out_srm);
        set_err(out_error, "Out of memory");
        return ATK_ERR_IO;
    }
    return ATK_OK;
}

int32_t atk_erase_provisioning(uint64_t dsid) {
    auto &st = core();
    std::lock_guard<std::mutex> guard(st.mutex);
    if (!st.vm || !st.vm->is_ready()) return ATK_ERR_NOT_INITIALIZED;
    uint64_t args[1] = {dsid};
    return static_cast<int32_t>(st.vm->call_akd(st.vm->addresses().eraseProvisioning, args, 1));
}

int32_t atk_zip_extract_entry(
    const char *zip_path,
    const char *entry_name,
    const char *dest_path,
    char **out_error
) {
    if (out_error) *out_error = nullptr;
    if (!zip_path || !entry_name || !dest_path) {
        set_err(out_error, "Invalid argument");
        return ATK_ERR_INVALID_ARG;
    }

    std::ifstream ifs(zip_path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        set_err(out_error, std::string("Cannot open ZIP archive: ") + zip_path);
        return ATK_ERR_IO;
    }
    const uint64_t file_size = static_cast<uint64_t>(ifs.tellg());
    if (file_size < 22) {
        set_err(out_error, "File too small to be a ZIP archive");
        return ATK_ERR_IO;
    }

    const size_t tail_size = static_cast<size_t>(std::min<uint64_t>(file_size, 65557));
    std::vector<uint8_t> tail(tail_size);
    ifs.seekg(static_cast<std::streamoff>(file_size - tail_size), std::ios::beg);
    ifs.read(reinterpret_cast<char *>(tail.data()), static_cast<std::streamsize>(tail_size));

    int64_t eocd_idx = -1;
    for (int64_t i = static_cast<int64_t>(tail_size) - 22; i >= 0; --i) {
        if (tail[i] == 0x50 && tail[i + 1] == 0x4B && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
            eocd_idx = i;
            break;
        }
    }
    if (eocd_idx < 0) {
        set_err(out_error, "ZIP EOCD signature not found");
        return ATK_ERR_IO;
    }

    const uint16_t total_entries = read_u16_le(&tail[eocd_idx + 10]);
    const uint32_t cd_size = read_u32_le(&tail[eocd_idx + 12]);
    const uint32_t cd_offset = read_u32_le(&tail[eocd_idx + 16]);
    if (static_cast<uint64_t>(cd_offset) + cd_size > file_size) {
        set_err(out_error, "Corrupt ZIP central directory");
        return ATK_ERR_IO;
    }

    std::vector<uint8_t> cd(cd_size);
    ifs.seekg(static_cast<std::streamoff>(cd_offset), std::ios::beg);
    ifs.read(reinterpret_cast<char *>(cd.data()), static_cast<std::streamsize>(cd_size));

    const std::string target(entry_name);
    size_t pos = 0;
    for (uint16_t e = 0; e < total_entries && pos + 46 <= cd.size(); ++e) {
        if (read_u32_le(&cd[pos]) != 0x02014B50U) break;
        const uint16_t method = read_u16_le(&cd[pos + 10]);
        const uint32_t comp_size = read_u32_le(&cd[pos + 20]);
        const uint32_t uncomp_size = read_u32_le(&cd[pos + 24]);
        const uint16_t name_len = read_u16_le(&cd[pos + 28]);
        const uint16_t extra_len = read_u16_le(&cd[pos + 30]);
        const uint16_t comment_len = read_u16_le(&cd[pos + 32]);
        const uint32_t local_off = read_u32_le(&cd[pos + 42]);

        if (pos + 46 + name_len > cd.size()) break;
        std::string name(reinterpret_cast<const char *>(&cd[pos + 46]), name_len);
        pos += 46 + name_len + extra_len + comment_len;

        if (name != target) continue;

        uint8_t lhdr[30];
        ifs.seekg(static_cast<std::streamoff>(local_off), std::ios::beg);
        if (!ifs.read(reinterpret_cast<char *>(lhdr), 30) || read_u32_le(lhdr) != 0x04034B50U) {
            set_err(out_error, "Invalid ZIP local header");
            return ATK_ERR_IO;
        }
        const uint16_t l_name_len = read_u16_le(&lhdr[26]);
        const uint16_t l_extra_len = read_u16_le(&lhdr[28]);
        const uint64_t data_off = static_cast<uint64_t>(local_off) + 30 + l_name_len + l_extra_len;
        if (data_off + comp_size > file_size) {
            set_err(out_error, "Truncated ZIP entry");
            return ATK_ERR_IO;
        }

        std::vector<uint8_t> comp(comp_size);
        ifs.seekg(static_cast<std::streamoff>(data_off), std::ios::beg);
        ifs.read(reinterpret_cast<char *>(comp.data()), static_cast<std::streamsize>(comp_size));

        std::vector<uint8_t> output;
        if (method == 0) {
            output = std::move(comp);
        } else if (method == 8) {
            output.resize(uncomp_size);
            z_stream zs{};
            zs.next_in = comp.data();
            zs.avail_in = static_cast<uInt>(comp.size());
            zs.next_out = output.data();
            zs.avail_out = static_cast<uInt>(output.size());
            if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
                set_err(out_error, "zlib inflateInit2 failed");
                return ATK_ERR_IO;
            }
            int zrc = inflate(&zs, Z_FINISH);
            inflateEnd(&zs);
            if (zrc != Z_STREAM_END) {
                set_err(out_error, "zlib inflate failed (" + std::to_string(zrc) + ")");
                return ATK_ERR_IO;
            }
        } else {
            set_err(out_error, "Unsupported ZIP compression method " + std::to_string(method));
            return ATK_ERR_IO;
        }

        std::ofstream ofs(dest_path, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            set_err(out_error, std::string("Cannot write ") + dest_path);
            return ATK_ERR_IO;
        }
        ofs.write(reinterpret_cast<const char *>(output.data()), static_cast<std::streamsize>(output.size()));
        return ATK_OK;
    }

    set_err(out_error, std::string("ZIP entry not found: ") + entry_name);
    return ATK_ERR_IO;
}

} // extern "C"
