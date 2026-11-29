#ifndef C_ANISETTE_CORE_H
#define C_ANISETTE_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ATK_OK                  = 0,
    ATK_ERR_INVALID_ARG     = -1,
    ATK_ERR_NOT_INITIALIZED = -2,
    ATK_ERR_BINARY_MISSING  = -3,
    ATK_ERR_INIT_FAILED     = -4,
    ATK_ERR_IO              = -5,

    /* Apple CoreADI status codes */
    ATK_ADI_NOT_PROVISIONED = -45061,
    ATK_ADI_NEEDS_SYNC      = -45044
} atk_status_t;

typedef struct {
    uint8_t *data;
    size_t length;
} atk_buffer_t;

typedef struct {
    char model[64];          /* e.g. "iPhone10,2", "iPhone16,1" */
    char os_name[32];        /* e.g. "iPhone OS" or "macOS" */
    char os_version[32];     /* e.g. "16.7.16", "17.6.1" */
    char build_version[32];  /* e.g. "20H358", "21G93" */
    char darwin_version[32]; /* e.g. "22.6.0" */
    char cfnetwork_ver[32];  /* e.g. "1410.0.3" */
    char device_id[64];      /* Persistent 40-char uppercase hex UDID (real if permitted, else persisted per-app) */
    char local_user_id[72];  /* 64-char uppercase hex SHA-256(device_id) */
    char client_info[256];   /* "<model> <os_name;os_version;build_version> <com.apple.AuthKit/1 (com.apple.akd/1.0)>" */
    char user_agent[160];    /* "akd/1.0 CFNetwork/<cfnet> Darwin/<darwin>" */
} atk_device_info_t;

void atk_free_buffer(atk_buffer_t *buf);
void atk_free_string(char *str);
void atk_set_logging(int enabled);

/*
 * Normalize a caller-provided device identifier for CoreADI (`UniqueDeviceID`).
 * Preserves valid 40-char hex or 25-char `XXXXXXXX-XXXXXXXXXXXXXXXX` iOS UDIDs verbatim,
 * and deterministically derives a 40-char uppercase hex UDID for any other format (e.g. UUID)
 * so iOS `adid` can cold-reload `adi.pb` cleanly across app launches.
 */
void atk_normalize_adi_udid(const char *input, char *out_buf, size_t out_buf_sz);

/*
 * Automatically detect the host iOS/macOS device hardware model, OS/build/CFNetwork/Darwin
 * versions, and resolve or create a persistent per-device UDID stored inside `storage_dir`.
 * Works on non-jailbroken iOS 14+ without any private entitlements.
 */
int32_t atk_detect_device_info(
    const char *storage_dir,
    atk_device_info_t *out_info
);

/*
 * Initialize the single-VM Unicorn ARM64 TCI CoreADI runtime with user-provided/downloaded
 * Mach-O `adid` and `akd` binaries (software TCI, RW memory only).
 */
int32_t atk_init(
    const char *adid_path,
    const char *akd_path,
    const char *storage_dir,
    const char *custom_udid,
    char **out_error
);

int32_t atk_is_ready(void);
int32_t atk_is_machine_provisioned(uint64_t dsid);

int32_t atk_get_routing_info(uint64_t dsid, uint64_t *out_routing_info);
int32_t atk_set_routing_info(uint64_t dsid, uint64_t routing_info);

int32_t atk_request_otp(
    uint64_t dsid,
    atk_buffer_t *out_mid,
    atk_buffer_t *out_otp,
    char **out_error
);

int32_t atk_start_provisioning(
    uint64_t dsid,
    const uint8_t *spim,
    size_t spim_len,
    atk_buffer_t *out_cpim,
    uint32_t *out_session,
    char **out_error
);

int32_t atk_end_provisioning(
    uint32_t session,
    const uint8_t *ptm,
    size_t ptm_len,
    const uint8_t *tk,
    size_t tk_len,
    char **out_error
);

int32_t atk_destroy_session(uint32_t session);

int32_t atk_synchronize(
    uint64_t dsid,
    const uint8_t *sim,
    size_t sim_len,
    atk_buffer_t *out_mid,
    atk_buffer_t *out_srm,
    char **out_error
);

int32_t atk_erase_provisioning(uint64_t dsid);

/*
 * Extract a named entry from a ZIP archive using system zlib inflate.
 */
int32_t atk_zip_extract_entry(
    const char *zip_path,
    const char *entry_name,
    const char *dest_path,
    char **out_error
);

/*
 * Random-access byte range callback (returns 0 on success, non-zero on error).
 */
typedef int32_t (*atk_range_read_cb)(
    uint64_t offset,
    size_t length,
    uint8_t *out_buf,
    void *ctx
);

/*
 * Extract `/usr/libexec/adid` and `/System/Library/PrivateFrameworks/AuthKit.framework/akd`
 * directly from an official Apple IPSW over a random-access reader (e.g. HTTP Range requests
 * against updates.cdn-apple.com). Downloads only ~10 MB of a 6+ GB IPSW.
 */
int32_t atk_extract_from_ipsw_reader(
    uint64_t ipsw_total_size,
    atk_range_read_cb read_cb,
    void *cb_ctx,
    const char *dest_adid_path,
    const char *dest_akd_path,
    char **out_error
);

#ifdef __cplusplus
}
#endif

#endif /* C_ANISETTE_CORE_H */
