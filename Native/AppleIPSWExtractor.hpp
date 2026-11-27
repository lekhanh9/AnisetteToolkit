#pragma once

#include "include/CAnisetteCore.h"
#include <cstdint>
#include <string>

namespace atk {

int32_t extract_adid_akd_from_ipsw(
    uint64_t ipsw_total_size,
    atk_range_read_cb read_cb,
    void *cb_ctx,
    const std::string &dest_adid_path,
    const std::string &dest_akd_path,
    std::string &out_error
);

} // namespace atk
