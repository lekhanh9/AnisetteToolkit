#include "AppleIPSWExtractor.hpp"

#include <CoreFoundation/CoreFoundation.h>
#include <algorithm>
#include <compression.h>
#include <cstring>
#include <fstream>
#include <list>
#include <map>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>
#include <zlib.h>

namespace atk {
namespace {

inline uint16_t rd_u16_le(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t rd_u32_le(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t rd_u64_le(const uint8_t *p) {
    return static_cast<uint64_t>(rd_u32_le(p)) |
           (static_cast<uint64_t>(rd_u32_le(p + 4)) << 32);
}

inline uint32_t rd_u32_be(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline uint64_t rd_u64_be(const uint8_t *p) {
    return (static_cast<uint64_t>(rd_u32_be(p)) << 32) |
           static_cast<uint64_t>(rd_u32_be(p + 4));
}

bool range_read(
    atk_range_read_cb cb,
    void *ctx,
    uint64_t total_size,
    uint64_t offset,
    size_t length,
    uint8_t *out,
    std::string &err
) {
    if (length == 0) return true;
    if (offset > total_size || length > total_size - offset) {
        err = "Range read out of bounds (offset=" + std::to_string(offset) +
              ", len=" + std::to_string(length) + ", total=" + std::to_string(total_size) + ")";
        return false;
    }
    int32_t rc = cb(offset, length, out, ctx);
    if (rc != 0) {
        err = "Range read callback failed (rc=" + std::to_string(rc) +
              ", offset=" + std::to_string(offset) + ", len=" + std::to_string(length) + ")";
        return false;
    }
    return true;
}

bool zlib_inflate_exact(
    const uint8_t *src,
    size_t src_len,
    std::vector<uint8_t> &dst,
    size_t expected_len,
    bool raw_deflate,
    std::string &err
) {
    dst.resize(expected_len);
    z_stream zs{};
    zs.next_in = const_cast<Bytef *>(src);
    zs.avail_in = static_cast<uInt>(src_len);
    zs.next_out = dst.data();
    zs.avail_out = static_cast<uInt>(expected_len);
    int wbits = raw_deflate ? -MAX_WBITS : MAX_WBITS;
    if (inflateInit2(&zs, wbits) != Z_OK) {
        err = "zlib inflateInit2 failed";
        return false;
    }
    int rc = inflate(&zs, Z_FINISH);
    size_t total_out = zs.total_out;
    inflateEnd(&zs);
    if (rc != Z_STREAM_END && !(rc == Z_OK && total_out == expected_len)) {
        err = "zlib inflate failed (rc=" + std::to_string(rc) +
              ", out=" + std::to_string(total_out) + "/" + std::to_string(expected_len) + ")";
        return false;
    }
    dst.resize(total_out);
    return true;
}

bool zlib_inflate_dynamic(
    const uint8_t *src,
    size_t src_len,
    std::vector<uint8_t> &out_chunk,
    size_t max_out,
    std::string &err
) {
    out_chunk.resize(max_out);
    z_stream zs{};
    zs.next_in = const_cast<Bytef *>(src);
    zs.avail_in = static_cast<uInt>(src_len);
    zs.next_out = out_chunk.data();
    zs.avail_out = static_cast<uInt>(max_out);
    if (inflateInit(&zs) != Z_OK) {
        err = "zlib inflateInit failed";
        return false;
    }
    int rc = inflate(&zs, Z_FINISH);
    size_t total_out = zs.total_out;
    inflateEnd(&zs);
    if (rc != Z_STREAM_END) {
        err = "zlib chunk inflate failed (rc=" + std::to_string(rc) + ")";
        return false;
    }
    out_chunk.resize(total_out);
    return true;
}

// ---------------------------------------------------------------------------
// 1. ZIP64 RootFS DMG Locator
// ---------------------------------------------------------------------------

struct ZipDmgLocation {
    std::string name;
    uint64_t data_offset = 0;
    uint64_t size = 0;
};

bool locate_rootfs_dmg_in_ipsw(
    uint64_t total_size,
    atk_range_read_cb cb,
    void *ctx,
    ZipDmgLocation &out_dmg,
    std::string &err
) {
    if (total_size < 22) {
        err = "IPSW file too small";
        return false;
    }

    const size_t tail_len = static_cast<size_t>(std::min<uint64_t>(total_size, 65557));
    const uint64_t tail_base = total_size - tail_len;
    std::vector<uint8_t> tail(tail_len);
    if (!range_read(cb, ctx, total_size, tail_base, tail_len, tail.data(), err)) {
        return false;
    }

    int64_t eocd_idx = -1;
    for (int64_t i = static_cast<int64_t>(tail_len) - 22; i >= 0; --i) {
        if (tail[i] == 0x50 && tail[i + 1] == 0x4B && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
            eocd_idx = i;
            break;
        }
    }
    if (eocd_idx < 0) {
        err = "IPSW ZIP EOCD signature not found";
        return false;
    }

    uint64_t cd_size = rd_u32_le(&tail[eocd_idx + 12]);
    uint64_t cd_offset = rd_u32_le(&tail[eocd_idx + 16]);

    // Check ZIP64 EOCD Locator immediately preceding EOCD (20 bytes)
    if (eocd_idx >= 20 &&
        tail[eocd_idx - 20] == 0x50 && tail[eocd_idx - 19] == 0x4B &&
        tail[eocd_idx - 18] == 0x06 && tail[eocd_idx - 17] == 0x07) {
        uint64_t z64_off = rd_u64_le(&tail[eocd_idx - 20 + 8]);
        uint8_t z64_hdr[56];
        if (z64_off >= tail_base && z64_off + 56 <= total_size) {
            std::memcpy(z64_hdr, &tail[z64_off - tail_base], 56);
        } else {
            if (!range_read(cb, ctx, total_size, z64_off, 56, z64_hdr, err)) {
                return false;
            }
        }
        if (rd_u32_le(z64_hdr) != 0x06064B50U) {
            err = "Invalid ZIP64 EOCD signature";
            return false;
        }
        cd_size = rd_u64_le(z64_hdr + 40);
        cd_offset = rd_u64_le(z64_hdr + 48);
    }

    if (cd_size == 0 || cd_size > 32 * 1024 * 1024 || cd_offset + cd_size > total_size) {
        err = "Invalid IPSW central directory bounds";
        return false;
    }

    std::vector<uint8_t> cd(static_cast<size_t>(cd_size));
    if (!range_read(cb, ctx, total_size, cd_offset, cd.size(), cd.data(), err)) {
        return false;
    }

    bool found = false;
    uint64_t best_local_off = 0;
    uint64_t best_size = 0;
    std::string best_name;

    size_t pos = 0;
    while (pos + 46 <= cd.size()) {
        if (rd_u32_le(&cd[pos]) != 0x02014B50U) break;
        const uint16_t method = rd_u16_le(&cd[pos + 10]);
        uint64_t comp_size = rd_u32_le(&cd[pos + 20]);
        uint64_t uncomp_size = rd_u32_le(&cd[pos + 24]);
        const uint16_t name_len = rd_u16_le(&cd[pos + 28]);
        const uint16_t extra_len = rd_u16_le(&cd[pos + 30]);
        const uint16_t comment_len = rd_u16_le(&cd[pos + 32]);
        uint64_t local_off = rd_u32_le(&cd[pos + 42]);

        if (pos + 46 + name_len + extra_len + comment_len > cd.size()) break;

        std::string name(reinterpret_cast<const char *>(&cd[pos + 46]), name_len);
        const uint8_t *extra = &cd[pos + 46 + name_len];

        // Parse ZIP64 extra field (tag 0x0001)
        size_t epos = 0;
        while (epos + 4 <= extra_len) {
            uint16_t tag = rd_u16_le(extra + epos);
            uint16_t sz = rd_u16_le(extra + epos + 2);
            epos += 4;
            if (epos + sz > extra_len) break;
            if (tag == 0x0001) {
                size_t zpos = 0;
                if (uncomp_size == 0xFFFFFFFFULL && zpos + 8 <= sz) {
                    uncomp_size = rd_u64_le(extra + epos + zpos);
                    zpos += 8;
                }
                if (comp_size == 0xFFFFFFFFULL && zpos + 8 <= sz) {
                    comp_size = rd_u64_le(extra + epos + zpos);
                    zpos += 8;
                }
                if (local_off == 0xFFFFFFFFULL && zpos + 8 <= sz) {
                    local_off = rd_u64_le(extra + epos + zpos);
                    zpos += 8;
                }
            }
            epos += sz;
        }

        pos += 46 + name_len + extra_len + comment_len;

        // Look for the largest uncompressed (.dmg) entry (the iOS RootFS DMG)
        if (method == 0 && name.size() > 4 &&
            name.compare(name.size() - 4, 4, ".dmg") == 0 &&
            name.find('/') == std::string::npos) {
            if (!found || comp_size > best_size) {
                found = true;
                best_size = comp_size;
                best_local_off = local_off;
                best_name = name;
            }
        }
    }

    if (!found || best_size < 1024) {
        err = "Uncompressed RootFS .dmg entry not found in IPSW";
        return false;
    }

    uint8_t lhdr[30];
    if (!range_read(cb, ctx, total_size, best_local_off, 30, lhdr, err)) {
        return false;
    }
    if (rd_u32_le(lhdr) != 0x04034B50U) {
        err = "Invalid local ZIP header for RootFS DMG";
        return false;
    }
    const uint16_t l_name_len = rd_u16_le(lhdr + 26);
    const uint16_t l_extra_len = rd_u16_le(lhdr + 28);
    out_dmg.name = best_name;
    out_dmg.data_offset = best_local_off + 30 + l_name_len + l_extra_len;
    out_dmg.size = best_size;
    return true;
}

// ---------------------------------------------------------------------------
// 2. UDIF (koly v4 + blkx mish) Partition Reader with LRU Chunk Cache
// ---------------------------------------------------------------------------

struct UdifChunk {
    uint32_t ctype = 0;
    uint64_t out_off = 0;
    uint64_t out_len = 0;
    uint64_t comp_off = 0;
    uint64_t comp_len = 0;
};

class UdifPartitionReader {
public:
    UdifPartitionReader(uint64_t ipsw_size, atk_range_read_cb cb, void *ctx,
                        uint64_t dmg_base, uint64_t dmg_size)
        : ipsw_size_(ipsw_size), cb_(cb), ctx_(ctx),
          dmg_base_(dmg_base), dmg_size_(dmg_size) {}

    bool init(std::string &err) {
        if (dmg_size_ < 512) {
            err = "DMG too small for UDIF trailer";
            return false;
        }
        uint8_t koly[512];
        if (!range_read(cb_, ctx_, ipsw_size_, dmg_base_ + dmg_size_ - 512, 512, koly, err)) {
            return false;
        }
        if (std::memcmp(koly, "koly", 4) != 0) {
            err = "RootFS DMG is not an unencrypted UDIF (koly) image";
            return false;
        }
        const uint32_t version = rd_u32_be(koly + 4);
        if (version != 4) {
            err = "Unsupported UDIF koly version: " + std::to_string(version);
            return false;
        }
        data_fork_off_ = rd_u64_be(koly + 24);
        const uint64_t xml_off = rd_u64_be(koly + 216);
        const uint64_t xml_len = rd_u64_be(koly + 224);
        if (xml_len == 0 || xml_len > 64 * 1024 * 1024 || xml_off + xml_len > dmg_size_) {
            err = "Invalid UDIF XML plist offset/length";
            return false;
        }

        std::vector<uint8_t> xml(static_cast<size_t>(xml_len));
        if (!range_read(cb_, ctx_, ipsw_size_, dmg_base_ + xml_off, xml.size(), xml.data(), err)) {
            return false;
        }

        CFDataRef cf_xml = CFDataCreateWithBytesNoCopy(
            kCFAllocatorDefault, xml.data(), static_cast<CFIndex>(xml.size()), kCFAllocatorNull
        );
        if (!cf_xml) {
            err = "CFDataCreateWithBytesNoCopy failed";
            return false;
        }
        CFErrorRef cf_err = nullptr;
        CFPropertyListRef plist = CFPropertyListCreateWithData(
            kCFAllocatorDefault, cf_xml, kCFPropertyListImmutable, nullptr, &cf_err
        );
        CFRelease(cf_xml);
        if (cf_err) CFRelease(cf_err);
        if (!plist || CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
            if (plist) CFRelease(plist);
            err = "Failed to parse UDIF XML plist";
            return false;
        }

        CFDictionaryRef root = static_cast<CFDictionaryRef>(plist);
        CFDictionaryRef rfork = static_cast<CFDictionaryRef>(
            CFDictionaryGetValue(root, CFSTR("resource-fork"))
        );
        CFArrayRef blkx = (rfork && CFGetTypeID(rfork) == CFDictionaryGetTypeID())
            ? static_cast<CFArrayRef>(CFDictionaryGetValue(rfork, CFSTR("blkx")))
            : nullptr;

        if (!blkx || CFGetTypeID(blkx) != CFArrayGetTypeID()) {
            CFRelease(plist);
            err = "UDIF plist missing resource-fork/blkx array";
            return false;
        }

        const CFIndex count = CFArrayGetCount(blkx);
        std::vector<uint8_t> best_mish;
        uint64_t best_sectors = 0;
        bool found_apfs_name = false;

        for (CFIndex i = 0; i < count; ++i) {
            CFDictionaryRef item = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(blkx, i));
            if (!item || CFGetTypeID(item) != CFDictionaryGetTypeID()) continue;

            CFDataRef data_ref = static_cast<CFDataRef>(CFDictionaryGetValue(item, CFSTR("Data")));
            if (!data_ref || CFGetTypeID(data_ref) != CFDataGetTypeID()) continue;
            const CFIndex dlen = CFDataGetLength(data_ref);
            if (dlen < 204) continue;
            const uint8_t *dptr = CFDataGetBytePtr(data_ref);
            if (std::memcmp(dptr, "mish", 4) != 0) continue;

            std::string name;
            CFStringRef name_ref = static_cast<CFStringRef>(CFDictionaryGetValue(item, CFSTR("Name")));
            if (name_ref && CFGetTypeID(name_ref) == CFStringGetTypeID()) {
                char nbuf[256] = {0};
                if (CFStringGetCString(name_ref, nbuf, sizeof(nbuf), kCFStringEncodingUTF8)) {
                    name = nbuf;
                }
            }

            const bool is_apfs = (name.find("Apple_APFS") != std::string::npos);
            const uint64_t sectors = rd_u64_be(dptr + 16);
            if (is_apfs || (!found_apfs_name && sectors > best_sectors)) {
                best_mish.assign(dptr, dptr + dlen);
                best_sectors = sectors;
                if (is_apfs) found_apfs_name = true;
            }
        }
        CFRelease(plist);

        if (best_mish.size() < 204) {
            err = "No APFS partition found in UDIF blkx table";
            return false;
        }

        const uint32_t num_chunks = rd_u32_be(best_mish.data() + 200);
        chunks_.reserve(num_chunks);
        for (uint32_t i = 0; i < num_chunks; ++i) {
            size_t off = 204 + static_cast<size_t>(i) * 40;
            if (off + 40 > best_mish.size()) break;
            const uint32_t ctype = rd_u32_be(best_mish.data() + off);
            if (ctype == 0xFFFFFFFFU || ctype == 0x7FFFFFFEU) continue;
            const uint64_t sec_start = rd_u64_be(best_mish.data() + off + 8);
            const uint64_t sec_count = rd_u64_be(best_mish.data() + off + 16);
            if (sec_count == 0) continue;

            UdifChunk c;
            c.ctype = ctype;
            c.out_off = sec_start * 512ULL;
            c.out_len = sec_count * 512ULL;
            c.comp_off = rd_u64_be(best_mish.data() + off + 24);
            c.comp_len = rd_u64_be(best_mish.data() + off + 32);
            chunks_.push_back(c);
        }

        std::sort(chunks_.begin(), chunks_.end(), [](const UdifChunk &a, const UdifChunk &b) {
            return a.out_off < b.out_off;
        });

        if (chunks_.empty()) {
            err = "APFS partition has zero UDIF chunks";
            return false;
        }
        return true;
    }

    bool read_at(uint64_t offset, size_t length, uint8_t *out, std::string &err) {
        size_t done = 0;
        while (done < length) {
            const uint64_t cur = offset + done;
            auto it = std::upper_bound(
                chunks_.begin(), chunks_.end(), cur,
                [](uint64_t pos, const UdifChunk &c) { return pos < c.out_off; }
            );
            if (it == chunks_.begin()) {
                err = "UDIF offset before first chunk: " + std::to_string(cur);
                return false;
            }
            --it;
            const size_t idx = static_cast<size_t>(it - chunks_.begin());
            const UdifChunk &c = *it;
            if (cur >= c.out_off + c.out_len) {
                // Unmapped gap between chunks -> zero fill
                size_t gap_len = length - done;
                if (idx + 1 < chunks_.size()) {
                    gap_len = static_cast<size_t>(
                        std::min<uint64_t>(gap_len, chunks_[idx + 1].out_off - cur)
                    );
                }
                std::memset(out + done, 0, gap_len);
                done += gap_len;
                continue;
            }

            const size_t in_chunk_off = static_cast<size_t>(cur - c.out_off);
            const size_t take = static_cast<size_t>(
                std::min<uint64_t>(length - done, c.out_len - in_chunk_off)
            );

            if (c.ctype == 0x00000000U || c.ctype == 0x00000002U) {
                std::memset(out + done, 0, take);
            } else {
                const std::vector<uint8_t> *buf = load_chunk(idx, err);
                if (!buf) return false;
                if (in_chunk_off + take > buf->size()) {
                    err = "Decompressed UDIF chunk smaller than expected";
                    return false;
                }
                std::memcpy(out + done, buf->data() + in_chunk_off, take);
            }
            done += take;
        }
        return true;
    }

private:
    static constexpr size_t kMaxCachedChunks = 48;

    const std::vector<uint8_t> *load_chunk(size_t idx, std::string &err) {
        auto it = cache_map_.find(idx);
        if (it != cache_map_.end()) {
            cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second);
            return &it->second->second;
        }

        const UdifChunk &c = chunks_[idx];
        std::vector<uint8_t> raw(static_cast<size_t>(c.comp_len));
        const uint64_t abs_off = dmg_base_ + data_fork_off_ + c.comp_off;
        if (!range_read(cb_, ctx_, ipsw_size_, abs_off, raw.size(), raw.data(), err)) {
            return nullptr;
        }

        std::vector<uint8_t> decoded;
        if (c.ctype == 0x00000001U) {
            decoded = std::move(raw);
            if (decoded.size() < c.out_len) decoded.resize(static_cast<size_t>(c.out_len), 0);
        } else if (c.ctype == 0x80000005U) {
            if (!zlib_inflate_exact(raw.data(), raw.size(), decoded,
                                    static_cast<size_t>(c.out_len), false, err)) {
                return nullptr;
            }
        } else if (c.ctype == 0x80000007U || c.ctype == 0x80000008U) {
            const compression_algorithm alg =
                (c.ctype == 0x80000007U) ? COMPRESSION_LZFSE : COMPRESSION_LZMA;
            decoded.resize(static_cast<size_t>(c.out_len));
            const size_t n = compression_decode_buffer(
                decoded.data(), decoded.size(),
                raw.data(), raw.size(),
                nullptr, alg
            );
            if (n == 0) {
                err = "libcompression decode failed for UDIF chunk type " + std::to_string(c.ctype);
                return nullptr;
            }
            if (n < decoded.size()) {
                std::memset(decoded.data() + n, 0, decoded.size() - n);
            }
        } else {
            err = "Unsupported UDIF chunk type: " + std::to_string(c.ctype);
            return nullptr;
        }

        if (cache_lru_.size() >= kMaxCachedChunks) {
            auto last = std::prev(cache_lru_.end());
            cache_map_.erase(last->first);
            cache_lru_.erase(last);
        }
        cache_lru_.emplace_front(idx, std::move(decoded));
        cache_map_[idx] = cache_lru_.begin();
        return &cache_lru_.front().second;
    }

    uint64_t ipsw_size_;
    atk_range_read_cb cb_;
    void *ctx_;
    uint64_t dmg_base_;
    uint64_t dmg_size_;
    uint64_t data_fork_off_ = 0;
    std::vector<UdifChunk> chunks_;

    std::list<std::pair<size_t, std::vector<uint8_t>>> cache_lru_;
    std::unordered_map<size_t, std::list<std::pair<size_t, std::vector<uint8_t>>>::iterator> cache_map_;
};

// ---------------------------------------------------------------------------
// 3. Read-Only APFS Reader (NXSB -> OMAP -> APSB -> Catalog B-tree -> decmpfs)
// ---------------------------------------------------------------------------

constexpr uint16_t kBtnodeRoot = 0x0001;
constexpr uint16_t kBtnodeLeaf = 0x0002;
constexpr uint16_t kBtnodeFixedKV = 0x0004;

constexpr uint8_t kApfsTypeInode = 3;
constexpr uint8_t kApfsTypeXattr = 4;
constexpr uint8_t kApfsTypeFileExtent = 8;
constexpr uint8_t kApfsTypeDirRec = 9;

constexpr uint16_t kXattrDataStream = 0x0001;
constexpr uint16_t kXattrDataEmbedded = 0x0002;

struct CatalogRecord {
    std::vector<uint8_t> key;
    std::vector<uint8_t> val;
};

struct FileExtent {
    uint64_t logical_addr = 0;
    uint64_t length = 0;
    uint64_t phys_block = 0;
};

class ApfsReader {
public:
    explicit ApfsReader(UdifPartitionReader &part) : part_(part) {}

    bool init(std::string &err) {
        std::vector<uint8_t> nxsb(4096);
        if (!part_.read_at(0, 4096, nxsb.data(), err)) return false;
        if (std::memcmp(nxsb.data() + 32, "NXSB", 4) != 0) {
            err = "APFS NXSB container superblock magic not found";
            return false;
        }
        block_size_ = rd_u32_le(nxsb.data() + 36);
        if (block_size_ < 4096 || (block_size_ & (block_size_ - 1)) != 0 || block_size_ > 65536) {
            err = "Unexpected APFS block size: " + std::to_string(block_size_);
            return false;
        }

        const uint64_t nx_omap_oid = rd_u64_le(nxsb.data() + 160);
        const uint64_t vol_fs_oid = rd_u64_le(nxsb.data() + 184);

        std::vector<uint8_t> nx_omap_blk;
        if (!read_block(nx_omap_oid, nx_omap_blk, err)) return false;
        const uint64_t nx_omap_tree = rd_u64_le(nx_omap_blk.data() + 48);

        uint64_t apsb_paddr = 0;
        if (!omap_lookup(nx_omap_tree, vol_fs_oid, apsb_paddr, err)) {
            err = "Container OMAP lookup failed for RootFS volume: " + err;
            return false;
        }

        std::vector<uint8_t> apsb;
        if (!read_block(apsb_paddr, apsb, err)) return false;
        if (std::memcmp(apsb.data() + 32, "APSB", 4) != 0) {
            err = "APFS APSB volume superblock magic not found";
            return false;
        }

        const uint64_t vol_omap_oid = rd_u64_le(apsb.data() + 128);
        const uint64_t root_tree_oid = rd_u64_le(apsb.data() + 136);

        std::vector<uint8_t> vol_omap_blk;
        if (!read_block(vol_omap_oid, vol_omap_blk, err)) return false;
        vol_omap_tree_ = rd_u64_le(vol_omap_blk.data() + 48);

        if (!omap_lookup(vol_omap_tree_, root_tree_oid, catalog_root_paddr_, err)) {
            err = "Volume OMAP lookup failed for catalog root: " + err;
            return false;
        }
        return true;
    }

    bool extract_file(const std::string &path, std::vector<uint8_t> &out_data, std::string &err) {
        uint64_t file_id = 0;
        if (!resolve_path(path, file_id, err)) return false;

        // Check xattrs for com.apple.decmpfs and com.apple.ResourceFork
        std::vector<CatalogRecord> xattrs;
        if (!catalog_scan(file_id, kApfsTypeXattr, xattrs, err)) return false;

        std::vector<uint8_t> decmpfs_hdr;
        bool has_decmpfs = false;
        CatalogRecord rfork_rec;
        bool has_rfork = false;

        for (const auto &rec : xattrs) {
            if (rec.key.size() < 10) continue;
            const uint16_t nlen = rd_u16_le(rec.key.data() + 8);
            if (10 + nlen > rec.key.size()) continue;
            std::string xname(reinterpret_cast<const char *>(rec.key.data() + 10), nlen);
            while (!xname.empty() && xname.back() == '\0') xname.pop_back();

            if (xname == "com.apple.decmpfs") {
                if (!read_xattr_payload(rec.val, decmpfs_hdr, err)) return false;
                has_decmpfs = true;
            } else if (xname == "com.apple.ResourceFork") {
                rfork_rec = rec;
                has_rfork = true;
            }
        }

        if (has_decmpfs && decmpfs_hdr.size() >= 16 &&
            std::memcmp(decmpfs_hdr.data(), "fpmc", 4) == 0) {
            const uint32_t ctype = rd_u32_le(decmpfs_hdr.data() + 4);
            const uint64_t usize = rd_u64_le(decmpfs_hdr.data() + 8);

            if (ctype == 3) {
                // Inline zlib
                if (decmpfs_hdr.size() <= 16) {
                    err = "Empty decmpfs type 3 payload for " + path;
                    return false;
                }
                if (decmpfs_hdr[16] == 0xFF) {
                    out_data.assign(decmpfs_hdr.begin() + 17, decmpfs_hdr.end());
                } else if (!zlib_inflate_exact(decmpfs_hdr.data() + 16, decmpfs_hdr.size() - 16,
                                               out_data, static_cast<size_t>(usize), false, err)) {
                    return false;
                }
                return true;
            }

            if (ctype == 4) {
                // ResourceFork chunked zlib
                if (!has_rfork) {
                    err = "Missing com.apple.ResourceFork for decmpfs type 4: " + path;
                    return false;
                }
                std::vector<uint8_t> rf;
                if (!read_xattr_payload(rfork_rec.val, rf, err)) return false;
                return decompress_decmpfs_type4(rf, usize, out_data, err);
            }

            if (ctype == 11) {
                // Inline LZFSE
                if (decmpfs_hdr.size() <= 16) {
                    err = "Empty decmpfs type 11 payload for " + path;
                    return false;
                }
                if (decmpfs_hdr[16] == 0xFF) {
                    out_data.assign(decmpfs_hdr.begin() + 17, decmpfs_hdr.end());
                    return true;
                }
                out_data.resize(static_cast<size_t>(usize));
                const size_t n = compression_decode_buffer(
                    out_data.data(), out_data.size(),
                    decmpfs_hdr.data() + 16, decmpfs_hdr.size() - 16,
                    nullptr, COMPRESSION_LZFSE
                );
                if (n != usize) {
                    err = "LZFSE inline decode mismatch for " + path;
                    return false;
                }
                return true;
            }

            if (ctype == 12) {
                // ResourceFork chunked LZFSE
                if (!has_rfork) {
                    err = "Missing com.apple.ResourceFork for decmpfs type 12: " + path;
                    return false;
                }
                std::vector<uint8_t> rf;
                if (!read_xattr_payload(rfork_rec.val, rf, err)) return false;
                return decompress_decmpfs_type12(rf, usize, out_data, err);
            }

            err = "Unsupported decmpfs compression type " + std::to_string(ctype) + " for " + path;
            return false;
        }

        // Uncompressed regular file: look up inode private_id & FILE_EXTENT records
        uint64_t stream_oid = file_id;
        uint64_t file_size = 0;
        std::vector<CatalogRecord> inodes;
        if (catalog_scan(file_id, kApfsTypeInode, inodes, err) && !inodes.empty() &&
            inodes[0].val.size() >= 92) {
            stream_oid = rd_u64_le(inodes[0].val.data() + 8);
            // Parse inode extended fields for INO_EXT_TYPE_DSTREAM (type 8)
            parse_inode_dstream_size(inodes[0].val, file_size);
        }
        return read_dstream(stream_oid, file_size, out_data, err);
    }

private:
    bool read_block(uint64_t paddr, std::vector<uint8_t> &out, std::string &err) {
        out.resize(block_size_);
        return part_.read_at(paddr * static_cast<uint64_t>(block_size_), block_size_, out.data(), err);
    }

    bool omap_lookup(uint64_t tree_root_paddr, uint64_t target_oid, uint64_t &out_paddr, std::string &err) {
        uint64_t cur_paddr = tree_root_paddr;
        for (int depth = 0; depth < 16; ++depth) {
            std::vector<uint8_t> blk;
            if (!read_block(cur_paddr, blk, err)) return false;

            const uint16_t flags = rd_u16_le(blk.data() + 32);
            const uint32_t nkeys = rd_u32_le(blk.data() + 36);
            const uint16_t tbl_off = rd_u16_le(blk.data() + 40);
            const uint16_t tbl_len = rd_u16_le(blk.data() + 42);
            const size_t toc_base = 56 + tbl_off;
            const size_t key_base = 56 + tbl_off + tbl_len;
            const size_t val_base = block_size_ - ((flags & kBtnodeRoot) ? 40 : 0);
            const bool fixed = (flags & kBtnodeFixedKV) != 0;
            const bool leaf = (flags & kBtnodeLeaf) != 0;

            if (leaf) {
                bool found = false;
                uint64_t best_xid = 0;
                uint64_t best_paddr = 0;
                for (uint32_t i = 0; i < nkeys; ++i) {
                    const size_t toff = toc_base + static_cast<size_t>(i) * (fixed ? 4 : 8);
                    if (toff + (fixed ? 4 : 8) > blk.size()) break;
                    const uint16_t k_off = rd_u16_le(blk.data() + toff);
                    const uint16_t v_off = fixed ? rd_u16_le(blk.data() + toff + 2)
                                                 : rd_u16_le(blk.data() + toff + 4);
                    if (key_base + k_off + 16 > blk.size() || v_off > val_base ||
                        val_base - v_off + 16 > blk.size()) {
                        continue;
                    }
                    const uint64_t k_oid = rd_u64_le(blk.data() + key_base + k_off);
                    const uint64_t k_xid = rd_u64_le(blk.data() + key_base + k_off + 8);
                    if (k_oid == target_oid && (!found || k_xid >= best_xid)) {
                        found = true;
                        best_xid = k_xid;
                        best_paddr = rd_u64_le(blk.data() + val_base - v_off + 8);
                    }
                }
                if (!found) {
                    err = "OID " + std::to_string(target_oid) + " not found in OMAP";
                    return false;
                }
                out_paddr = best_paddr;
                return true;
            }

            // Index node: choose last child whose k_oid <= target_oid
            bool chosen = false;
            uint64_t child_paddr = 0;
            for (uint32_t i = 0; i < nkeys; ++i) {
                const size_t toff = toc_base + static_cast<size_t>(i) * (fixed ? 4 : 8);
                if (toff + (fixed ? 4 : 8) > blk.size()) break;
                const uint16_t k_off = rd_u16_le(blk.data() + toff);
                const uint16_t v_off = fixed ? rd_u16_le(blk.data() + toff + 2)
                                             : rd_u16_le(blk.data() + toff + 4);
                if (key_base + k_off + 8 > blk.size() || v_off > val_base ||
                    val_base - v_off + 8 > blk.size()) {
                    continue;
                }
                const uint64_t k_oid = rd_u64_le(blk.data() + key_base + k_off);
                if (k_oid <= target_oid) {
                    chosen = true;
                    child_paddr = rd_u64_le(blk.data() + val_base - v_off);
                } else {
                    break;
                }
            }
            if (!chosen) {
                err = "OID " + std::to_string(target_oid) + " below OMAP index range";
                return false;
            }
            cur_paddr = child_paddr;
        }
        err = "OMAP B-tree depth exceeded";
        return false;
    }

    bool catalog_scan_node(
        uint64_t node_paddr,
        uint64_t target_oid,
        uint8_t target_type,
        std::vector<CatalogRecord> &out,
        std::string &err,
        int depth = 0
    ) {
        if (depth > 16) {
            err = "Catalog B-tree depth exceeded";
            return false;
        }
        std::vector<uint8_t> blk;
        if (!read_block(node_paddr, blk, err)) return false;

        const uint16_t flags = rd_u16_le(blk.data() + 32);
        const uint32_t nkeys = rd_u32_le(blk.data() + 36);
        const uint16_t tbl_off = rd_u16_le(blk.data() + 40);
        const uint16_t tbl_len = rd_u16_le(blk.data() + 42);
        const size_t toc_base = 56 + tbl_off;
        const size_t key_base = 56 + tbl_off + tbl_len;
        const size_t val_base = block_size_ - ((flags & kBtnodeRoot) ? 40 : 0);
        const bool fixed = (flags & kBtnodeFixedKV) != 0;
        const bool leaf = (flags & kBtnodeLeaf) != 0;

        const auto target_pair = std::make_pair(target_oid, target_type);

        if (leaf) {
            for (uint32_t i = 0; i < nkeys; ++i) {
                const size_t toff = toc_base + static_cast<size_t>(i) * (fixed ? 4 : 8);
                if (toff + 8 > blk.size()) break;
                const uint16_t k_off = rd_u16_le(blk.data() + toff);
                const uint16_t k_len = rd_u16_le(blk.data() + toff + 2);
                const uint16_t v_off = rd_u16_le(blk.data() + toff + 4);
                const uint16_t v_len = rd_u16_le(blk.data() + toff + 6);
                if (k_len < 8 || key_base + k_off + k_len > blk.size() ||
                    v_off > val_base || val_base - v_off + v_len > blk.size()) {
                    continue;
                }
                const uint64_t hdr = rd_u64_le(blk.data() + key_base + k_off);
                const uint64_t oid = hdr & 0x0FFFFFFFFFFFFFFFULL;
                const uint8_t typ = static_cast<uint8_t>((hdr >> 60) & 0xFU);
                const auto cur_pair = std::make_pair(oid, typ);
                if (cur_pair == target_pair) {
                    CatalogRecord rec;
                    rec.key.assign(blk.data() + key_base + k_off, blk.data() + key_base + k_off + k_len);
                    rec.val.assign(blk.data() + val_base - v_off, blk.data() + val_base - v_off + v_len);
                    out.push_back(std::move(rec));
                } else if (cur_pair > target_pair) {
                    break;
                }
            }
            return true;
        }

        // Index node: collect all (k_oid, k_type, child_virt_oid)
        struct IdxEntry {
            std::pair<uint64_t, uint8_t> key_pair;
            uint64_t child_oid;
        };
        std::vector<IdxEntry> entries;
        entries.reserve(nkeys);
        for (uint32_t i = 0; i < nkeys; ++i) {
            const size_t toff = toc_base + static_cast<size_t>(i) * (fixed ? 4 : 8);
            if (toff + (fixed ? 4 : 8) > blk.size()) break;
            const uint16_t k_off = rd_u16_le(blk.data() + toff);
            const uint16_t v_off = fixed ? rd_u16_le(blk.data() + toff + 2)
                                         : rd_u16_le(blk.data() + toff + 4);
            if (key_base + k_off + 8 > blk.size() || v_off > val_base ||
                val_base - v_off + 8 > blk.size()) {
                continue;
            }
            const uint64_t hdr = rd_u64_le(blk.data() + key_base + k_off);
            const uint64_t oid = hdr & 0x0FFFFFFFFFFFFFFFULL;
            const uint8_t typ = static_cast<uint8_t>((hdr >> 60) & 0xFU);
            const uint64_t child_oid = rd_u64_le(blk.data() + val_base - v_off);
            entries.push_back({{oid, typ}, child_oid});
        }

        for (size_t i = 0; i < entries.size(); ++i) {
            if (entries[i].key_pair > target_pair) break;
            if (i + 1 < entries.size() && entries[i + 1].key_pair < target_pair) continue;

            uint64_t child_paddr = 0;
            if (!omap_lookup(vol_omap_tree_, entries[i].child_oid, child_paddr, err)) {
                return false;
            }
            if (!catalog_scan_node(child_paddr, target_oid, target_type, out, err, depth + 1)) {
                return false;
            }
        }
        return true;
    }

    bool catalog_scan(uint64_t target_oid, uint8_t target_type,
                      std::vector<CatalogRecord> &out, std::string &err) {
        out.clear();
        return catalog_scan_node(catalog_root_paddr_, target_oid, target_type, out, err, 0);
    }

    bool resolve_path(const std::string &path, uint64_t &out_file_id, std::string &err) {
        uint64_t cur_dir_id = 2; // APFS root directory inode is always 2
        size_t pos = 0;
        while (pos < path.size()) {
            while (pos < path.size() && path[pos] == '/') ++pos;
            if (pos >= path.size()) break;
            size_t end = path.find('/', pos);
            if (end == std::string::npos) end = path.size();
            const std::string comp = path.substr(pos, end - pos);
            pos = end;

            std::vector<CatalogRecord> recs;
            if (!catalog_scan(cur_dir_id, kApfsTypeDirRec, recs, err)) return false;

            bool found = false;
            for (const auto &r : recs) {
                if (r.key.size() < 12 || r.val.size() < 8) continue;
                const uint32_t name_len_hash = rd_u32_le(r.key.data() + 8);
                const size_t nlen = name_len_hash & 0x3FFU;
                if (12 + nlen > r.key.size()) continue;
                std::string name(reinterpret_cast<const char *>(r.key.data() + 12), nlen);
                while (!name.empty() && name.back() == '\0') name.pop_back();
                if (name == comp) {
                    cur_dir_id = rd_u64_le(r.val.data());
                    found = true;
                    break;
                }
            }
            if (!found) {
                err = "APFS path component not found: '" + comp + "' in '" + path + "'";
                return false;
            }
        }
        out_file_id = cur_dir_id;
        return true;
    }

    bool read_xattr_payload(const std::vector<uint8_t> &val,
                            std::vector<uint8_t> &out,
                            std::string &err) {
        if (val.size() < 4) {
            err = "Malformed APFS xattr value";
            return false;
        }
        const uint16_t flags = rd_u16_le(val.data());
        const uint16_t xlen = rd_u16_le(val.data() + 2);
        if (flags & kXattrDataEmbedded) {
            if (4 + xlen > val.size()) {
                err = "Truncated embedded APFS xattr";
                return false;
            }
            out.assign(val.begin() + 4, val.begin() + 4 + xlen);
            return true;
        }
        if (flags & kXattrDataStream) {
            if (val.size() < 4 + 16) {
                err = "Malformed APFS xattr dstream header";
                return false;
            }
            const uint64_t xattr_obj_id = rd_u64_le(val.data() + 4);
            const uint64_t stream_size = rd_u64_le(val.data() + 12);
            return read_dstream(xattr_obj_id, stream_size, out, err);
        }
        err = "Unsupported APFS xattr flags: " + std::to_string(flags);
        return false;
    }

    bool read_dstream(uint64_t stream_oid, uint64_t expected_size,
                      std::vector<uint8_t> &out, std::string &err) {
        std::vector<CatalogRecord> recs;
        if (!catalog_scan(stream_oid, kApfsTypeFileExtent, recs, err)) return false;

        std::vector<FileExtent> extents;
        extents.reserve(recs.size());
        uint64_t max_end = 0;
        for (const auto &r : recs) {
            if (r.key.size() < 16 || r.val.size() < 16) continue;
            FileExtent e;
            e.logical_addr = rd_u64_le(r.key.data() + 8);
            e.length = rd_u64_le(r.val.data()) & 0x00FFFFFFFFFFFFFFULL;
            e.phys_block = rd_u64_le(r.val.data() + 8);
            if (e.logical_addr + e.length > max_end) max_end = e.logical_addr + e.length;
            extents.push_back(e);
        }
        std::sort(extents.begin(), extents.end(), [](const FileExtent &a, const FileExtent &b) {
            return a.logical_addr < b.logical_addr;
        });

        const uint64_t final_size = (expected_size > 0) ? expected_size : max_end;
        if (final_size > 64 * 1024 * 1024) {
            err = "Refusing to allocate APFS stream > 64 MB (" + std::to_string(final_size) + ")";
            return false;
        }

        out.assign(static_cast<size_t>(final_size), 0);
        for (const auto &e : extents) {
            if (e.logical_addr >= final_size) continue;
            const size_t to_read = static_cast<size_t>(
                std::min<uint64_t>(e.length, final_size - e.logical_addr)
            );
            if (e.phys_block == 0 || to_read == 0) continue; // Sparse hole
            const uint64_t byte_off = e.phys_block * static_cast<uint64_t>(block_size_);
            if (!part_.read_at(byte_off, to_read, out.data() + e.logical_addr, err)) {
                return false;
            }
        }
        return true;
    }

    static void parse_inode_dstream_size(const std::vector<uint8_t> &val, uint64_t &out_size) {
        // j_inode_val_t fixed header is 92 bytes, followed by xf_blob_t (u16 num_exts, u16 used_data)
        if (val.size() < 96) return;
        const uint16_t num_exts = rd_u16_le(val.data() + 92);
        const size_t xfields_off = 96;
        const size_t headers_size = static_cast<size_t>(num_exts) * 4;
        if (xfields_off + headers_size > val.size()) return;

        size_t data_off = xfields_off + headers_size;
        for (uint16_t i = 0; i < num_exts; ++i) {
            const uint8_t xtype = val[xfields_off + i * 4];
            const uint16_t xsize = rd_u16_le(val.data() + xfields_off + i * 4 + 2);
            if (data_off + xsize > val.size()) break;
            if (xtype == 8 && xsize >= 8) { // INO_EXT_TYPE_DSTREAM
                out_size = rd_u64_le(val.data() + data_off);
                return;
            }
            data_off += (xsize + 7U) & ~7U; // 8-byte aligned
        }
    }

    static bool decompress_decmpfs_type4(
        const std::vector<uint8_t> &rf,
        uint64_t usize,
        std::vector<uint8_t> &out,
        std::string &err
    ) {
        if (rf.size() < 16) {
            err = "ResourceFork too small for decmpfs type 4";
            return false;
        }
        const uint32_t data_off = rd_u32_be(rf.data());
        const size_t tbl_base = static_cast<size_t>(data_off) + 4;
        if (tbl_base + 4 > rf.size()) {
            err = "ResourceFork data_off out of bounds";
            return false;
        }
        const uint32_t num_blocks = rd_u32_le(rf.data() + tbl_base);
        if (tbl_base + 4 + static_cast<size_t>(num_blocks) * 8 > rf.size()) {
            err = "ResourceFork chunk table out of bounds";
            return false;
        }

        out.clear();
        out.reserve(static_cast<size_t>(usize));
        std::vector<uint8_t> chunk_out;

        for (uint32_t i = 0; i < num_blocks; ++i) {
            const size_t entry_off = tbl_base + 4 + static_cast<size_t>(i) * 8;
            const uint32_t coff = rd_u32_le(rf.data() + entry_off);
            const uint32_t clen = rd_u32_le(rf.data() + entry_off + 4);
            const size_t abs_off = tbl_base + coff;
            if (clen == 0 || abs_off + clen > rf.size()) {
                err = "ResourceFork type 4 chunk out of bounds";
                return false;
            }
            if (rf[abs_off] == 0xFF) {
                out.insert(out.end(), rf.begin() + abs_off + 1, rf.begin() + abs_off + clen);
            } else {
                if (!zlib_inflate_dynamic(rf.data() + abs_off, clen, chunk_out, 65536, err)) {
                    return false;
                }
                out.insert(out.end(), chunk_out.begin(), chunk_out.end());
            }
        }
        if (out.size() != usize) {
            err = "decmpfs type 4 output size mismatch (" +
                  std::to_string(out.size()) + " vs " + std::to_string(usize) + ")";
            return false;
        }
        return true;
    }

    static bool decompress_decmpfs_type12(
        const std::vector<uint8_t> &rf,
        uint64_t usize,
        std::vector<uint8_t> &out,
        std::string &err
    ) {
        if (rf.size() < 8) {
            err = "ResourceFork too small for decmpfs type 12";
            return false;
        }
        const uint32_t first_off = rd_u32_le(rf.data());
        if (first_off < 8 || (first_off % 4) != 0 || first_off > rf.size()) {
            err = "Malformed decmpfs type 12 offset table";
            return false;
        }
        const uint32_t n_offsets = first_off / 4;
        if (n_offsets < 2) {
            err = "Empty decmpfs type 12 offset table";
            return false;
        }

        out.clear();
        out.reserve(static_cast<size_t>(usize));
        std::vector<uint8_t> scratch(65536);

        for (uint32_t i = 0; i + 1 < n_offsets; ++i) {
            const uint32_t start = rd_u32_le(rf.data() + i * 4);
            const uint32_t end = rd_u32_le(rf.data() + (i + 1) * 4);
            if (start >= end || end > rf.size()) {
                err = "decmpfs type 12 chunk range out of bounds";
                return false;
            }
            const size_t clen = end - start;
            if (rf[start] == 0xFF) {
                out.insert(out.end(), rf.begin() + start + 1, rf.begin() + end);
            } else {
                const size_t n = compression_decode_buffer(
                    scratch.data(), scratch.size(),
                    rf.data() + start, clen,
                    nullptr, COMPRESSION_LZFSE
                );
                if (n == 0) {
                    err = "LZFSE chunk decode failed in decmpfs type 12";
                    return false;
                }
                out.insert(out.end(), scratch.begin(), scratch.begin() + n);
            }
        }
        if (out.size() != usize) {
            err = "decmpfs type 12 output size mismatch (" +
                  std::to_string(out.size()) + " vs " + std::to_string(usize) + ")";
            return false;
        }
        return true;
    }

    UdifPartitionReader &part_;
    uint32_t block_size_ = 4096;
    uint64_t vol_omap_tree_ = 0;
    uint64_t catalog_root_paddr_ = 0;
};

bool write_file_bytes(const std::string &path, const std::vector<uint8_t> &data, std::string &err) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        err = "Cannot open output file for writing: " + path;
        return false;
    }
    ofs.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!ofs.good()) {
        err = "Failed writing bytes to: " + path;
        return false;
    }
    return true;
}

} // namespace

int32_t extract_adid_akd_from_ipsw(
    uint64_t ipsw_total_size,
    atk_range_read_cb read_cb,
    void *cb_ctx,
    const std::string &dest_adid_path,
    const std::string &dest_akd_path,
    std::string &out_error
) {
    if (!read_cb || ipsw_total_size < 512 || dest_adid_path.empty() || dest_akd_path.empty()) {
        out_error = "Invalid arguments to IPSW extractor";
        return ATK_ERR_INVALID_ARG;
    }

    ZipDmgLocation dmg;
    if (!locate_rootfs_dmg_in_ipsw(ipsw_total_size, read_cb, cb_ctx, dmg, out_error)) {
        return ATK_ERR_IO;
    }

    UdifPartitionReader udif(ipsw_total_size, read_cb, cb_ctx, dmg.data_offset, dmg.size);
    if (!udif.init(out_error)) {
        return ATK_ERR_IO;
    }

    ApfsReader apfs(udif);
    if (!apfs.init(out_error)) {
        return ATK_ERR_IO;
    }

    std::vector<uint8_t> adid_bytes;
    if (!apfs.extract_file("/usr/libexec/adid", adid_bytes, out_error)) {
        return ATK_ERR_IO;
    }
    if (adid_bytes.size() < 4 || rd_u32_le(adid_bytes.data()) != 0xFEEDFACFU) {
        out_error = "Extracted adid is not a valid 64-bit Mach-O binary";
        return ATK_ERR_IO;
    }

    std::vector<uint8_t> akd_bytes;
    if (!apfs.extract_file("/System/Library/PrivateFrameworks/AuthKit.framework/akd", akd_bytes, out_error)) {
        return ATK_ERR_IO;
    }
    if (akd_bytes.size() < 4 || rd_u32_le(akd_bytes.data()) != 0xFEEDFACFU) {
        out_error = "Extracted akd is not a valid 64-bit Mach-O binary";
        return ATK_ERR_IO;
    }

    if (!write_file_bytes(dest_adid_path, adid_bytes, out_error)) return ATK_ERR_IO;
    if (!write_file_bytes(dest_akd_path, akd_bytes, out_error)) return ATK_ERR_IO;

    return ATK_OK;
}

} // namespace atk
