#ifndef SHDW_COMPACT_ATLAS_H
#define SHDW_COMPACT_ATLAS_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Parse a dyld4 ProcessSnapshot "compact atlas" (the blob pointed at by
// dyld_all_image_infos.compact_dyld_image_info_addr on iOS 11+/v16+), drop every
// image whose path/load-address the predicate marks restricted, and write a byte-valid filtered
// atlas into `out`. Returns the filtered length (> 0) on success, or 0 meaning
// "leave the live atlas unchanged" — returned for a parse/format/CRC error, when
// nothing is restricted, on output overflow, or when the re-serialized blob fails
// self-validation. It NEVER returns a buffer dyld's own deserialize would reject,
// so a 0 return is the fail-soft path. Single-threaded use (held under the dyld
// mirror lock); allocates/frees small scratch internally.
size_t shdw_filter_compact_atlas(const uint8_t *in, size_t in_len,
                                 uint8_t *out, size_t out_cap,
                                 int (*is_restricted)(const char *path, uint64_t load_addr));

#ifdef __cplusplus
}
#endif

#endif // SHDW_COMPACT_ATLAS_H
