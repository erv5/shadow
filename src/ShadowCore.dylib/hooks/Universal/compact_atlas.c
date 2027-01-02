// dyld4 compact-atlas (ProcessSnapshot) filter: removes restricted images from the
// serialized image-info blob dyld publishes at dyld_all_image_infos
// .compact_dyld_image_info_addr (iOS 11+/v16+). On iOS 17 the classic infoArray is
// filtered in place but this blob is left intact, so it must be filtered here to
// keep the image list consistent. The format and this round-trip are ported from and
// byte-validated against dyld-1162 common/ProcessAtlas.cpp (Serializer::serialize/
// deserialize, emitMappedFileInfo, Bitmap, lsl/PVLEInt64.cpp, lsl/CRC32c.cpp).
//
// Hard rule: release dyld parses this with __builtin_assume (a malformed blob is
// UB, not a soft reject), so this emits a byte-exact, self-validated blob or emits
// nothing (returns 0 -> caller leaves the live atlas as-is).
#include "compact_atlas.h"
#include <stdlib.h>
#include <string.h>

#define ATLAS_MAGIC    0xa71a5166u
#define PF_SHAREDCACHE 0x01
#define PF_16K         0x04
#define MF_FILEID      0x01
#define MF_FILEPATH    0x02
#define MF_UUID        0x04

// ---- CRC-32C (Castagnoli, reflected poly 0x82F63B78, init 0xFFFFFFFF, final ~) ----
static uint32_t s_crctab[256];
static int s_crc_ready = 0;
static void crc_init(void) {
    if (s_crc_ready) return;
    for (uint32_t n = 0; n < 256; n++) {
        uint32_t c = n;
        for (int k = 0; k < 8; k++) c = (c & 1) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
        s_crctab[n] = c;
    }
    s_crc_ready = 1;
}
// CRC over buf with bytes [32..35] treated as zero — matches dyld's deserialize check.
static uint32_t crc32c_zerofield(const uint8_t *b, size_t len) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < 32 && i < len; i++) c = (c >> 8) ^ s_crctab[(c & 0xff) ^ b[i]];
    for (int i = 0; i < 4; i++) c = (c >> 8) ^ s_crctab[(c & 0xff) ^ 0];
    for (size_t i = 36; i < len; i++) c = (c >> 8) ^ s_crctab[(c & 0xff) ^ b[i]];
    return ~c;
}

// ---- PVLE (exact port of lsl/PVLEInt64.cpp) ----
typedef struct { const uint8_t *p, *end; int err; } rd;
static uint64_t pvle_read(rd *r) {
    if (r->p >= r->end) { r->err = 1; return 0; }
    uint8_t b0 = *r->p;
    int add = (b0 == 0) ? 8 : __builtin_ctz(b0);
    if (add == 8) {
        if (r->p + 9 > r->end) { r->err = 1; return 0; }
        uint64_t v = 0; memcpy(&v, r->p + 1, 8); r->p += 9; return v;
    }
    if (r->p + 1 + add > r->end) { r->err = 1; return 0; }
    int eb = 8 - (add + 1);
    uint8_t ex = (uint8_t)((b0 >> (add + 1)) & ((1 << eb) - 1));
    uint64_t res = 0; memcpy(&res, r->p + 1, add);
    res <<= eb; res |= ex; r->p += add + 1; return res;
}

typedef struct { uint8_t *d; size_t n, cap; int of; } obuf;
static void bput(obuf *o, uint8_t x) { if (o->n >= o->cap) { o->of = 1; return; } o->d[o->n++] = x; }
static void bputn(obuf *o, const uint8_t *p, size_t k) { if (o->n + k > o->cap) { o->of = 1; return; } memcpy(o->d + o->n, p, k); o->n += k; }
static void pvle_emit(uint64_t value, obuf *o) {
    int ab = (value == 0) ? 1 : (64 - __builtin_clzll(value));
    if (ab > 56) { bput(o, 0); uint8_t vb[8]; memcpy(vb, &value, 8); bputn(o, vb, 8); return; }
    int bytes = (ab + 6) / 7;
    uint64_t v = value; v <<= bytes; v |= (uint64_t)1 << (bytes - 1);
    uint8_t vb[8]; memcpy(vb, &v, 8); bputn(o, vb, bytes);
}

// ---- growable string-table builder + dedup set (malloc) ----
typedef struct { uint8_t *d; size_t n, cap; } sbuf;
typedef struct { const char *p; uint64_t off; } SE;
static int sb_grow(sbuf *s, size_t need) {
    if (s->n + need <= s->cap) return 1;
    size_t nc = s->cap ? s->cap * 2 : 4096;
    while (nc < s->n + need) nc *= 2;
    uint8_t *nd = realloc(s->d, nc);
    if (!nd) return 0;
    s->d = nd; s->cap = nc; return 1;
}
// returns new offset (>=0) or -1 on failure
static int64_t st_intern(sbuf *st, SE *set, int *nset, int setcap, const char *p) {
    for (int i = 0; i < *nset; i++) if (!strcmp(set[i].p, p)) return (int64_t)set[i].off;
    if (*nset >= setcap) return -1;
    size_t L = strlen(p) + 1;
    if (!sb_grow(st, L)) return -1;
    uint64_t off = st->n;
    memcpy(st->d + st->n, p, L); st->n += L;
    set[*nset].p = p; set[*nset].off = off; (*nset)++;
    return (int64_t)off;
}

typedef struct {
    uint64_t flags, absAddr, volumeIndex, objectID;
    const uint8_t *uuid;
    const char *path;
    int restricted;
    int64_t newOff;
} Img;

// Re-parse `out` exactly as dyld would and confirm every acceptance gate passes
// and no restricted path survives. Returns 1 if safe to install, else 0.
static int self_validate(const uint8_t *out, size_t len, int expectKept, int (*is_restricted)(const char *, uint64_t)) {
    if (len < 40 || (len % 16) != 0) return 0;
    uint32_t magic; memcpy(&magic, out, 4); if (magic != ATLAS_MAGIC) return 0;
    uint32_t version; memcpy(&version, out + 4, 4); if (version != 0) return 0;
    uint32_t stored; memcpy(&stored, out + 32, 4);
    if (crc32c_zerofield(out, len) != stored) return 0;
    rd r = { out + 36, out + len, 0 };
    uint64_t pf = pvle_read(&r); pvle_read(&r); pvle_read(&r); pvle_read(&r);
    uint64_t vc = pvle_read(&r); if (r.p + 16 * vc > r.end) return 0; r.p += 16 * vc;
    uint64_t ss = pvle_read(&r); const char *stab = (const char *)r.p; if (r.p + ss > r.end) return 0; r.p += ss;
    if (pf & PF_SHAREDCACHE) {
        uint64_t cf = pvle_read(&r); pvle_read(&r);
        if (cf & MF_UUID) { if (r.p + 16 > r.end) return 0; r.p += 16; }
        if (cf & MF_FILEID) { pvle_read(&r); pvle_read(&r); }
        else if (cf & MF_FILEPATH) { if (pvle_read(&r) >= ss) return 0; }
        uint64_t bb = pvle_read(&r); size_t bl = (size_t)((bb + 7) / 8); if (r.p + bl > r.end) return 0; r.p += bl;
    }
    uint64_t ic = pvle_read(&r);
    if (r.err || ic != (uint64_t)expectKept) return 0;
    if (ss == 0 || stab[ss - 1] != 0) return 0;
    uint64_t sv_pageSize = (pf & PF_16K) ? 16384 : 4096;
    uint64_t sv_lastAddr = 0;
    for (uint64_t j = 0; j < ic; j++) {
        uint64_t fl = pvle_read(&r);
        uint64_t delta = pvle_read(&r);
        uint64_t absAddr = delta * sv_pageSize + sv_lastAddr; sv_lastAddr = absAddr;
        if (fl & MF_UUID) { if (r.p + 16 > r.end) return 0; r.p += 16; }
        if (fl & MF_FILEID) { pvle_read(&r); pvle_read(&r); }
        else if (fl & MF_FILEPATH) {
            uint64_t o = pvle_read(&r);
            if (o >= ss) return 0;                       // dyld's reject gate
            if (is_restricted(stab + o, absAddr)) return 0;  // a restricted image slipped through
        }
        if (r.err) return 0;
    }
    return 1;
}

size_t shdw_filter_compact_atlas(const uint8_t *in, size_t in_len,
                                 uint8_t *out, size_t out_cap,
                                 int (*is_restricted)(const char *, uint64_t)) {
    crc_init();
    if (!in || in_len < 40 || (in_len % 16) != 0 || !out || !is_restricted) return 0;
    uint32_t magic; memcpy(&magic, in, 4); if (magic != ATLAS_MAGIC) return 0;
    uint32_t version; memcpy(&version, in + 4, 4); if (version != 0) return 0;
    { uint32_t stored; memcpy(&stored, in + 32, 4); if (crc32c_zerofield(in, in_len) != stored) return 0; }

    rd r = { in + 36, in + in_len, 0 };
    uint64_t processFlags = pvle_read(&r), platform = pvle_read(&r),
             initialImageCount = pvle_read(&r), dyldState = pvle_read(&r);
    uint64_t pageSize = (processFlags & PF_16K) ? 16384 : 4096;
    uint64_t volCount = pvle_read(&r);
    const uint8_t *volUUIDs = r.p;
    if (r.err || volCount > 65536 || r.p + 16 * volCount > r.end) return 0;
    r.p += 16 * volCount;
    uint64_t strSize = pvle_read(&r);
    const char *strTab = (const char *)r.p;
    if (r.err || r.p + strSize > r.end) return 0;
    r.p += strSize;
    if (strSize == 0 || strTab[strSize - 1] != 0) return 0;  // every path offset reaches a NUL in-bounds

    uint64_t cacheFlags = 0, cacheAddr = 0, cacheVol = 0, cacheObj = 0, cachePathOff = 0;
    const uint8_t *cacheUuid = 0; int cacheHasPath = 0, hasCache = 0;
    uint64_t bitmapBits = 0; const uint8_t *bitmapPtr = 0; size_t bitmapLen = 0;
    if (processFlags & PF_SHAREDCACHE) {
        hasCache = 1;
        cacheFlags = pvle_read(&r); cacheAddr = pvle_read(&r);
        if (cacheFlags & MF_UUID) { if (r.p + 16 > r.end) return 0; cacheUuid = r.p; r.p += 16; }
        if (cacheFlags & MF_FILEID) { cacheVol = pvle_read(&r); cacheObj = pvle_read(&r); }
        else if (cacheFlags & MF_FILEPATH) { cachePathOff = pvle_read(&r); cacheHasPath = 1; }
        bitmapBits = pvle_read(&r); bitmapLen = (size_t)((bitmapBits + 7) / 8);
        bitmapPtr = r.p; if (r.err || r.p + bitmapLen > r.end) return 0; r.p += bitmapLen;
    }
    if (r.err) return 0;
    uint64_t imageCount = pvle_read(&r);
    if (r.err || imageCount > 65536) return 0;

    Img *imgs = (Img *)calloc(imageCount ? imageCount : 1, sizeof(Img));
    if (!imgs) return 0;

    size_t result = 0;
    sbuf st = {0};
    int setcap = (int)imageCount + 2;
    SE *set = (SE *)calloc(setcap, sizeof(SE));
    int nset = 0, ok = 1, kept = 0;
    uint64_t lastAddr = 0;
    if (!set) { free(imgs); return 0; }

    for (uint64_t j = 0; j < imageCount && ok; j++) {
        Img *im = &imgs[j];
        im->flags = pvle_read(&r);
        uint64_t delta = pvle_read(&r);
        im->absAddr = delta * pageSize + lastAddr; lastAddr = im->absAddr;
        if (im->flags & MF_UUID) { if (r.p + 16 > r.end) { ok = 0; break; } im->uuid = r.p; r.p += 16; }
        if (im->flags & MF_FILEID) { im->volumeIndex = pvle_read(&r); im->objectID = pvle_read(&r); }
        else if (im->flags & MF_FILEPATH) {
            uint64_t off = pvle_read(&r);
            if (off >= strSize) { ok = 0; break; }
            im->path = strTab + off;
        }
        if (r.err) { ok = 0; break; }
        im->restricted = is_restricted(im->path, im->absAddr) ? 1 : 0;
        if (!im->restricted) kept++;
    }

    // Nothing to hide (or parse failed): leave the live atlas untouched.
    if (ok && kept > 0 && kept != (int)imageCount) {
        // PHASE 1: build the complete new string table (cache path + kept paths)
        int64_t cacheNewOff = 0;
        if (hasCache && cacheHasPath) {
            const char *cp = (cachePathOff < strSize) ? (strTab + cachePathOff) : 0;
            if (!cp) ok = 0;
            else { int64_t o = st_intern(&st, set, &nset, setcap, cp); if (o < 0) ok = 0; else cacheNewOff = o; }
        }
        for (uint64_t j = 0; ok && j < imageCount; j++) {
            if (!imgs[j].restricted && (imgs[j].flags & MF_FILEPATH)) {
                int64_t o = st_intern(&st, set, &nset, setcap, imgs[j].path);
                if (o < 0) { ok = 0; break; }
                imgs[j].newOff = o;
            }
        }
        // PHASE 2: emit
        if (ok) {
            obuf ob = { out, 0, out_cap, 0 };
            uint8_t hdr[36]; memset(hdr, 0, 36);
            memcpy(hdr, &magic, 4); memcpy(hdr + 4, &version, 4);
            memcpy(hdr + 8, in + 8, 8);   // systemInfoAddress
            memcpy(hdr + 16, in + 16, 4); // systemInfoSize
            memcpy(hdr + 20, in + 20, 4); // genCount
            memcpy(hdr + 24, in + 24, 8); // timestamp
            bputn(&ob, hdr, 36);
            pvle_emit(processFlags, &ob); pvle_emit(platform, &ob);
            pvle_emit(initialImageCount, &ob); pvle_emit(dyldState, &ob);
            pvle_emit(volCount, &ob); bputn(&ob, volUUIDs, 16 * volCount);
            pvle_emit(st.n, &ob); bputn(&ob, st.d, st.n);
            if (hasCache) {
                pvle_emit(cacheFlags, &ob); pvle_emit(cacheAddr, &ob);
                if (cacheFlags & MF_UUID) bputn(&ob, cacheUuid, 16);
                if (cacheFlags & MF_FILEID) { pvle_emit(cacheVol, &ob); pvle_emit(cacheObj, &ob); }
                else if (cacheFlags & MF_FILEPATH) pvle_emit((uint64_t)cacheNewOff, &ob);
                pvle_emit(bitmapBits, &ob); bputn(&ob, bitmapPtr, bitmapLen);
            }
            pvle_emit((uint64_t)kept, &ob);
            lastAddr = 0;
            for (uint64_t j = 0; j < imageCount; j++) {
                Img *im = &imgs[j];
                if (im->restricted) continue;
                uint64_t delta = (im->absAddr - lastAddr) / pageSize; lastAddr = im->absAddr;
                pvle_emit(im->flags, &ob); pvle_emit(delta, &ob);
                if (im->flags & MF_UUID) bputn(&ob, im->uuid, 16);
                if (im->flags & MF_FILEID) { pvle_emit(im->volumeIndex, &ob); pvle_emit(im->objectID, &ob); }
                else if (im->flags & MF_FILEPATH) pvle_emit((uint64_t)im->newOff, &ob);
            }
            while ((ob.n % 16) != 0 && !ob.of) bput(&ob, 0);
            if (!ob.of && ob.n >= 40) {
                uint32_t newcrc = crc32c_zerofield(ob.d, ob.n);
                memcpy(ob.d + 32, &newcrc, 4);
                if (self_validate(ob.d, ob.n, kept, is_restricted)) result = ob.n;
            }
        }
    }

    free(st.d); free(set); free(imgs);
    return result;
}
