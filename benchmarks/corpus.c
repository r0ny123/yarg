/* Variant corpus: routines of the kind found in loaders and stealers.
   LAYOUT shifts every address, KEYS changes constants, STACK changes frame sizes. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define NI __attribute__((noinline))
#ifdef KEYS
#define K1 0x5A17C3E9u
#define K2 0x1F2E3D4Cu
#define SEED 0x00C0FFEEu
#define XK 0x7B
#define DELTA 0x9E3779B9u
#else
#define K1 0x13579BDFu
#define K2 0x2468ACE0u
#define SEED 0x12345678u
#define XK 0x4D
#define DELTA 0x9E3779B9u
#endif
#ifdef STACK
#define PAD 512
#else
#define PAD 16
#endif
#ifdef LAYOUT
static uint8_t filler_data[9000] = {1, 2, 3};
NI int filler_a(int x) { for (int i = 0; i < 37; i++) x = x * 33 + filler_data[i % 9000]; return x; }
NI int filler_b(const char *s) { int n = 0; while (*s) n += (*s++ == '/'); return n + filler_a(n); }
NI void filler_c(uint8_t *p, int n) { for (int i = 0; i < n; i++) p[i] = (uint8_t)(p[i] * 7 + filler_data[i % 100]); }
#endif
typedef struct { uint8_t s[256]; uint8_t i, j; } rc4_t;
typedef struct { uint32_t magic; uint16_t port; uint16_t flags; char host[64]; uint8_t key[16]; uint32_t sleep_ms; } config_t;
static uint32_t crc_table[256];
static config_t g_config;
static uint32_t g_state = SEED;
#ifdef LAYOUT
static char extra_strings[4][40] = {"alpha", "beta", "gamma", "delta"};
#endif
NI void rc4_init(rc4_t *c, const uint8_t *key, size_t len) {
    volatile uint8_t pad[PAD]; pad[0] = 0;
    for (int i = 0; i < 256; i++) c->s[i] = (uint8_t)i;
    uint8_t j = 0;
    for (int i = 0; i < 256; i++) { j = (uint8_t)(j + c->s[i] + key[i % len]); uint8_t t = c->s[i]; c->s[i] = c->s[j]; c->s[j] = t; }
    c->i = c->j = pad[0];
}
NI void rc4_crypt(rc4_t *c, uint8_t *buf, size_t len) {
    for (size_t n = 0; n < len; n++) { c->i++; c->j = (uint8_t)(c->j + c->s[c->i]); uint8_t t = c->s[c->i]; c->s[c->i] = c->s[c->j]; c->s[c->j] = t; buf[n] ^= c->s[(uint8_t)(c->s[c->i] + c->s[c->j])]; }
}
NI void crc32_init(void) {
    for (uint32_t i = 0; i < 256; i++) { uint32_t c = i; for (int k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1); crc_table[i] = c; }
}
NI uint32_t crc32_calc(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu; while (n--) c = crc_table[(c ^ *p++) & 0xFF] ^ (c >> 8); return ~c;
}
NI uint32_t hash_djb2(const char *s) { uint32_t h = 5381; int c; while ((c = (unsigned char)*s++)) h = ((h << 5) + h) + (uint32_t)c; return h ^ K1; }
NI uint32_t hash_fnv1a(const uint8_t *p, size_t n) { uint32_t h = 0x811C9DC5u; while (n--) { h ^= *p++; h *= 0x01000193u; } return h; }
NI uint32_t hash_ror13(const char *s) { uint32_t h = 0; while (*s) { h = (h >> 13) | (h << 19); h += (uint32_t)(unsigned char)*s++; } return h + K2; }
NI void xor_decode(uint8_t *p, size_t n, uint8_t key) {
    volatile uint8_t pad[PAD]; pad[1] = key;
    for (size_t i = 0; i < n; i++) { p[i] ^= (uint8_t)(pad[1] + (uint8_t)i); p[i] = (uint8_t)((p[i] << 3) | (p[i] >> 5)); p[i] ^= XK; }
}
NI void tea_encrypt(uint32_t v[2], const uint32_t k[4]) {
    uint32_t v0 = v[0], v1 = v[1], sum = 0;
    for (int i = 0; i < 32; i++) { sum += DELTA; v0 += ((v1 << 4) + k[0]) ^ (v1 + sum) ^ ((v1 >> 5) + k[1]); v1 += ((v0 << 4) + k[2]) ^ (v0 + sum) ^ ((v0 >> 5) + k[3]); }
    v[0] = v0; v[1] = v1;
}
static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
NI size_t base64_encode(const uint8_t *in, size_t n, char *out) {
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16; if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8; if (i + 2 < n) v |= in[i + 2];
        out[o++] = b64[(v >> 18) & 63]; out[o++] = b64[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? b64[(v >> 6) & 63] : '='; out[o++] = (i + 2 < n) ? b64[v & 63] : '=';
    }
    out[o] = 0; return o;
}
NI uint32_t lcg_next(void) { g_state = g_state * 1664525u + 1013904223u; return g_state >> 8; }
NI const uint8_t *mem_find(const uint8_t *h, size_t hn, const uint8_t *n, size_t nn) {
    if (!nn || hn < nn) return 0;
    for (size_t i = 0; i + nn <= hn; i++) { if (h[i] == n[0] && !memcmp(h + i, n, nn)) return h + i; }
    return 0;
}
NI int config_parse(const uint8_t *blob, size_t n, config_t *out) {
    volatile char scratch[PAD]; scratch[2] = 0;
    if (n < sizeof(config_t)) return -1;
    memcpy(out, blob, sizeof(config_t));
    if (out->magic != (0xC0DE0000u | (K1 & 0xFFFF))) return -2;
    if (out->port == 0 || out->port > 60000) return -3;
    out->host[63] = scratch[2];
    for (int i = 0; i < 16; i++) out->key[i] ^= (uint8_t)(XK + i);
    if (out->sleep_ms < 100) out->sleep_ms = 100;
    return (int)strlen(out->host);
}
NI int dispatch(int cmd, uint8_t *buf, size_t n) {
    switch (cmd) {
    case 1: xor_decode(buf, n, XK); return 1;
    case 2: return (int)crc32_calc(buf, n);
    case 3: return (int)hash_fnv1a(buf, n);
    case 4: { rc4_t c; rc4_init(&c, g_config.key, 16); rc4_crypt(&c, buf, n); return 4; }
    case 7: return (int)lcg_next();
    case 9: g_config.sleep_ms += 250; return (int)g_config.sleep_ms;
    default: return -1;
    }
}
NI void hex_encode(const uint8_t *in, size_t n, char *out) {
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2 * i] = d[in[i] >> 4]; out[2 * i + 1] = d[in[i] & 15]; }
    out[2 * n] = 0;
}
NI uint16_t ip_checksum(const uint16_t *p, size_t words) { uint32_t s = 0; while (words--) s += *p++; while (s >> 16) s = (s & 0xFFFF) + (s >> 16); return (uint16_t)~s; }
int main(int argc, char **argv) {
    uint8_t buf[256]; char out[600]; rc4_t c; uint32_t v[2] = {1, 2}; uint32_t k[4] = {K1, K2, SEED, 4};
    for (int i = 0; i < 256; i++) buf[i] = (uint8_t)(i ^ argc);
    crc32_init(); rc4_init(&c, buf, 16); rc4_crypt(&c, buf, 64); tea_encrypt(v, k);
    base64_encode(buf, 100, out); hex_encode(buf, 32, out);
    int r = dispatch(argc, buf, 64) + config_parse(buf, 256, &g_config);
#ifdef LAYOUT
    r += filler_b(argv[0]); filler_c(buf, 32); r += extra_strings[argc & 3][0];
#endif
    printf("%u %u %u %u %p %d %u %s\n", hash_djb2(argv[0]), hash_ror13(argv[0]), crc32_calc(buf, 64), v[0] ^ lcg_next(),
           (void *)mem_find(buf, 256, buf + 9, 4), r, ip_checksum((uint16_t *)buf, 20), out);
    return 0;
}
