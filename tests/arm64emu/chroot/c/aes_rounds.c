/* AESE, AESD, AESMC and AESIMC, the four steps AES is made of. Each result is
 * compared with one worked out here from the definition: the S-box as the
 * inverse in GF(2^8) and an affine map, the columns as a product of matrices,
 * a bit at a time.
 *
 *  - AESMC and AESIMC: every single bit, every value of a byte in every place,
 *    random states, and one undoes the other. The destination is the source in
 *    every second one.
 *  - AESE and AESD: every value of a byte in every place, under random keys.
 *  - Whole blocks: the example of FIPS 197 (appendix C.1), there and back, and
 *    2000 random ones there and back.
 *
 * REQUIRES: aes */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint8_t b[16]; } St;

static uint8_t sbox[256], inv_sbox[256];
static unsigned long made, wrong;

static uint8_t mul(uint8_t a, uint8_t b) {              /* modulo 0x11b */
    unsigned p = 0, x = a;
    for (int i = 0; i < 8; i++, x <<= 1)
        if (b >> i & 1) p ^= x;
    for (int i = 14; i >= 8; i--)
        if (p >> i & 1) p ^= 0x11bu << (i - 8);
    return (uint8_t)p;
}

static void make_sbox(void) {
    for (int a = 0; a < 256; a++) {
        unsigned v = 0, r;
        for (int b = 1; b < 256 && a; b++)
            if (mul((uint8_t)a, (uint8_t)b) == 1) v = (unsigned)b;
        r = v ^ v << 1 ^ v << 2 ^ v << 3 ^ v << 4;
        r = (r ^ r >> 8 ^ 0x63) & 0xff;
        sbox[a] = (uint8_t)r;
        inv_sbox[r] = (uint8_t)a;
    }
}

/* Row r of column c is byte 4c + r. */
static St columns(St s, const uint8_t m[4]) {
    St o;
    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++) {
            uint8_t v = 0;
            for (int k = 0; k < 4; k++) v ^= mul(m[(k - r) & 3], s.b[4 * c + k]);
            o.b[4 * c + r] = v;
        }
    return o;
}
static St mixed(St s)   { static const uint8_t m[4] = { 2, 3, 1, 1 };     return columns(s, m); }
static St unmixed(St s) { static const uint8_t m[4] = { 14, 11, 13, 9 }; return columns(s, m); }

static St subbed(St s, St k, int inv) {
    St o;
    for (int c = 0; c < 4; c++)
        for (int r = 0; r < 4; r++) {
            int from = 4 * ((inv ? c - r : c + r) & 3) + r;
            uint8_t v = s.b[from] ^ k.b[from];
            o.b[4 * c + r] = inv ? inv_sbox[v] : sbox[v];
        }
    return o;
}

#define ONE(op, s, o) __asm__ volatile(".arch armv8-a+crypto\n\t"             \
        "movi v3.16b, #0xa5\n\t" "ldr q1, %1\n\t"                             \
        op " v3.16b, v1.16b\n\t" "str q3, %0"                                 \
        : "=Q"(o) : "Q"(s) : "v1", "v3")
#define SAME(op, s, o) __asm__ volatile(".arch armv8-a+crypto\n\t"            \
        "ldr q1, %1\n\t" op " v1.16b, v1.16b\n\t" "str q1, %0"                \
        : "=Q"(o) : "Q"(s) : "v1")
#define KEYED(op, s, k, o) __asm__ volatile(".arch armv8-a+crypto\n\t"        \
        "ldr q1, %1\n\t" "ldr q2, %2\n\t"                                     \
        op " v1.16b, v2.16b\n\t" "str q1, %0"                                 \
        : "=Q"(o) : "Q"(s), "Q"(k) : "v1", "v2")

static St aesmc(St s)       { St o; if (made & 1) ONE("aesmc", s, o); else SAME("aesmc", s, o); return o; }
static St aesimc(St s)      { St o; if (made & 1) ONE("aesimc", s, o); else SAME("aesimc", s, o); return o; }
static St aese(St s, St k)  { St o; KEYED("aese", s, k, o); return o; }
static St aesd(St s, St k)  { St o; KEYED("aesd", s, k, o); return o; }

static void show(const char *name, St s) {
    printf("%s ", name);
    for (int i = 0; i < 16; i++) printf("%02x", s.b[i]);
    printf("\n");
}

static void check(const char *name, St in, St got, St want) {
    made++;
    if (!memcmp(&got, &want, sizeof got)) return;
    if (wrong++ < 5) { show(name, in); show("  is       ", got); show("  should be", want); }
}

static uint64_t seed = 88172645463325252u;
static St rnd(void) {
    St s;
    for (int i = 0; i < 16; i++) {
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        s.b[i] = (uint8_t)(seed >> 32);
    }
    return s;
}

static void mix(St s) {
    for (int twice = 0; twice < 2; twice++) {           /* made is odd and even */
        check("aesmc", s, aesmc(s), mixed(s));
        check("aesimc", s, aesimc(s), unmixed(s));
        check("aesimc of aesmc", s, aesimc(mixed(s)), s);
    }
}

static St xored(St a, St b) { for (int i = 0; i < 16; i++) a.b[i] ^= b.b[i]; return a; }

/* AES-128's eleven round keys. */
static void expand(St key, St rk[11]) {
    uint8_t w[176], rcon = 1;
    memcpy(w, &key, 16);
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4];
        memcpy(t, w + i - 4, 4);
        if (i % 16 == 0) {
            uint8_t f = t[0];
            t[0] = sbox[t[1]] ^ rcon; t[1] = sbox[t[2]]; t[2] = sbox[t[3]]; t[3] = sbox[f];
            rcon = mul(rcon, 2);
        }
        for (int k = 0; k < 4; k++) w[i + k] = w[i - 16 + k] ^ t[k];
    }
    memcpy(rk, w, 176);
}
static St encrypt(St s, const St rk[11]) {
    for (int i = 0; i < 9; i++) s = aesmc(aese(s, rk[i]));
    return xored(aese(s, rk[9]), rk[10]);
}
static St decrypt(St s, const St rk[11]) {              /* the equivalent inverse cipher */
    s = aesd(s, rk[10]);
    for (int i = 9; i > 0; i--) s = aesd(aesimc(s), aesimc(rk[i]));
    return xored(s, rk[0]);
}

int main(void) {
    static const St zero;
    St s, rk[11];
    make_sbox();
    for (int i = 0; i < 128; i++) { s = zero; s.b[i / 8] = (uint8_t)(1 << i % 8); mix(s); }
    for (int v = 0; v < 256; v++)
        for (int p = 0; p < 16; p++) { s = zero; s.b[p] = (uint8_t)v; mix(s); }
    for (int i = 0; i < 3000; i++) mix(rnd());
    printf("columns: %lu made, %lu wrong\n", made, wrong);

    for (int v = 0; v < 256; v++) {
        St k = rnd();
        for (int i = 0; i < 16; i++) s.b[i] = (uint8_t)(v + 17 * i) ^ k.b[i];
        check("aese", s, aese(s, k), subbed(s, k, 0));
        check("aesd", s, aesd(s, k), subbed(s, k, 1));
        s = rnd();
        check("aese", s, aese(s, k), subbed(s, k, 0));
        check("aesd", s, aesd(s, k), subbed(s, k, 1));
    }
    printf("boxes: %lu made, %lu wrong\n", made, wrong);

    for (int i = 0; i < 16; i++) { s.b[i] = (uint8_t)(i * 0x11); rk[0].b[i] = (uint8_t)i; }
    expand(rk[0], rk);
    St e = encrypt(s, rk);
    show("FIPS 197 C.1:", e);
    show("and back:    ", decrypt(e, rk));
    for (int i = 0; i < 2000; i++) {
        s = rnd();
        expand(rnd(), rk);
        check("block", s, decrypt(encrypt(s, rk), rk), s);
    }
    printf("blocks: %lu made, %lu wrong\n", made, wrong);
    return wrong != 0;
}
