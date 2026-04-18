// debug_kge.c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <openssl/md5.h>
#include <time.h>
#define HEADER_SIZE 0x3c
static const uint8_t kgm_magic[] = {
    0x7C,0xD5,0x32,0xEB,0x86,0x02,0x7F,0x4B,
    0xA8,0xAF,0xA6,0x8E,0x0F,0xFF,0x99,0x14
};
static const uint8_t vpr_magic[] = {
    0x05,0x28,0xBC,0x96,0xE9,0xE4,0x5A,0x43,
    0x91,0xAA,0xBD,0xD0,0x7A,0xF5,0x36,0x31
};
static const uint8_t slot_key_v3[] = {0x6C,0x2C,0x2F,0x27};

void kugou_md5(const uint8_t *in, size_t len, uint8_t out[16]) {
    uint8_t d[16];
    MD5(in, len, d);
    for (int i = 0; i < 16; i += 2) {
        out[i]   = d[14 - i];
        out[i+1] = d[15 - i];
    }
}

uint8_t xor_collapse(uint32_t x) {
    return (x & 0xFF) ^ ((x>>8)&0xFF) ^ ((x>>16)&0xFF) ^ ((x>>24)&0xFF);
}

void decrypt(uint8_t *data, int len, int off, const uint8_t slot[16], const uint8_t file[17]) {
    for (int i = 0; i < len; i++) {
        int pos = off + i;
        data[i] ^= file[pos % 17];
        data[i] ^= (data[i] << 4) & 0xFF;
        data[i] ^= slot[pos % 16];
        data[i] ^= xor_collapse(pos);
    }
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "Usage: %s file.kge\n", argv[0]); return 1; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 1; }

    uint8_t h[HEADER_SIZE];
    if (fread(h, 1, HEADER_SIZE, f) != HEADER_SIZE) {
        fprintf(stderr, "short header\n"); fclose(f); return 1;
    }

    printf("Magic: ");
    for (int i=0;i<16;i++) printf("%02x", h[i]); printf("\n");

    uint32_t off = *(uint32_t*)(h+0x10);
    uint32_t ver = *(uint32_t*)(h+0x14);
    uint32_t slot= *(uint32_t*)(h+0x18);
    printf("audio_offset=%u (0x%x), crypto_version=%u, crypto_slot=%u\n", off, off, ver, slot);

    uint8_t key[16];
    memcpy(key, h+0x2C, 16);
    printf("crypto_key: "); for(int i=0;i<16;i++) printf("%02x",key[i]); printf("\n");

    if (ver != 3 || slot != 1) {
        fprintf(stderr, "unsupported ver/slot\n"); fclose(f); return 1;
    }

    uint8_t slot_box[16], file_box[17];
    kugou_md5(slot_key_v3, 4, slot_box);
    kugou_md5(key, 16, file_box);
    file_box[16] = 0x6B;

    printf("slot_box: "); for(int i=0;i<16;i++) printf("%02x",slot_box[i]); printf("\n");
    printf("file_box: "); for(int i=0;i<17;i++) printf("%02x",file_box[i]); printf("\n");

    fseek(f, off, SEEK_SET);
    uint8_t buf[256];
    size_t n = fread(buf, 1, 256, f);
    if (n < 256) memset(buf+n, 0, 256-n);
    decrypt(buf, 256, 0, slot_box, file_box);

    printf("\nDecrypted first 256 bytes:\n");
    for (int i=0;i<256;i++) {
        if (i%16==0) printf("%04x: ", i);
        printf("%02x ", buf[i]);
        if (i%16==15) printf("\n");
    }
    fclose(f);
    return 0;
}

