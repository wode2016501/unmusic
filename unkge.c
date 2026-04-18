// umkge_fixed.c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <openssl/md5.h>
#include <time.h>
#define KGM_HEADER_SIZE 0x3c

static const uint8_t kgm_magic[] = {
    0x7C,0xD5,0x32,0xEB,0x86,0x02,0x7F,0x4B,
    0xA8,0xAF,0xA6,0x8E,0x0F,0xFF,0x99,0x14
};
static const uint8_t vpr_magic[] = {
    0x05,0x28,0xBC,0x96,0xE9,0xE4,0x5A,0x43,
    0x91,0xAA,0xBD,0xD0,0x7A,0xF5,0x36,0x31
};
static const uint8_t slot_key_v3[] = {0x6C,0x2C,0x2F,0x27};

// 完全按照 Go 的 kugouMD5 实现
static void kugou_md5(const uint8_t *input, size_t len, uint8_t output[16]) {
    uint8_t digest[16];
    MD5(input, len, digest);
    for (int i = 0; i < 16; i += 2) {
        output[i]   = digest[14 - i];
        output[i+1] = digest[15 - i];
    }
}

static uint8_t xor_collapse_u32(uint32_t x) {
    return (x & 0xFF) ^ ((x >> 8) & 0xFF) ^ ((x >> 16) & 0xFF) ^ ((x >> 24) & 0xFF);
}

static void kgm_v3_decrypt(uint8_t *data, int len, int offset,
                           const uint8_t slot_box[16],
                           const uint8_t file_box[17]) {
    for (int i = 0; i < len; i++) {
        int pos = offset + i;
        uint8_t b = data[i];
        b ^= file_box[pos % 17];
        b ^= (b << 4) & 0xFF;
        b ^= slot_box[pos % 16];
        b ^= xor_collapse_u32(pos);
        data[i] = b;
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s input.kge\n", argv[0]);
        return 1;
    }

    FILE *fin = fopen(argv[1], "rb");
    if (!fin) {
        perror("fopen");
        return 1;
    }

    uint8_t header[KGM_HEADER_SIZE];
    if (fread(header, 1, KGM_HEADER_SIZE, fin) != KGM_HEADER_SIZE) {
        fprintf(stderr, "Failed to read header\n");
        fclose(fin);
        return 1;
    }

    if (memcmp(header, kgm_magic, 16) != 0 && memcmp(header, vpr_magic, 16) != 0) {
        fprintf(stderr, "Invalid magic\n");
        fclose(fin);
        return 1;
    }

    uint32_t audio_offset = *(uint32_t*)(header + 0x10);
    uint32_t crypto_version = *(uint32_t*)(header + 0x14);
    uint32_t crypto_slot = *(uint32_t*)(header + 0x18);
    uint8_t crypto_key[16];
    memcpy(crypto_key, header + 0x2C, 16);

    printf("audio_offset=%u, version=%u, slot=%u\n", audio_offset, crypto_version, crypto_slot);
    printf("crypto_key: "); for (int i=0;i<16;i++) printf("%02x", crypto_key[i]); printf("\n");

    if (crypto_version != 3 || crypto_slot != 1) {
        fprintf(stderr, "Unsupported version/slot\n");
        fclose(fin);
        return 1;
    }

    uint8_t slot_box[16];
    kugou_md5(slot_key_v3, sizeof(slot_key_v3), slot_box);
    uint8_t file_box[17];
    kugou_md5(crypto_key, 16, file_box);
    file_box[16] = 0x6B;

    fseek(fin, audio_offset, SEEK_SET);

    // 读取并解密前 512 字节，输出到文件以便分析
    uint8_t buf[512];
    size_t n = fread(buf, 1, 512, fin);
    kgm_v3_decrypt(buf, n, 0, slot_box, file_box);

    // 输出到 stdout 以便查看
    printf("Decrypted first 256 bytes:\n");
    for (int i = 0; i < 256; i++) {
        if (i % 16 == 0) printf("%04x: ", i);
        printf("%02x ", buf[i]);
        if (i % 16 == 15) printf("\n");
    }

    // 尝试写入完整解密文件
    char out_path[1024];
    strcpy(out_path, argv[1]);
    char *dot = strrchr(out_path, '.');
    if (dot) *dot = '\0';
    strcat(out_path, ".mp3");  // 先强制 .mp3

    FILE *fout = fopen(out_path, "wb");
    if (!fout) {
        perror("fopen output");
        fclose(fin);
        return 1;
    }

    // 写入已解密的 512 字节
    fwrite(buf, 1, n, fout);
    int offset = n;
    while ((n = fread(buf, 1, sizeof(buf), fin)) > 0) {
        kgm_v3_decrypt(buf, n, offset, slot_box, file_box);
        fwrite(buf, 1, n, fout);
        offset += n;
    }

    fclose(fout);
    fclose(fin);
    printf("\nDecrypted to %s\n", out_path);
    return 0;
}

