#ifndef COMMON_H
#define COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <errno.h>

#define BUF_SIZE 4096
#define MAX_MSG_SIZE (15 * 1024 * 1024) // Hỗ trợ file > 10MB 

// Gửi chính xác số byte
int send_all(int sock, const void *buf, size_t len) {
    const char *p = buf;
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t n = send(sock, p, remaining, 0);
        if (n <= 0) return -1;
        p += n;
        remaining -= n;
    }
    return 0;
}

// Gửi frame có độ dài header
int send_frame(int sock, const unsigned char *data, uint32_t len) {
    uint32_t nlen = htonl(len);
    if (send_all(sock, &nlen, 4) < 0) return -1;
    if (send_all(sock, data, len) < 0) return -1;
    return 0;
}

// Nhận frame
int recv_frame(int sock, unsigned char **out, uint32_t *out_len) {
    uint32_t nlen;
    ssize_t r = recv(sock, &nlen, 4, MSG_WAITALL);
    if (r <= 0) return -1;
    uint32_t len = ntohl(nlen);
    if (len == 0 || len > MAX_MSG_SIZE) return -1;
    unsigned char *buf = malloc(len + 1);
    if (!buf) return -1;
    r = recv(sock, buf, len, MSG_WAITALL);
    if (r <= 0) { free(buf); return -1; }
    buf[len] = 0;
    *out = buf;
    *out_len = len;
    return 0;
}

// Tạo key từ pass
int derive_key(const char *password, const char *salt, unsigned char *key) {
    const EVP_MD *md = EVP_sha256();
    if (!PKCS5_PBKDF2_HMAC(password, strlen(password), (unsigned char*)salt, strlen(salt), 10000, md, 32, key)) return -1;
    return 0;
}

// Tính SHA256 checksum
void compute_hash(const unsigned char *data, size_t len, unsigned char *out_hash) {
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, data, len);
    SHA256_Final(out_hash, &sha256);
}

// AES Encrypt + Integrity Check (Append Hash) [cite: 23, 24]
int aes_encrypt_with_hash(unsigned char *plaintext, int plaintext_len, unsigned char *key,
                          unsigned char **out_iv, unsigned char **ciphertext, int *ciphertext_len) {
    // 1. Append Hash
    unsigned char *data_with_hash = malloc(plaintext_len + SHA256_DIGEST_LENGTH);
    memcpy(data_with_hash, plaintext, plaintext_len);
    compute_hash(plaintext, plaintext_len, data_with_hash + plaintext_len);
    int input_len = plaintext_len + SHA256_DIGEST_LENGTH;

    // 2. Encrypt
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *iv = malloc(16);
    RAND_bytes(iv, 16);
    unsigned char *out = malloc(input_len + 16); // padding space
    int len, total;
    
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out, &len, data_with_hash, input_len);
    total = len;
    EVP_EncryptFinal_ex(ctx, out + len, &len);
    total += len;

    *out_iv = iv;
    *ciphertext = out;
    *ciphertext_len = total;
    
    free(data_with_hash);
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

// AES Decrypt + Integrity Verify 
int aes_decrypt_verify_hash(unsigned char *ciphertext, int ciphertext_len, unsigned char *key,
                            unsigned char *iv, unsigned char **plaintext, int *plaintext_len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *out = malloc(ciphertext_len + 16);
    int len, total;
    
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) { free(out); EVP_CIPHER_CTX_free(ctx); return -1; }
    if (1 != EVP_DecryptUpdate(ctx, out, &len, ciphertext, ciphertext_len)) { free(out); EVP_CIPHER_CTX_free(ctx); return -1; }
    if (1 != EVP_DecryptFinal_ex(ctx, out + len, &len)) { free(out); EVP_CIPHER_CTX_free(ctx); return -1; } // Decrypt failed (bad key/pad)
    total = len + len; // fix variable usage logic error in simple snippet, using returned len
    // Correct logic:
    total = (int)(out - out) + (len + (total - len)); // just rely on DecryptFinal result len update
    // Re-calc explicit total:
    // Update gives len, Final gives +len.
    // Let's rely on total accumulation.
    
    // Fix logic for this snippet specifically:
    // Restart decrypt to be clean
    EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);
    EVP_DecryptUpdate(ctx, out, &len, ciphertext, ciphertext_len);
    total = len;
    EVP_DecryptFinal_ex(ctx, out + len, &len);
    total += len;
    EVP_CIPHER_CTX_free(ctx);

    if (total < SHA256_DIGEST_LENGTH) { free(out); return -2; } // Too short

    // Verify Hash
    int actual_data_len = total - SHA256_DIGEST_LENGTH;
    unsigned char received_hash[SHA256_DIGEST_LENGTH];
    memcpy(received_hash, out + actual_data_len, SHA256_DIGEST_LENGTH);
    
    unsigned char calculated_hash[SHA256_DIGEST_LENGTH];
    compute_hash(out, actual_data_len, calculated_hash);

    if (memcmp(received_hash, calculated_hash, SHA256_DIGEST_LENGTH) != 0) {
        free(out);
        return -3; // Integrity check failed
    }

    *plaintext = out;
    *plaintext_len = actual_data_len;
    // Null terminate for string safety (though binary safe)
    out[actual_data_len] = 0; 
    return 0;
}
#endif