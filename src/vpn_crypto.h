#ifndef VPN_CRYPTO_H
#define VPN_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define VPN_KEY_SIZE       32
#define VPN_NONCE_SIZE     12
#define VPN_TAG_SIZE       16

/*
 * AES-256-GCM encryption.
 *
 * plaintext:
 *     Original IP packet.
 *
 * aad:
 *     VPN header. It is authenticated but not encrypted.
 *
 * nonce:
 *     Unique nonce for this packet.
 *
 * ciphertext:
 *     Encrypted IP packet.
 *
 * tag:
 *     GCM authentication tag.
 *
 * Returns:
 *     0  success
 *    -1  failure
 */
int vpn_encrypt(
    const unsigned char *key,

    const unsigned char *nonce,
    size_t nonce_len,

    const unsigned char *aad,
    size_t aad_len,

    const unsigned char *plaintext,
    size_t plaintext_len,

    unsigned char *ciphertext,

    unsigned char *tag
);


/*
 * AES-256-GCM decryption.
 *
 * Returns:
 *    >= 0  plaintext length
 *    -1    authentication/decryption failure
 */
int vpn_decrypt(
    const unsigned char *key,

    const unsigned char *nonce,
    size_t nonce_len,

    const unsigned char *aad,
    size_t aad_len,

    const unsigned char *ciphertext,
    size_t ciphertext_len,

    const unsigned char *tag,

    unsigned char *plaintext
);


/*
 * Generate a cryptographically secure random nonce.
 */
int vpn_generate_nonce(
    unsigned char *nonce,
    size_t nonce_len
);


/*
 * Load exactly 32 bytes of key from a file.
 */
int vpn_load_key(
    const char *path,
    unsigned char *key
);

#endif