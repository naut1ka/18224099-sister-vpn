#include "vpn_crypto.h"

#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/rand.h>


int vpn_generate_nonce(
    unsigned char *nonce,
    size_t nonce_len
)
{
    if (nonce == NULL) {
        return -1;
    }

    if (nonce_len != VPN_NONCE_SIZE) {
        return -1;
    }

    /*
     * RAND_bytes() uses OpenSSL's CSPRNG.
     *
     * For GCM we need a unique nonce for every packet.
     */
    if (RAND_bytes(
        nonce,
        (int)nonce_len
    ) != 1) {
        return -1;
    }

    return 0;
}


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
)
{
    EVP_CIPHER_CTX *ctx = NULL;

    int len = 0;
    int ciphertext_len = 0;

    int result = -1;


    if (key == NULL ||
        nonce == NULL ||
        plaintext == NULL ||
        ciphertext == NULL ||
        tag == NULL) {

        return -1;
    }


    if (nonce_len != VPN_NONCE_SIZE) {
        return -1;
    }


    /*
     * Allocate an OpenSSL cipher context.
     */
    ctx = EVP_CIPHER_CTX_new();

    if (ctx == NULL) {
        return -1;
    }


    /*
     * Initialize AES-256-GCM.
     */
    if (EVP_EncryptInit_ex(
        ctx,
        EVP_aes_256_gcm(),
        NULL,
        NULL,
        NULL
    ) != 1) {
        goto cleanup;
    }


    /*
     * Tell GCM that our nonce is 12 bytes.
     */
    if (EVP_CIPHER_CTX_ctrl(
        ctx,
        EVP_CTRL_GCM_SET_IVLEN,
        (int)nonce_len,
        NULL
    ) != 1) {
        goto cleanup;
    }


    /*
     * Set key + nonce.
     */
    if (EVP_EncryptInit_ex(
        ctx,
        NULL,
        NULL,
        key,
        nonce
    ) != 1) {
        goto cleanup;
    }


    /*
     * Add Additional Authenticated Data.
     *
     * The VPN header is NOT encrypted,
     * but it IS authenticated.
     */
    if (aad != NULL && aad_len > 0) {

        if (EVP_EncryptUpdate(
            ctx,
            NULL,
            &len,
            aad,
            (int)aad_len
        ) != 1) {
            goto cleanup;
        }
    }


    /*
     * Encrypt plaintext IP packet.
     */
    if (plaintext_len > 0) {

        if (EVP_EncryptUpdate(
            ctx,
            ciphertext,
            &len,
            plaintext,
            (int)plaintext_len
        ) != 1) {
            goto cleanup;
        }

        ciphertext_len = len;
    }


    /*
     * Finalize encryption.
     *
     * GCM normally does not add padding.
     */
    if (EVP_EncryptFinal_ex(
        ctx,
        ciphertext + ciphertext_len,
        &len
    ) != 1) {
        goto cleanup;
    }

    ciphertext_len += len;


    /*
     * Retrieve 16-byte authentication tag.
     */
    if (EVP_CIPHER_CTX_ctrl(
        ctx,
        EVP_CTRL_GCM_GET_TAG,
        VPN_TAG_SIZE,
        tag
    ) != 1) {
        goto cleanup;
    }


    /*
     * Encryption succeeded.
     *
     * ciphertext_len should equal plaintext_len
     * for GCM.
     */
    if (ciphertext_len != (int)plaintext_len) {
        goto cleanup;
    }


    result = 0;


cleanup:

    EVP_CIPHER_CTX_free(ctx);

    return result;
}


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
)
{
    EVP_CIPHER_CTX *ctx = NULL;

    int len = 0;
    int plaintext_len = 0;

    int result = -1;


    if (key == NULL ||
        nonce == NULL ||
        ciphertext == NULL ||
        tag == NULL ||
        plaintext == NULL) {

        return -1;
    }


    if (nonce_len != VPN_NONCE_SIZE) {
        return -1;
    }


    /*
     * Create cipher context.
     */
    ctx = EVP_CIPHER_CTX_new();

    if (ctx == NULL) {
        return -1;
    }


    /*
     * Initialize AES-256-GCM.
     */
    if (EVP_DecryptInit_ex(
        ctx,
        EVP_aes_256_gcm(),
        NULL,
        NULL,
        NULL
    ) != 1) {
        goto cleanup;
    }


    /*
     * Set nonce length.
     */
    if (EVP_CIPHER_CTX_ctrl(
        ctx,
        EVP_CTRL_GCM_SET_IVLEN,
        (int)nonce_len,
        NULL
    ) != 1) {
        goto cleanup;
    }


    /*
     * Set key + nonce.
     */
    if (EVP_DecryptInit_ex(
        ctx,
        NULL,
        NULL,
        key,
        nonce
    ) != 1) {
        goto cleanup;
    }


    /*
     * Authenticate VPN header.
     */
    if (aad != NULL && aad_len > 0) {

        if (EVP_DecryptUpdate(
            ctx,
            NULL,
            &len,
            aad,
            (int)aad_len
        ) != 1) {
            goto cleanup;
        }
    }


    /*
     * Decrypt ciphertext.
     */
    if (ciphertext_len > 0) {

        if (EVP_DecryptUpdate(
            ctx,
            plaintext,
            &len,
            ciphertext,
            (int)ciphertext_len
        ) != 1) {
            goto cleanup;
        }

        plaintext_len = len;
    }


    /*
     * Set authentication tag BEFORE finalization.
     *
     * EVP_DecryptFinal_ex() will return failure
     * if the tag does not match.
     */
    if (EVP_CIPHER_CTX_ctrl(
        ctx,
        EVP_CTRL_GCM_SET_TAG,
        VPN_TAG_SIZE,
        (void *)tag
    ) != 1) {
        goto cleanup;
    }


    /*
     * Authentication happens here.
     */
    if (EVP_DecryptFinal_ex(
        ctx,
        plaintext + plaintext_len,
        &len
    ) != 1) {

        /*
         * Authentication failed.
         *
         * Do NOT use the plaintext.
         */
        result = -1;

        goto cleanup;
    }


    plaintext_len += len;

    result = plaintext_len;


cleanup:

    EVP_CIPHER_CTX_free(ctx);

    return result;
}


int vpn_load_key(
    const char *path,
    unsigned char *key
)
{
    FILE *file;

    size_t n;


    if (path == NULL || key == NULL) {
        return -1;
    }


    file = fopen(
        path,
        "rb"
    );

    if (file == NULL) {
        perror("fopen key");
        return -1;
    }


    /*
     * Read exactly 32 bytes.
     */
    n = fread(
        key,
        1,
        VPN_KEY_SIZE,
        file
    );


    if (n != VPN_KEY_SIZE) {

        fprintf(
            stderr,
            "Key file must contain exactly %d bytes\n",
            VPN_KEY_SIZE
        );

        fclose(file);

        return -1;
    }


    /*
     * Make sure the file doesn't contain
     * additional bytes.
     */
    int extra = fgetc(file);

    if (extra != EOF) {

        fprintf(
            stderr,
            "Key file is larger than %d bytes\n",
            VPN_KEY_SIZE
        );

        fclose(file);

        return -1;
    }


    fclose(file);

    return 0;
}