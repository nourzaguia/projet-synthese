#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_KEY_SIZE             32
#define GCM_NONCE_SIZE           12
#define GCM_TAG_SIZE             16
#define PBKDF2_SALT_SIZE         16
#define PBKDF2_ITERATIONS        600000ULL
#define ENVELOPE_VERSION         1

/*
 * Output format:
 *
 *   byte 0:       format version
 *   bytes 1-16:   PBKDF2 salt
 *   bytes 17-28:  AES-GCM nonce
 *   bytes 29-44:  AES-GCM authentication tag
 *   remaining:    ciphertext
 *
 * The salt, nonce, tag, and ciphertext are not secrets and must all be
 * retained to decrypt and authenticate the value later.
 */

static void printBytesLine(const BYTE *data, size_t dataLen)
{
    size_t i;

    for (i = 0; i < dataLen; ++i)
    {
        printf("%02X", (unsigned int)data[i]);
    }

    putchar('\n');
}

void M09_bUse(const char *cryptoKey, size_t cryptoKeyLen)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE hSha256 = NULL;
    BCRYPT_ALG_HANDLE hAes = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    NTSTATUS status;
    DWORD bytesReturned = 0;
    DWORD keyObjectLength = 0;
    ULONG ciphertextLen = 0;

    BYTE salt[PBKDF2_SALT_SIZE];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE tag[GCM_TAG_SIZE];
    BYTE derivedKey[AES_KEY_SIZE];

    BYTE ciphertext[sizeof(plaintext) - 1];

    BYTE envelope[
        1 +
        PBKDF2_SALT_SIZE +
        GCM_NONCE_SIZE +
        GCM_TAG_SIZE +
        sizeof(ciphertext)
    ];

    BYTE *keyObject = NULL;
    size_t offset = 0;
    int succeeded = 0;

    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(envelope, sizeof(envelope));
    SecureZeroMemory(&authInfo, sizeof(authInfo));

    if (cryptoKey == NULL ||
        cryptoKeyLen == 0 ||
        cryptoKeyLen > ULONG_MAX)
    {
        fprintf(stderr, "Invalid encryption password.\n");
        goto cleanup;
    }

    /*
     * Generate a new salt for every password-derived key. The salt does not
     * need to be secret, but it must be retained with the ciphertext.
     */
    status = BCryptGenRandom(
        NULL,
        salt,
        (ULONG)sizeof(salt),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        fprintf(stderr, "Unable to generate a PBKDF2 salt.\n");
        goto cleanup;
    }

    /*
     * A 96-bit nonce is the conventional nonce size for AES-GCM.
     * A fresh nonce is generated for every encryption.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        fprintf(stderr, "Unable to generate an AES-GCM nonce.\n");
        goto cleanup;
    }

    /*
     * Open SHA-256 as an HMAC provider so it can be used by PBKDF2.
     */
    status = BCryptOpenAlgorithmProvider(
        &hSha256,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!BCRYPT_SUCCESS(status))
    {
        fprintf(stderr, "Unable to initialize HMAC-SHA-256.\n");
        goto cleanup;
    }

    /*
     * Derive an AES-256 key using a salted and deliberately expensive KDF.
     */
    status = BCryptDeriveKeyPBKDF2(
        hSha256,
        (PUCHAR)cryptoKey,
        (ULONG)cryptoKeyLen,
        salt,
        (ULONG)sizeof(salt),
        PBKDF2_ITERATIONS,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        fprintf(stderr, "Unable to derive the encryption key.\n");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &hAes,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        fprintf(stderr, "Unable to initialize AES.\n");
        goto cleanup;
    }

    status = BCryptSetProperty(
        hAes,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        fprintf(stderr, "Unable to enable AES-GCM mode.\n");
        goto cleanup;
    }

    /*
     * Obtain the provider-specific amount of memory required for the
     * symmetric key object.
     */
    status = BCryptGetProperty(
        hAes,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &bytesReturned,
        0);

    if (!BCRYPT_SUCCESS(status) || keyObjectLength == 0)
    {
        fprintf(stderr, "Unable to determine AES key object size.\n");
        goto cleanup;
    }

    keyObject = (BYTE *)malloc(keyObjectLength);
    if (keyObject == NULL)
    {
        fprintf(stderr, "Unable to allocate AES key object.\n");
        goto cleanup;
    }

    SecureZeroMemory(keyObject, keyObjectLength);

    status = BCryptGenerateSymmetricKey(
        hAes,
        &hKey,
        keyObject,
        keyObjectLength,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        fprintf(stderr, "Unable to create the AES key.\n");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = tag;
    authInfo.cbTag = (ULONG)sizeof(tag);

    /*
     * GCM encrypts and authenticates the plaintext. No padding flag is used;
     * GCM ciphertext has the same length as its plaintext.
     */
    status = BCryptEncrypt(
        hKey,
        (PUCHAR)plaintext,
        (ULONG)(sizeof(plaintext) - 1),
        &authInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLen,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        fprintf(stderr, "AES-GCM encryption failed.\n");
        goto cleanup;
    }

    if (ciphertextLen != sizeof(ciphertext))
    {
        fprintf(stderr, "AES-GCM returned an unexpected ciphertext size.\n");
        goto cleanup;
    }

    /*
     * Construct a self-contained, versioned output envelope.
     */
    envelope[offset++] = ENVELOPE_VERSION;

    memcpy(envelope + offset, salt, sizeof(salt));
    offset += sizeof(salt);

    memcpy(envelope + offset, nonce, sizeof(nonce));
    offset += sizeof(nonce);

    memcpy(envelope + offset, tag, sizeof(tag));
    offset += sizeof(tag);

    memcpy(envelope + offset, ciphertext, ciphertextLen);
    offset += ciphertextLen;

    printBytesLine(envelope, offset);
    succeeded = 1;

cleanup:
    if (hKey != NULL)
    {
        BCryptDestroyKey(hKey);
        hKey = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        free(keyObject);
        keyObject = NULL;
    }

    if (hAes != NULL)
    {
        BCryptCloseAlgorithmProvider(hAes, 0);
        hAes = NULL;
    }

    if (hSha256 != NULL)
    {
        BCryptCloseAlgorithmProvider(hSha256, 0);
        hSha256 = NULL;
    }

    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(envelope, sizeof(envelope));
    SecureZeroMemory(&authInfo, sizeof(authInfo));

    if (!succeeded)
    {
        fprintf(stderr, "No ciphertext was produced.\n");
    }
}
