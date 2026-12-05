#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_KEY_SIZE_BYTES  32
#define PBKDF2_SALT_SIZE    16
#define GCM_NONCE_SIZE      12
#define GCM_TAG_SIZE        16

/*
 * This value must be stored with the encrypted data in a real file/message
 * format so that the same derivation parameters are available for decryption.
 */
#define PBKDF2_ITERATIONS 600000ULL

int M02_bUse(const char *cryptoKey)
{
    BCRYPT_ALG_HANDLE hashAlgorithm = NULL;
    BCRYPT_ALG_HANDLE aesAlgorithm = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authenticationInfo;
    BCRYPT_AUTH_TAG_LENGTHS_STRUCT tagLengths;

    NTSTATUS status;
    ULONG bytesReturned = 0;
    ULONG keyObjectLength = 0;
    ULONG encryptedLength = 0;

    PUCHAR keyObject = NULL;

    BYTE salt[PBKDF2_SALT_SIZE];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE derivedKey[AES_KEY_SIZE_BYTES];
    BYTE authenticationTag[GCM_TAG_SIZE];

    char plaintext[] = "String to be encrypted";
    BYTE ciphertext[sizeof(plaintext) - 1];

    size_t passwordLength;
    int success = 0;

    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(&tagLengths, sizeof(tagLengths));

    if (cryptoKey == NULL)
    {
        printLine("Encryption password is NULL");
        goto cleanup;
    }

    passwordLength = strlen(cryptoKey);

    if (passwordLength < 12 || passwordLength > ULONG_MAX)
    {
        printLine("Invalid encryption password length");
        goto cleanup;
    }

    /*
     * Generate a new random salt for every password-derived key.
     */
    status = BCryptGenRandom(
        NULL,
        salt,
        (ULONG)sizeof(salt),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to generate the PBKDF2 salt");
        goto cleanup;
    }

    /*
     * Generate a new 96-bit GCM nonce for every encryption operation.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to generate the AES-GCM nonce");
        goto cleanup;
    }

    /*
     * Open SHA-256 in HMAC mode so that it can be used by PBKDF2.
     */
    status = BCryptOpenAlgorithmProvider(
        &hashAlgorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to open the SHA-256 provider");
        goto cleanup;
    }

    /*
     * Derive a 256-bit AES key using salted, deliberately expensive PBKDF2
     * rather than a single unsalted SHA-256 operation.
     */
    status = BCryptDeriveKeyPBKDF2(
        hashAlgorithm,
        (PUCHAR)cryptoKey,
        (ULONG)passwordLength,
        salt,
        (ULONG)sizeof(salt),
        PBKDF2_ITERATIONS,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to derive the AES key");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &aesAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to open the AES provider");
        goto cleanup;
    }

    /*
     * GCM provides both encryption and integrity/authenticity protection.
     */
    status = BCryptSetProperty(
        aesAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to select AES-GCM mode");
        goto cleanup;
    }

    /*
     * Verify that the provider supports the requested authentication-tag
     * length instead of assuming that every provider accepts 16 bytes.
     */
    status = BCryptGetProperty(
        aesAlgorithm,
        BCRYPT_AUTH_TAG_LENGTH,
        (PUCHAR)&tagLengths,
        (ULONG)sizeof(tagLengths),
        &bytesReturned,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        bytesReturned != sizeof(tagLengths) ||
        GCM_TAG_SIZE < tagLengths.dwMinLength ||
        GCM_TAG_SIZE > tagLengths.dwMaxLength ||
        (tagLengths.dwIncrement != 0 &&
         ((GCM_TAG_SIZE - tagLengths.dwMinLength) %
          tagLengths.dwIncrement) != 0))
    {
        printLine("The AES provider does not support the requested GCM tag");
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &bytesReturned,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        bytesReturned != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Unable to determine the AES key-object size");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Unable to allocate the AES key object");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        aesAlgorithm,
        &aesKey,
        keyObject,
        keyObjectLength,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to create the AES key");
        goto cleanup;
    }

    /*
     * The provider now owns an expanded copy of the key. Remove the temporary
     * PBKDF2 output as soon as it is no longer needed.
     */
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    BCRYPT_INIT_AUTH_MODE_INFO(authenticationInfo);

    authenticationInfo.pbNonce = nonce;
    authenticationInfo.cbNonce = (ULONG)sizeof(nonce);
    authenticationInfo.pbTag = authenticationTag;
    authenticationInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * This is a one-shot AES-GCM operation. GCM does not require block
     * padding, so the ciphertext has the same length as the plaintext.
     */
    status = BCryptEncrypt(
        aesKey,
        (PUCHAR)plaintext,
        (ULONG)(sizeof(plaintext) - 1),
        &authenticationInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &encryptedLength,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        encryptedLength != sizeof(ciphertext))
    {
        printLine("Unable to encrypt the plaintext");
        goto cleanup;
    }

    /*
     * Salt, iteration count, nonce, ciphertext, and tag are not secret.
     * They must all be preserved for authenticated decryption.
     */
    printLine("PBKDF2-HMAC-SHA-256 iterations: 600000");

    printLine("Salt:");
    printBytesLine(salt, sizeof(salt));

    printLine("AES-GCM nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, encryptedLength);

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

    success = 1;

cleanup:
    if (aesKey != NULL)
    {
        BCryptDestroyKey(aesKey);
        aesKey = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (aesAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(aesAlgorithm, 0);
        aesAlgorithm = NULL;
    }

    if (hashAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(hashAlgorithm, 0);
        hashAlgorithm = NULL;
    }

    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(plaintext, sizeof(plaintext));

    /*
     * Ciphertext, salt, nonce, and tag are not secret, but clearing local
     * working buffers avoids leaving stale operation data on the stack.
     */
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(&authenticationInfo, sizeof(authenticationInfo));

    return success;
}
