#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <limits.h>
#include <stddef.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

#define AES_KEY_SIZE       32
#define PBKDF2_SALT_SIZE   16
#define GCM_NONCE_SIZE     12
#define GCM_TAG_SIZE       16
#define PBKDF2_ITERATIONS  600000ULL

int M10_bUse(const unsigned char *password, size_t passwordLength)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE hashAlgorithm = NULL;
    BCRYPT_ALG_HANDLE aesAlgorithm = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authenticationInfo;

    NTSTATUS status;
    BYTE salt[PBKDF2_SALT_SIZE];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE authenticationTag[GCM_TAG_SIZE];
    BYTE derivedKey[AES_KEY_SIZE];
    BYTE ciphertext[sizeof(plaintext) - 1];

    PUCHAR keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    DWORD ciphertextLength = 0;
    ULONG passwordLength32;
    int succeeded = 0;

    ZeroMemory(salt, sizeof(salt));
    ZeroMemory(nonce, sizeof(nonce));
    ZeroMemory(authenticationTag, sizeof(authenticationTag));
    ZeroMemory(derivedKey, sizeof(derivedKey));
    ZeroMemory(ciphertext, sizeof(ciphertext));
    ZeroMemory(&authenticationInfo, sizeof(authenticationInfo));

    if (password == NULL ||
        passwordLength < 12 ||
        passwordLength > ULONG_MAX)
    {
        printLine("Invalid encryption password");
        goto cleanup;
    }

    passwordLength32 = (ULONG)passwordLength;

    /*
     * The salt prevents identical passwords from producing identical
     * derived keys and defeats precomputed password tables.
     */
    status = BCryptGenRandom(
        NULL,
        salt,
        (ULONG)sizeof(salt),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to generate the PBKDF2 salt");
        goto cleanup;
    }

    /*
     * GCM nonces must be unique for a given key. A fresh 96-bit random nonce
     * is generated for every encryption.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to generate the AES-GCM nonce");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &hashAlgorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to open the SHA-256 provider");
        goto cleanup;
    }

    /*
     * Derive an AES-256 key using an intentionally expensive password KDF
     * rather than a single fast SHA-256 operation.
     */
    status = BCryptDeriveKeyPBKDF2(
        hashAlgorithm,
        (PUCHAR)password,
        passwordLength32,
        salt,
        (ULONG)sizeof(salt),
        PBKDF2_ITERATIONS,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to derive the encryption key");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &aesAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to open the AES provider");
        goto cleanup;
    }

    status = BCryptSetProperty(
        aesAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to enable AES-GCM mode");
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!NT_SUCCESS(status) ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Unable to obtain the AES key-object size");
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

    /*
     * The key handle now contains the expanded key, so the standalone copy
     * of the derived key is no longer needed.
     */
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to create the AES key");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authenticationInfo);

    authenticationInfo.pbNonce = nonce;
    authenticationInfo.cbNonce = (ULONG)sizeof(nonce);
    authenticationInfo.pbTag = authenticationTag;
    authenticationInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * AES-GCM encrypts the plaintext and creates an authentication tag.
     * The ciphertext cannot be modified without tag verification failing
     * during decryption.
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
        &ciphertextLength,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("AES-GCM encryption failed");
        goto cleanup;
    }

    /*
     * All four values must be retained for later decryption. Salt, nonce,
     * and authentication tag are not secret and may be stored alongside
     * the ciphertext.
     */
    printLine("PBKDF2 salt:");
    printBytesLine(salt, sizeof(salt));

    printLine("AES-GCM nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("AES-GCM authentication tag:");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

    succeeded = 1;

cleanup:
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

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

    return succeeded;
}
