#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_KEY_SIZE          32
#define PBKDF2_SALT_SIZE      16
#define GCM_NONCE_SIZE        12
#define GCM_TAG_SIZE          16
#define PBKDF2_ITERATION_COUNT 600000ULL

void M05_eUse(char *cryptoKey)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE hashAlgorithm = NULL;
    BCRYPT_ALG_HANDLE aesAlgorithm = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    BYTE derivedKey[AES_KEY_SIZE];
    BYTE salt[PBKDF2_SALT_SIZE];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE authenticationTag[GCM_TAG_SIZE];
    BYTE ciphertext[sizeof(plaintext) - 1];

    PUCHAR keyObject = NULL;

    DWORD keyObjectLength = 0;
    DWORD propertyResultLength = 0;
    DWORD ciphertextLength = 0;
    DWORD plaintextLength = (DWORD)(sizeof(plaintext) - 1);
    DWORD cryptoKeyLength;
    NTSTATUS status;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authenticationInfo;

    if (cryptoKey == NULL)
    {
        printLine("Encryption password is missing");
        return;
    }

    cryptoKeyLength = (DWORD)strlen(cryptoKey);

    ZeroMemory(derivedKey, sizeof(derivedKey));
    ZeroMemory(salt, sizeof(salt));
    ZeroMemory(nonce, sizeof(nonce));
    ZeroMemory(authenticationTag, sizeof(authenticationTag));
    ZeroMemory(ciphertext, sizeof(ciphertext));

    /*
     * Generate a unique random salt. The salt is not secret and must be
     * retained with the ciphertext for later key derivation.
     */
    status = BCryptGenRandom(
        NULL,
        salt,
        sizeof(salt),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status < 0)
    {
        printLine("Unable to generate a random PBKDF2 salt");
        goto cleanup;
    }

    /*
     * Open SHA-256 as an HMAC algorithm because PBKDF2 uses a PRF based
     * on HMAC rather than a plain hash.
     */
    status = BCryptOpenAlgorithmProvider(
        &hashAlgorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (status < 0)
    {
        printLine("Unable to open the SHA-256 provider");
        goto cleanup;
    }

    /*
     * Derive an AES-256 key using salted, iterated PBKDF2-HMAC-SHA-256.
     */
    status = BCryptDeriveKeyPBKDF2(
        hashAlgorithm,
        (PUCHAR)cryptoKey,
        cryptoKeyLength,
        salt,
        sizeof(salt),
        PBKDF2_ITERATION_COUNT,
        derivedKey,
        sizeof(derivedKey),
        0);

    if (status < 0)
    {
        printLine("Unable to derive the encryption key");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &aesAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (status < 0)
    {
        printLine("Unable to open the AES provider");
        goto cleanup;
    }

    /*
     * AES-GCM provides both confidentiality and integrity. It replaces
     * unauthenticated CBC encryption and does not use CBC padding.
     */
    status = BCryptSetProperty(
        aesAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (status < 0)
    {
        printLine("Unable to configure AES-GCM");
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        sizeof(keyObjectLength),
        &propertyResultLength,
        0);

    if (status < 0 ||
        propertyResultLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Unable to determine the AES key object size");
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
        sizeof(derivedKey),
        0);

    if (status < 0)
    {
        printLine("Unable to create the AES key");
        goto cleanup;
    }

    /*
     * A GCM nonce must be unique for each encryption under a given key.
     * A fresh 96-bit random nonce is generated for every operation.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status < 0)
    {
        printLine("Unable to generate an AES-GCM nonce");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authenticationInfo);

    authenticationInfo.pbNonce = nonce;
    authenticationInfo.cbNonce = sizeof(nonce);
    authenticationInfo.pbTag = authenticationTag;
    authenticationInfo.cbTag = sizeof(authenticationTag);

    status = BCryptEncrypt(
        aesKey,
        (PUCHAR)plaintext,
        plaintextLength,
        &authenticationInfo,
        NULL,
        0,
        ciphertext,
        sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (status < 0)
    {
        printLine("AES-GCM encryption failed");
        goto cleanup;
    }

    /*
     * These values are all required for later decryption:
     *
     *   salt       - used to repeat PBKDF2
     *   nonce      - used by AES-GCM
     *   tag        - authenticates the ciphertext
     *   ciphertext - encrypted data
     *
     * The salt, nonce, and authentication tag are not secrets.
     */
    printLine("PBKDF2 salt:");
    printBytesLine(salt, sizeof(salt));

    printLine("AES-GCM nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("AES-GCM authentication tag:");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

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
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
}
