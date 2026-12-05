#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#define M01_PASSWORD_BUFFER_SIZE 256
#define M01_MIN_PASSWORD_LENGTH  12

#define M01_AES_KEY_SIZE          32
#define M01_SALT_SIZE             16
#define M01_NONCE_SIZE            12
#define M01_GCM_TAG_SIZE          16

/*
 * Adjust this after performance testing on the target systems.
 * The salt and iteration count must be retained with the ciphertext.
 */
#define M01_PBKDF2_ITERATIONS 600000ULL

int M01_xLoad(char *cryptoKey, size_t cryptoKeySize);

void M01_entry(void)
{
    char cryptoKeyBuffer[M01_PASSWORD_BUFFER_SIZE];

    static const BYTE plaintext[] = "String to be encrypted";

    BYTE salt[M01_SALT_SIZE];
    BYTE nonce[M01_NONCE_SIZE];
    BYTE authenticationTag[M01_GCM_TAG_SIZE];
    BYTE derivedKey[M01_AES_KEY_SIZE];
    BYTE ciphertext[sizeof(plaintext) - 1];

    BCRYPT_ALG_HANDLE hPrfAlgorithm = NULL;
    BCRYPT_ALG_HANDLE hAesAlgorithm = NULL;
    BCRYPT_KEY_HANDLE hAesKey = NULL;

    PUCHAR keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    DWORD ciphertextLength = 0;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    NTSTATUS status;
    int succeeded = 0;

    memset(cryptoKeyBuffer, 0, sizeof(cryptoKeyBuffer));
    memset(salt, 0, sizeof(salt));
    memset(nonce, 0, sizeof(nonce));
    memset(authenticationTag, 0, sizeof(authenticationTag));
    memset(derivedKey, 0, sizeof(derivedKey));
    memset(ciphertext, 0, sizeof(ciphertext));
    memset(&authInfo, 0, sizeof(authInfo));

    if (!M01_xLoad(cryptoKeyBuffer, sizeof(cryptoKeyBuffer)))
    {
        goto cleanup;
    }

    if (strlen(cryptoKeyBuffer) < M01_MIN_PASSWORD_LENGTH)
    {
        printLine("The password must contain at least 12 characters");
        goto cleanup;
    }

    /*
     * Generate a unique salt for PBKDF2. The salt is not secret, but it must
     * be random and must be stored alongside the ciphertext.
     */
    status = BCryptGenRandom(
        NULL,
        salt,
        (ULONG)sizeof(salt),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to generate a random salt");
        goto cleanup;
    }

    /*
     * Generate a fresh 96-bit GCM nonce. This nonce must never be reused with
     * the same AES key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to generate an AES-GCM nonce");
        goto cleanup;
    }

    /*
     * Open SHA-256 in HMAC mode for PBKDF2.
     */
    status = BCryptOpenAlgorithmProvider(
        &hPrfAlgorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to open the SHA-256 provider");
        goto cleanup;
    }

    /*
     * Derive a 256-bit key with PBKDF2-HMAC-SHA-256.
     */
    status = BCryptDeriveKeyPBKDF2(
        hPrfAlgorithm,
        (PUCHAR)cryptoKeyBuffer,
        (ULONG)strlen(cryptoKeyBuffer),
        salt,
        (ULONG)sizeof(salt),
        M01_PBKDF2_ITERATIONS,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to derive the encryption key");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &hAesAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to open the AES provider");
        goto cleanup;
    }

    /*
     * Use authenticated AES-GCM rather than unauthenticated CBC encryption.
     */
    status = BCryptSetProperty(
        hAesAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to select AES-GCM mode");
        goto cleanup;
    }

    status = BCryptGetProperty(
        hAesAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        propertyLength != sizeof(keyObjectLength) ||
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
        hAesAlgorithm,
        &hAesKey,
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

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * No padding flag is needed for GCM. The authentication tag must be
     * checked during decryption before plaintext is accepted.
     */
    status = BCryptEncrypt(
        hAesKey,
        (PUCHAR)plaintext,
        (ULONG)(sizeof(plaintext) - 1),
        &authInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("AES-GCM encryption failed");
        goto cleanup;
    }

    /*
     * All four values are needed for decryption. The iteration count and
     * algorithm identifiers should also be included in a real serialized
     * message format.
     */
    printLine("PBKDF2 iteration count: 600000");

    printLine("Salt:");
    printBytesLine(salt, sizeof(salt));

    printLine("AES-GCM nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

    succeeded = 1;

cleanup:
    /*
     * Destroy the key before clearing the memory used by its key object.
     */
    if (hAesKey != NULL)
    {
        BCryptDestroyKey(hAesKey);
        hAesKey = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (hAesAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(hAesAlgorithm, 0);
        hAesAlgorithm = NULL;
    }

    if (hPrfAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(hPrfAlgorithm, 0);
        hPrfAlgorithm = NULL;
    }

    /*
     * Erase secret material on both success and failure paths.
     */
    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));

    /*
     * Clear transient outputs on failure so they cannot accidentally be used
     * as though encryption had succeeded.
     */
    if (!succeeded)
    {
        SecureZeroMemory(ciphertext, sizeof(ciphertext));
        SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
        SecureZeroMemory(nonce, sizeof(nonce));
        SecureZeroMemory(salt, sizeof(salt));
    }
}
