#include "m11_crypto.h"

#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_256_KEY_SIZE       32
#define PBKDF2_SALT_SIZE       16
#define GCM_NONCE_SIZE         12
#define GCM_TAG_SIZE           16

/*
 * This should be reviewed and tuned for the target hardware and latency
 * requirements. Stored data must retain the iteration count so it can be
 * decrypted later.
 */
#define PBKDF2_ITERATION_COUNT 600000ULL

static void printHexLine(const char *label, const BYTE *data, DWORD length)
{
    DWORD index;

    printf("%s", label);

    for (index = 0; index < length; ++index)
    {
        printf("%02X", data[index]);
    }

    putchar('\n');
}

static void reportBCryptError(const char *operation, NTSTATUS status)
{
    fprintf(
        stderr,
        "%s failed with NTSTATUS 0x%08lX.\n",
        operation,
        (unsigned long)status);
}

int M11_bUse(M11_67_structType myStruct)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE hPbkdfAlgorithm = NULL;
    BCRYPT_ALG_HANDLE hAesAlgorithm = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authenticationInfo;

    BYTE salt[PBKDF2_SALT_SIZE];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE authenticationTag[GCM_TAG_SIZE];
    BYTE derivedKey[AES_256_KEY_SIZE];
    BYTE ciphertext[sizeof(plaintext) - 1];

    PUCHAR keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    DWORD ciphertextLength = 0;
    NTSTATUS status;
    int success = 0;

    ZeroMemory(salt, sizeof(salt));
    ZeroMemory(nonce, sizeof(nonce));
    ZeroMemory(authenticationTag, sizeof(authenticationTag));
    ZeroMemory(derivedKey, sizeof(derivedKey));
    ZeroMemory(ciphertext, sizeof(ciphertext));
    ZeroMemory(&authenticationInfo, sizeof(authenticationInfo));

    if (myStruct.structFirst == NULL ||
        myStruct.structFirstLength == 0 ||
        myStruct.structFirstLength > ULONG_MAX)
    {
        fputs("Invalid encryption password.\n", stderr);
        goto cleanup;
    }

    /*
     * Generate a fresh public salt for PBKDF2.
     */
    status = BCryptGenRandom(
        NULL,
        salt,
        sizeof(salt),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        reportBCryptError("BCryptGenRandom for the salt", status);
        goto cleanup;
    }

    /*
     * Generate a fresh nonce for this AES-GCM encryption operation.
     * A nonce must never be reused with the same AES-GCM key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        reportBCryptError("BCryptGenRandom for the nonce", status);
        goto cleanup;
    }

    /*
     * Open SHA-256 in HMAC mode for PBKDF2-HMAC-SHA-256.
     */
    status = BCryptOpenAlgorithmProvider(
        &hPbkdfAlgorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!BCRYPT_SUCCESS(status))
    {
        reportBCryptError(
            "BCryptOpenAlgorithmProvider for PBKDF2",
            status);
        goto cleanup;
    }

    /*
     * Derive an AES-256 key using a salted and deliberately expensive KDF.
     */
    status = BCryptDeriveKeyPBKDF2(
        hPbkdfAlgorithm,
        (PUCHAR)myStruct.structFirst,
        (ULONG)myStruct.structFirstLength,
        salt,
        sizeof(salt),
        PBKDF2_ITERATION_COUNT,
        derivedKey,
        sizeof(derivedKey),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        reportBCryptError("BCryptDeriveKeyPBKDF2", status);
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &hAesAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        reportBCryptError(
            "BCryptOpenAlgorithmProvider for AES",
            status);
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
        reportBCryptError(
            "BCryptSetProperty for AES-GCM",
            status);
        goto cleanup;
    }

    status = BCryptGetProperty(
        hAesAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        reportBCryptError(
            "BCryptGetProperty for the key object length",
            status);
        goto cleanup;
    }

    if (keyObjectLength == 0)
    {
        fputs("The AES provider returned an invalid key object length.\n",
              stderr);
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        fputs("Unable to allocate the AES key object.\n", stderr);
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        hAesAlgorithm,
        &hKey,
        keyObject,
        keyObjectLength,
        derivedKey,
        sizeof(derivedKey),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        reportBCryptError("BCryptGenerateSymmetricKey", status);
        goto cleanup;
    }

    /*
     * The provider now owns an expanded copy of the key. The raw derived
     * key is no longer required.
     */
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    BCRYPT_INIT_AUTH_MODE_INFO(authenticationInfo);

    authenticationInfo.pbNonce = nonce;
    authenticationInfo.cbNonce = sizeof(nonce);
    authenticationInfo.pbTag = authenticationTag;
    authenticationInfo.cbTag = sizeof(authenticationTag);

    status = BCryptEncrypt(
        hKey,
        (PUCHAR)plaintext,
        (ULONG)(sizeof(plaintext) - 1),
        &authenticationInfo,
        NULL,
        0,
        ciphertext,
        sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        reportBCryptError("BCryptEncrypt using AES-GCM", status);
        goto cleanup;
    }

    /*
     * The salt, iteration count, nonce, authentication tag, and ciphertext
     * are all required for later decryption. Salt and nonce are not secret.
     */
    printf("kdf=PBKDF2-HMAC-SHA256\n");
    printf("iterations=%llu\n",
           (unsigned long long)PBKDF2_ITERATION_COUNT);
    printf("cipher=AES-256-GCM\n");

    printHexLine("salt=", salt, sizeof(salt));
    printHexLine("nonce=", nonce, sizeof(nonce));
    printHexLine(
        "tag=",
        authenticationTag,
        sizeof(authenticationTag));
    printHexLine(
        "ciphertext=",
        ciphertext,
        ciphertextLength);

    success = 1;

cleanup:
    if (hKey != NULL)
    {
        BCryptDestroyKey(hKey);
        hKey = NULL;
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

    if (hPbkdfAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(hPbkdfAlgorithm, 0);
        hPbkdfAlgorithm = NULL;
    }

    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    return success;
}
