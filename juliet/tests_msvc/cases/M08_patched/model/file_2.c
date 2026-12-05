#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <limits.h>
#include <stddef.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#define M08_AES_KEY_SIZE          32U
#define M08_SALT_SIZE             16U
#define M08_GCM_NONCE_SIZE        12U
#define M08_GCM_TAG_SIZE          16U

#define M08_FORMAT_VERSION        1U
#define M08_ITERATION_FIELD_SIZE  4U
#define M08_PBKDF2_ITERATIONS     600000UL

/*
 * Header:
 *
 *     byte 0:      format version
 *     bytes 1-4:   PBKDF2 iteration count, big-endian
 *     bytes 5-20:  salt
 *     bytes 21-32: GCM nonce
 *
 * The entire header is supplied to GCM as authenticated additional data.
 */
#define M08_VERSION_OFFSET        0U
#define M08_ITERATION_OFFSET      1U
#define M08_SALT_OFFSET           5U
#define M08_NONCE_OFFSET          (M08_SALT_OFFSET + M08_SALT_SIZE)
#define M08_HEADER_SIZE           (M08_NONCE_OFFSET + M08_GCM_NONCE_SIZE)

#define M08_MAX_PLAINTEXT_SIZE    200U
#define M08_OUTPUT_SIZE           \
    (M08_HEADER_SIZE + M08_MAX_PLAINTEXT_SIZE + M08_GCM_TAG_SIZE)

static void M08_storeUint32BigEndian(BYTE *destination, ULONG value)
{
    destination[0] = (BYTE)((value >> 24) & 0xffU);
    destination[1] = (BYTE)((value >> 16) & 0xffU);
    destination[2] = (BYTE)((value >> 8) & 0xffU);
    destination[3] = (BYTE)(value & 0xffU);
}

void M08_bUse(const char *password, size_t passwordLen)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE hPbkdf2Provider;
    BCRYPT_ALG_HANDLE hAesProvider;
    BCRYPT_KEY_HANDLE hKey;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    NTSTATUS status;
    BYTE derivedKey[M08_AES_KEY_SIZE];
    BYTE output[M08_OUTPUT_SIZE];

    PUCHAR keyObject;
    DWORD keyObjectLength;
    DWORD propertyResultLength;
    ULONG plaintextLength;
    ULONG ciphertextLength;
    ULONG totalOutputLength;
    int encryptionSucceeded;

    hPbkdf2Provider = NULL;
    hAesProvider = NULL;
    hKey = NULL;
    keyObject = NULL;

    keyObjectLength = 0;
    propertyResultLength = 0;
    plaintextLength = (ULONG)(sizeof(plaintext) - 1U);
    ciphertextLength = 0;
    totalOutputLength = 0;
    encryptionSucceeded = 0;

    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(output, sizeof(output));
    SecureZeroMemory(&authInfo, sizeof(authInfo));

    if (password == NULL || passwordLen == 0)
    {
        printLine("Invalid password");
        goto cleanup;
    }

    /*
     * BCryptDeriveKeyPBKDF2 takes the password length as an ULONG.
     */
    if (passwordLen > ULONG_MAX)
    {
        printLine("Password is too long");
        goto cleanup;
    }

    /*
     * Build the public output header.
     */
    output[M08_VERSION_OFFSET] = (BYTE)M08_FORMAT_VERSION;

    M08_storeUint32BigEndian(
        output + M08_ITERATION_OFFSET,
        M08_PBKDF2_ITERATIONS);

    /*
     * Generate a fresh random salt for every encryption operation.
     */
    status = BCryptGenRandom(
        NULL,
        output + M08_SALT_OFFSET,
        M08_SALT_SIZE,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Failed to generate a random salt");
        goto cleanup;
    }

    /*
     * Generate a fresh 96-bit nonce, the recommended nonce length for GCM.
     */
    status = BCryptGenRandom(
        NULL,
        output + M08_NONCE_OFFSET,
        M08_GCM_NONCE_SIZE,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Failed to generate a random AES-GCM nonce");
        goto cleanup;
    }

    /*
     * Open SHA-256 as an HMAC provider for PBKDF2.
     */
    status = BCryptOpenAlgorithmProvider(
        &hPbkdf2Provider,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!NT_SUCCESS(status))
    {
        printLine("Failed to open the SHA-256 provider");
        goto cleanup;
    }

    /*
     * Derive a 256-bit AES key from the password using:
     *
     *     PBKDF2-HMAC-SHA-256(password, random salt, 600000 iterations)
     */
    status = BCryptDeriveKeyPBKDF2(
        hPbkdf2Provider,
        (PUCHAR)password,
        (ULONG)passwordLen,
        output + M08_SALT_OFFSET,
        M08_SALT_SIZE,
        (ULONGLONG)M08_PBKDF2_ITERATIONS,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Failed to derive the encryption key");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &hAesProvider,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Failed to open the AES provider");
        goto cleanup;
    }

    /*
     * Explicitly select authenticated AES-GCM mode rather than relying on
     * a provider default such as CBC with an implicit zero IV.
     */
    status = BCryptSetProperty(
        hAesProvider,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Failed to select AES-GCM mode");
        goto cleanup;
    }

    status = BCryptGetProperty(
        hAesProvider,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyResultLength,
        0);

    if (!NT_SUCCESS(status) ||
        propertyResultLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Failed to obtain the AES key object size");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Failed to allocate the AES key object");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        hAesProvider,
        &hKey,
        keyObject,
        keyObjectLength,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    /*
     * The provider now owns an internal representation of the key, so the
     * temporary PBKDF2 result is no longer needed.
     */
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    if (!NT_SUCCESS(status))
    {
        printLine("Failed to create the AES key");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = output + M08_NONCE_OFFSET;
    authInfo.cbNonce = M08_GCM_NONCE_SIZE;

    /*
     * Authenticate the version, KDF settings, salt, and nonce along with
     * the ciphertext.
     */
    authInfo.pbAuthData = output;
    authInfo.cbAuthData = M08_HEADER_SIZE;

    /*
     * BCryptEncrypt writes the authentication tag here.
     */
    authInfo.pbTag = output + M08_HEADER_SIZE +
                     plaintextLength;
    authInfo.cbTag = M08_GCM_TAG_SIZE;

    status = BCryptEncrypt(
        hKey,
        (PUCHAR)plaintext,
        plaintextLength,
        &authInfo,
        NULL,
        0,
        output + M08_HEADER_SIZE,
        plaintextLength,
        &ciphertextLength,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("AES-GCM encryption failed");
        goto cleanup;
    }

    if (ciphertextLength != plaintextLength)
    {
        printLine("AES-GCM returned an unexpected ciphertext length");
        goto cleanup;
    }

    totalOutputLength =
        M08_HEADER_SIZE + ciphertextLength + M08_GCM_TAG_SIZE;

    printBytesLine(output, totalOutputLength);
    encryptionSucceeded = 1;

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

    if (hAesProvider != NULL)
    {
        BCryptCloseAlgorithmProvider(hAesProvider, 0);
        hAesProvider = NULL;
    }

    if (hPbkdf2Provider != NULL)
    {
        BCryptCloseAlgorithmProvider(hPbkdf2Provider, 0);
        hPbkdf2Provider = NULL;
    }

    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(&authInfo, sizeof(authInfo));

    /*
     * The output contains public encryption data, but clear the local copy
     * after it has been printed to minimize unnecessary memory retention.
     */
    SecureZeroMemory(output, sizeof(output));

    /*
     * Keep the variable meaningful in builds where diagnostics are added
     * later, without printing a duplicate error for specific failures.
     */
    (void)encryptionSucceeded;
}
