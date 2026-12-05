#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#define AES_256_KEY_SIZE 32
#define GCM_NONCE_SIZE   12
#define GCM_TAG_SIZE     16

BOOL M08_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    BYTE *keyObject = NULL;
    ULONG keyObjectLength = 0;
    ULONG propertyLength = 0;

    BYTE nonce[GCM_NONCE_SIZE];
    BYTE authenticationTag[GCM_TAG_SIZE];

    char plaintext[] = "String to be encrypted";
    BYTE encrypted[sizeof(plaintext) - 1];

    const ULONG plaintextLength = (ULONG)(sizeof(plaintext) - 1);
    ULONG encryptedLength = 0;

    NTSTATUS status;
    BOOL success = FALSE;

    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(encrypted, sizeof(encrypted));
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    if (cryptoKey == NULL || cryptoKeyLength != AES_256_KEY_SIZE)
    {
        printLine("Invalid AES-256 key");
        goto cleanup;
    }

    /*
     * Open the CNG AES provider.
     */
    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error opening AES algorithm provider");
        goto cleanup;
    }

    /*
     * Use authenticated AES-GCM rather than unauthenticated CBC encryption.
     */
    status = BCryptSetProperty(
        algorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error selecting AES-GCM mode");
        goto cleanup;
    }

    /*
     * Determine the provider-specific storage required by the key object.
     */
    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!NT_SUCCESS(status) ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Error obtaining key object size");
        goto cleanup;
    }

    keyObject = (BYTE *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Error allocating key object");
        goto cleanup;
    }

    /*
     * Import the caller-provided random 256-bit key as an AES key.
     */
    status = BCryptGenerateSymmetricKey(
        algorithm,
        &key,
        keyObject,
        keyObjectLength,
        (PUCHAR)cryptoKey,
        cryptoKeyLength,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error creating AES key");
        goto cleanup;
    }

    /*
     * Generate a fresh 96-bit GCM nonce. A nonce must never be reused with
     * the same AES-GCM key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Error generating AES-GCM nonce");
        goto cleanup;
    }

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * GCM does not expand the plaintext. The authentication tag is returned
     * separately through authInfo.pbTag.
     *
     * No padding flag is used with GCM.
     */
    status = BCryptEncrypt(
        key,
        (PUCHAR)plaintext,
        plaintextLength,
        &authInfo,
        NULL,
        0,
        encrypted,
        (ULONG)sizeof(encrypted),
        &encryptedLength,
        0);

    if (!NT_SUCCESS(status) || encryptedLength != plaintextLength)
    {
        printLine("Error encrypting data with AES-GCM");
        goto cleanup;
    }

    /*
     * All three values are needed for later decryption:
     *   - nonce
     *   - ciphertext
     *   - authentication tag
     *
     * These values do not need to be secret. The AES key does.
     */
    printLine("AES-GCM nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(encrypted, encryptedLength);

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

    success = TRUE;

cleanup:
    if (key != NULL)
    {
        BCryptDestroyKey(key);
        key = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        algorithm = NULL;
    }

    SecureZeroMemory(plaintext, sizeof(plaintext));
    SecureZeroMemory(encrypted, sizeof(encrypted));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(&authInfo, sizeof(authInfo));

    return success;
}
