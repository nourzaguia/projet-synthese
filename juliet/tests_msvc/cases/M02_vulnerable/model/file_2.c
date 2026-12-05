#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

#define AES_256_KEY_SIZE 32
#define GCM_NONCE_SIZE   12
#define GCM_TAG_SIZE     16

BOOL M02_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength)
{
    static const BYTE plaintextTemplate[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authenticationInfo;

    BYTE plaintext[sizeof(plaintextTemplate) - 1];
    BYTE ciphertext[sizeof(plaintextTemplate) - 1];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE authenticationTag[GCM_TAG_SIZE];

    PUCHAR keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    ULONG ciphertextLength = 0;

    NTSTATUS status;
    BOOL success = FALSE;

    SecureZeroMemory(plaintext, sizeof(plaintext));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));

    if (cryptoKey == NULL || cryptoKeyLength != AES_256_KEY_SIZE)
    {
        printLine("Invalid AES-256 key");
        goto cleanup;
    }

    memcpy(plaintext, plaintextTemplate, sizeof(plaintext));

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error opening the AES algorithm provider");
        goto cleanup;
    }

    /*
     * AES-GCM provides confidentiality and authentication. It avoids the
     * unauthenticated CBC encryption and implicit/default IV behavior of
     * the original implementation.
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
        printLine("Error obtaining the AES key-object size");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Error allocating the AES key object");
        goto cleanup;
    }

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
        printLine("Error creating the AES key");
        goto cleanup;
    }

    /*
     * GCM nonces do not need to be secret, but they must not be reused
     * with the same key. Generate a fresh 96-bit nonce for each message.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Error generating the AES-GCM nonce");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authenticationInfo);

    authenticationInfo.pbNonce = nonce;
    authenticationInfo.cbNonce = (ULONG)sizeof(nonce);
    authenticationInfo.pbTag = authenticationTag;
    authenticationInfo.cbTag = (ULONG)sizeof(authenticationTag);

    status = BCryptEncrypt(
        key,
        plaintext,
        (ULONG)sizeof(plaintext),
        &authenticationInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error encrypting with AES-GCM");
        goto cleanup;
    }

    if (ciphertextLength != sizeof(ciphertext))
    {
        printLine("Unexpected AES-GCM ciphertext length");
        goto cleanup;
    }

    /*
     * The nonce and authentication tag are not secret and must accompany
     * the ciphertext for authenticated decryption.
     */
    printLine("Nonce:");
    printBytesLine(nonce, (int)sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, (int)ciphertextLength);

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, (int)sizeof(authenticationTag));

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

    /*
     * Clearing output is not required for confidentiality, but prevents
     * stale data from remaining in stack storage after this demonstration.
     */
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(nonce, sizeof(nonce));

    return success;
}
