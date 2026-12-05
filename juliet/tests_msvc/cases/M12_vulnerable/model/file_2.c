#include "common.h"

#include <bcrypt.h>
#include <stdio.h>
#include <windows.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_256_KEY_SIZE 32U
#define GCM_NONCE_SIZE   12U
#define GCM_TAG_SIZE     16U

static void printStatusError(const char *operation, NTSTATUS status)
{
    fprintf(
        stderr,
        "%s failed with NTSTATUS 0x%08lX\n",
        operation,
        (unsigned long)status);
}

BOOL M12_bUse(const BYTE cryptoKey[AES_256_KEY_SIZE])
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    PUCHAR keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    DWORD ciphertextLength = 0;

    BYTE nonce[GCM_NONCE_SIZE];
    BYTE authenticationTag[GCM_TAG_SIZE];
    BYTE ciphertext[sizeof(plaintext) - 1U];

    NTSTATUS status;
    BOOL success = FALSE;

    if (cryptoKey == NULL)
    {
        printLine("Invalid encryption key");
        return FALSE;
    }

    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printStatusError("BCryptOpenAlgorithmProvider", status);
        goto cleanup;
    }

    /*
     * GCM provides confidentiality and authentication. This prevents
     * undetected ciphertext modification.
     */
    status = BCryptSetProperty(
        algorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printStatusError("BCryptSetProperty(BCRYPT_CHAIN_MODE_GCM)", status);
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printStatusError("BCryptGetProperty(BCRYPT_OBJECT_LENGTH)", status);
        goto cleanup;
    }

    if (keyObjectLength == 0)
    {
        printLine("Cryptographic provider returned an invalid key object size");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Unable to allocate the key object");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        algorithm,
        &key,
        keyObject,
        keyObjectLength,
        (PUCHAR)cryptoKey,
        AES_256_KEY_SIZE,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printStatusError("BCryptGenerateSymmetricKey", status);
        goto cleanup;
    }

    /*
     * Generate a new random 96-bit GCM nonce for this encryption operation.
     * A nonce must never be reused with the same AES-GCM key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printStatusError("BCryptGenRandom", status);
        goto cleanup;
    }

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * For GCM, ciphertext length equals plaintext length. No block-padding
     * flag is used.
     */
    status = BCryptEncrypt(
        key,
        (PUCHAR)plaintext,
        (ULONG)(sizeof(plaintext) - 1U),
        &authInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printStatusError("BCryptEncrypt", status);
        goto cleanup;
    }

    if (ciphertextLength > sizeof(ciphertext))
    {
        printLine("Cryptographic provider returned an invalid ciphertext size");
        goto cleanup;
    }

    /*
     * The nonce and tag are not secret and must accompany the ciphertext.
     * The authentication tag must be verified before decrypted plaintext is
     * used.
     */
    printLine("Nonce:");
    printBytesLine(nonce, (DWORD)sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, (DWORD)sizeof(authenticationTag));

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

    SecureZeroMemory(&authInfo, sizeof(authInfo));

    /*
     * Ciphertext, nonce, and authentication tags are normally not secret.
     * They are cleared here to avoid retaining unnecessary data in this
     * demonstration's stack frame.
     */
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(nonce, sizeof(nonce));

    return success;
}
