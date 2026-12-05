#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>

#pragma comment(lib, "bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

#define AES_256_KEY_SIZE 32U
#define GCM_NONCE_SIZE   12U
#define GCM_TAG_SIZE     16U

static void printStatusError(const char *operation, NTSTATUS status)
{
    fprintf(
        stderr,
        "%s failed: 0x%08lX\n",
        operation,
        (unsigned long)status);
}

BOOL M07_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE algorithmHandle = NULL;
    BCRYPT_KEY_HANDLE keyHandle = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_AUTH_TAG_LENGTHS_STRUCT tagLengths;

    BYTE nonce[GCM_NONCE_SIZE] = { 0 };
    BYTE authenticationTag[GCM_TAG_SIZE] = { 0 };
    BYTE ciphertext[sizeof(plaintext) - 1U] = { 0 };

    BYTE *keyObject = NULL;

    ULONG keyObjectLength = 0;
    ULONG ciphertextLength = 0;
    ULONG resultLength = 0;

    NTSTATUS status;
    BOOL success = FALSE;

    if (cryptoKey == NULL || cryptoKeyLength != AES_256_KEY_SIZE)
    {
        fprintf(stderr, "A valid 256-bit AES key is required\n");
        return FALSE;
    }

    status = BCryptOpenAlgorithmProvider(
        &algorithmHandle,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        printStatusError("BCryptOpenAlgorithmProvider", status);
        goto cleanup;
    }

    status = BCryptSetProperty(
        algorithmHandle,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!NT_SUCCESS(status))
    {
        printStatusError("BCryptSetProperty", status);
        goto cleanup;
    }

    /*
     * Verify that the provider supports the requested 128-bit GCM
     * authentication tag.
     */
    status = BCryptGetProperty(
        algorithmHandle,
        BCRYPT_AUTH_TAG_LENGTH,
        (PUCHAR)&tagLengths,
        (ULONG)sizeof(tagLengths),
        &resultLength,
        0);

    if (!NT_SUCCESS(status))
    {
        printStatusError(
            "BCryptGetProperty(BCRYPT_AUTH_TAG_LENGTH)",
            status);
        goto cleanup;
    }

    if (resultLength != sizeof(tagLengths) ||
        GCM_TAG_SIZE < tagLengths.dwMinLength ||
        GCM_TAG_SIZE > tagLengths.dwMaxLength ||
        ((GCM_TAG_SIZE - tagLengths.dwMinLength) %
            tagLengths.dwIncrement) != 0)
    {
        fprintf(stderr, "The provider does not support a 16-byte GCM tag\n");
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithmHandle,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &resultLength,
        0);

    if (!NT_SUCCESS(status))
    {
        printStatusError(
            "BCryptGetProperty(BCRYPT_OBJECT_LENGTH)",
            status);
        goto cleanup;
    }

    if (resultLength != sizeof(keyObjectLength) || keyObjectLength == 0)
    {
        fprintf(stderr, "Invalid key-object length returned by provider\n");
        goto cleanup;
    }

    keyObject = (BYTE *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        fprintf(stderr, "Unable to allocate the AES key object\n");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        algorithmHandle,
        &keyHandle,
        keyObject,
        keyObjectLength,
        (PUCHAR)cryptoKey,
        cryptoKeyLength,
        0);

    if (!NT_SUCCESS(status))
    {
        printStatusError("BCryptGenerateSymmetricKey", status);
        goto cleanup;
    }

    /*
     * Every encryption with a given GCM key must use a unique nonce.
     * A fresh nonce is generated here using the operating system CSPRNG.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printStatusError("BCryptGenRandom", status);
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * No padding is used with GCM. The ciphertext length is therefore the
     * same as the plaintext length.
     */
    status = BCryptEncrypt(
        keyHandle,
        (PUCHAR)plaintext,
        (ULONG)(sizeof(plaintext) - 1U),
        &authInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (!NT_SUCCESS(status))
    {
        printStatusError("BCryptEncrypt", status);
        goto cleanup;
    }

    /*
     * The nonce and authentication tag are not secret. Both must accompany
     * the ciphertext and must be supplied during decryption.
     */
    printLine("Nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

    success = TRUE;

cleanup:
    if (keyHandle != NULL)
    {
        BCryptDestroyKey(keyHandle);
        keyHandle = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (algorithmHandle != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithmHandle, 0);
        algorithmHandle = NULL;
    }

    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));

    return success;
}
