#include "common.h"
#include "file_1.h"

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

static void reportBCryptError(
    const char *operation,
    NTSTATUS status)
{
    fprintf(
        stderr,
        "%s failed with NTSTATUS 0x%08lX\n",
        operation,
        (unsigned long)status
    );
}

int S01_entry(void)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE keyHandle = NULL;

    NTSTATUS status;
    int result = 1;

    DWORD keyObjectLength = 0;
    DWORD bytesReturned = 0;
    ULONG ciphertextLength = 0;

    PUCHAR keyObject = NULL;

    BYTE aesKey[AES_256_KEY_SIZE] = { 0 };
    BYTE nonce[GCM_NONCE_SIZE] = { 0 };
    BYTE authenticationTag[GCM_TAG_SIZE] = { 0 };

    /*
     * This is mutable so it can be securely erased during cleanup.
     * The terminating NUL is deliberately not encrypted.
     */
    BYTE plaintext[] = "String to be encrypted";
    BYTE ciphertext[sizeof(plaintext) - 1U] = { 0 };

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_AUTH_TAG_LENGTHS_STRUCT tagLengths;

    ZeroMemory(&tagLengths, sizeof(tagLengths));

    /*
     * Open the built-in AES provider. No persistent key container is
     * created or required.
     */
    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0
    );

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptOpenAlgorithmProvider", status);
        goto cleanup;
    }

    /*
     * Use authenticated AES-GCM rather than unauthenticated AES-CBC.
     */
    status = BCryptSetProperty(
        algorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0
    );

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptSetProperty(BCRYPT_CHAINING_MODE)", status);
        goto cleanup;
    }

    /*
     * Confirm that the provider supports the requested 16-byte GCM tag.
     */
    status = BCryptGetProperty(
        algorithm,
        BCRYPT_AUTH_TAG_LENGTH,
        (PUCHAR)&tagLengths,
        (ULONG)sizeof(tagLengths),
        &bytesReturned,
        0
    );

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptGetProperty(BCRYPT_AUTH_TAG_LENGTH)", status);
        goto cleanup;
    }

    if (bytesReturned != sizeof(tagLengths) ||
        GCM_TAG_SIZE < tagLengths.dwMinLength ||
        GCM_TAG_SIZE > tagLengths.dwMaxLength ||
        tagLengths.dwIncrement == 0 ||
        ((GCM_TAG_SIZE - tagLengths.dwMinLength) %
         tagLengths.dwIncrement) != 0)
    {
        printLine("The AES provider does not support a 16-byte GCM tag.");
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &bytesReturned,
        0
    );

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptGetProperty(BCRYPT_OBJECT_LENGTH)", status);
        goto cleanup;
    }

    if (bytesReturned != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("The AES provider returned an invalid key object length.");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength
    );

    if (keyObject == NULL)
    {
        printLine("Unable to allocate the AES key object.");
        goto cleanup;
    }

    /*
     * Generate a full-entropy AES-256 key. It is not embedded in the
     * executable and is not derived from a weak password.
     */
    status = BCryptGenRandom(
        NULL,
        aesKey,
        (ULONG)sizeof(aesKey),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptGenRandom(key)", status);
        goto cleanup;
    }

    /*
     * Generate a fresh 96-bit nonce for this encryption operation.
     * A nonce must never be reused with the same GCM key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptGenRandom(nonce)", status);
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        algorithm,
        &keyHandle,
        keyObject,
        keyObjectLength,
        aesKey,
        (ULONG)sizeof(aesKey),
        0
    );

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptGenerateSymmetricKey", status);
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * Additional authenticated data could be supplied using
     * authInfo.pbAuthData and authInfo.cbAuthData if the application
     * has unencrypted metadata that also needs integrity protection.
     */
    status = BCryptEncrypt(
        keyHandle,
        plaintext,
        (ULONG)(sizeof(plaintext) - 1U),
        &authInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0
    );

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptEncrypt", status);
        goto cleanup;
    }

    if (ciphertextLength != sizeof(ciphertext))
    {
        printLine("BCryptEncrypt returned an unexpected ciphertext length.");
        goto cleanup;
    }

    /*
     * The nonce and authentication tag are not secret and should be
     * stored or transmitted alongside the ciphertext.
     *
     * The AES key is intentionally not printed.
     */
    printLabelledBytes("Nonce", nonce, sizeof(nonce));
    printLabelledBytes(
        "Authentication tag",
        authenticationTag,
        sizeof(authenticationTag)
    );
    printLabelledBytes(
        "Ciphertext",
        ciphertext,
        ciphertextLength
    );

    result = 0;

cleanup:
    if (keyHandle != NULL)
    {
        BCryptDestroyKey(keyHandle);
        keyHandle = NULL;
    }

    /*
     * Erase application-owned copies of secrets and plaintext.
     */
    SecureZeroMemory(aesKey, sizeof(aesKey));
    SecureZeroMemory(plaintext, sizeof(plaintext));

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

    if (result != 0)
    {
        SecureZeroMemory(ciphertext, sizeof(ciphertext));
        SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
        SecureZeroMemory(nonce, sizeof(nonce));
    }

    return result;
}
