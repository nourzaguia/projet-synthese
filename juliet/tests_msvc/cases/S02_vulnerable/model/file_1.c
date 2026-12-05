#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#include <stddef.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

#define AES_256_KEY_SIZE       32U
#define GCM_NONCE_SIZE         12U
#define GCM_TAG_SIZE           16U

/*
 * Encrypts plaintext using AES-256-GCM.
 *
 * The caller supplies a 32-byte key obtained through a secure key-management
 * mechanism. The nonce and authentication tag are returned alongside the
 * ciphertext because both are required for decryption.
 *
 * Returns 1 on success and 0 on failure.
 */
static int encryptAes256Gcm(
    const BYTE key[AES_256_KEY_SIZE],
    const BYTE *plaintext,
    ULONG plaintextLength,
    BYTE nonce[GCM_NONCE_SIZE],
    BYTE *ciphertext,
    ULONG ciphertextCapacity,
    ULONG *ciphertextLength,
    BYTE tag[GCM_TAG_SIZE])
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE keyHandle = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    PUCHAR keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD resultLength = 0;
    ULONG bytesWritten = 0;
    NTSTATUS status;
    int success = 0;

    if (key == NULL ||
        plaintext == NULL ||
        nonce == NULL ||
        ciphertext == NULL ||
        ciphertextLength == NULL ||
        tag == NULL)
    {
        printLine("Invalid encryption argument");
        return 0;
    }

    *ciphertextLength = 0;

    /*
     * Generate a fresh nonce for every encryption operation.
     * GCM requires nonce uniqueness for a given key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        GCM_NONCE_SIZE,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Error generating the AES-GCM nonce");
        goto cleanup;
    }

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

    status = BCryptSetProperty(
        algorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error enabling AES-GCM mode");
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &resultLength,
        0);

    if (!NT_SUCCESS(status) ||
        resultLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Error obtaining the key-object size");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Error allocating the key object");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        algorithm,
        &keyHandle,
        keyObject,
        keyObjectLength,
        (PUCHAR)key,
        AES_256_KEY_SIZE,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error creating the AES key");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = GCM_NONCE_SIZE;
    authInfo.pbTag = tag;
    authInfo.cbTag = GCM_TAG_SIZE;

    /*
     * GCM does not add padding, so its ciphertext length equals the
     * plaintext length.
     */
    status = BCryptEncrypt(
        keyHandle,
        (PUCHAR)plaintext,
        plaintextLength,
        &authInfo,
        NULL,
        0,
        ciphertext,
        ciphertextCapacity,
        &bytesWritten,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error encrypting with AES-256-GCM");
        goto cleanup;
    }

    *ciphertextLength = bytesWritten;
    success = 1;

cleanup:
    if (keyHandle != NULL)
    {
        BCryptDestroyKey(keyHandle);
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
    }

    if (algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    if (!success)
    {
        SecureZeroMemory(tag, GCM_TAG_SIZE);
        SecureZeroMemory(nonce, GCM_NONCE_SIZE);

        if (ciphertextCapacity > 0)
        {
            SecureZeroMemory(ciphertext, ciphertextCapacity);
        }
    }

    return success;
}

void S02_entry(void)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BYTE key[AES_256_KEY_SIZE] = { 0 };
    BYTE nonce[GCM_NONCE_SIZE] = { 0 };
    BYTE tag[GCM_TAG_SIZE] = { 0 };
    BYTE ciphertext[sizeof(plaintext) - 1U] = { 0 };

    ULONG ciphertextLength = 0;
    NTSTATUS status;

    /*
     * This creates an ephemeral demonstration key. A real application should
     * obtain the key from a secure key-management system, TPM, HSM, Windows
     * credential facility, or an appropriately protected caller.
     */
    status = BCryptGenRandom(
        NULL,
        key,
        AES_256_KEY_SIZE,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Error generating the AES-256 key");
        goto cleanup;
    }

    if (!encryptAes256Gcm(
            key,
            plaintext,
            (ULONG)(sizeof(plaintext) - 1U),
            nonce,
            ciphertext,
            (ULONG)sizeof(ciphertext),
            &ciphertextLength,
            tag))
    {
        goto cleanup;
    }

    /*
     * The nonce and tag are not secret. They must accompany the ciphertext
     * for authenticated decryption.
     */
    printLine("Nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

    printLine("Authentication tag:");
    printBytesLine(tag, sizeof(tag));

cleanup:
    /*
     * Prevent the compiler from optimizing away erasure of sensitive data.
     */
    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(tag, sizeof(tag));
}
