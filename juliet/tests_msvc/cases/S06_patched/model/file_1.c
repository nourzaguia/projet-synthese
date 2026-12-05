// ===== file_1.c =====
#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")

#define PAYLOAD "plaintext"

#define AES_KEY_SIZE      32U  /* AES-256 */
#define GCM_NONCE_SIZE    12U  /* Recommended size for GCM */
#define GCM_TAG_SIZE      16U

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

void S06_entry(void)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE encryptionKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    NTSTATUS status;
    DWORD bytesReturned = 0;
    DWORD keyObjectLength = 0;
    DWORD ciphertextLength = 0;

    BYTE key[AES_KEY_SIZE] = {0};
    BYTE nonce[GCM_NONCE_SIZE] = {0};
    BYTE authenticationTag[GCM_TAG_SIZE] = {0};

    BYTE plaintext[] = PAYLOAD;
    BYTE ciphertext[sizeof(plaintext) - 1U] = {0};

    BYTE *keyObject = NULL;

    BOOL encryptionSucceeded = FALSE;

    if (globalFive != 5)
    {
        return;
    }

    /*
     * Generate a fresh, cryptographically secure AES-256 key.
     *
     * In a real application, this key must be securely stored or exchanged
     * with the intended recipient, for example using DPAPI, a key vault, or
     * public-key key wrapping. It must not be logged or transmitted alongside
     * the ciphertext in plaintext.
     */
    status = BCryptGenRandom(
        NULL,
        key,
        (ULONG)sizeof(key),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        fprintf(stderr, "Failed to generate the encryption key.\n");
        goto cleanup;
    }

    /*
     * GCM requires a unique nonce for each encryption performed with a given
     * key. A random 96-bit nonce is appropriate here because a new random key
     * is also generated for every invocation.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        fprintf(stderr, "Failed to generate the GCM nonce.\n");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        fprintf(stderr, "Failed to open the AES algorithm provider.\n");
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
        fprintf(stderr, "Failed to configure AES-GCM mode.\n");
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &bytesReturned,
        0);

    if (!NT_SUCCESS(status) ||
        bytesReturned != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        fprintf(stderr, "Failed to obtain the AES key-object size.\n");
        goto cleanup;
    }

    keyObject = (BYTE *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        fprintf(stderr, "Failed to allocate the AES key object.\n");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        algorithm,
        &encryptionKey,
        keyObject,
        keyObjectLength,
        key,
        (ULONG)sizeof(key),
        0);

    if (!NT_SUCCESS(status))
    {
        fprintf(stderr, "Failed to create the AES encryption key.\n");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    status = BCryptEncrypt(
        encryptionKey,
        plaintext,
        (ULONG)(sizeof(plaintext) - 1U),
        &authInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (!NT_SUCCESS(status) ||
        ciphertextLength != sizeof(ciphertext))
    {
        fprintf(stderr, "AES-GCM encryption failed.\n");
        goto cleanup;
    }

    encryptionSucceeded = TRUE;

cleanup:
    if (encryptionKey != NULL)
    {
        BCryptDestroyKey(encryptionKey);
        encryptionKey = NULL;
    }

    if (algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        algorithm = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    /*
     * Remove key material and plaintext from writable memory before returning.
     */
    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(plaintext, sizeof(plaintext));

    /*
     * Output only authenticated ciphertext. The key is deliberately not
     * printed. The nonce and tag are not secret and are required for
     * decryption and authentication.
     *
     * Output order:
     *   1. GCM nonce
     *   2. Ciphertext
     *   3. GCM authentication tag
     */
    if (encryptionSucceeded)
    {
        printBytesLine(nonce, sizeof(nonce));
        printBytesLine(ciphertext, ciphertextLength);
        printBytesLine(authenticationTag, sizeof(authenticationTag));
    }

    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(nonce, sizeof(nonce));
}
