#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <stdlib.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_256_KEY_SIZE 32
#define GCM_NONCE_SIZE   12
#define GCM_TAG_SIZE     16

/*
 * Generates an ephemeral AES-256 key.
 *
 * For an application that must decrypt data in a later process, replace this
 * implementation with retrieval from secure key storage. Do not hard-code the
 * key in source code or an unprotected configuration file.
 */
BOOL M01_xLoad(BYTE *keyBuffer, ULONG keyBufferLength);

static BOOL M01_tagLengthIsSupported(
    const BCRYPT_AUTH_TAG_LENGTHS_STRUCT *tagLengths,
    ULONG requestedLength)
{
    if (requestedLength < tagLengths->dwMinLength ||
        requestedLength > tagLengths->dwMaxLength)
    {
        return FALSE;
    }

    /*
     * A zero increment means that the provider does not expose multiple
     * incremental sizes.
     */
    if (tagLengths->dwIncrement == 0)
    {
        return requestedLength == tagLengths->dwMinLength ||
               requestedLength == tagLengths->dwMaxLength;
    }

    return ((requestedLength - tagLengths->dwMinLength) %
            tagLengths->dwIncrement) == 0;
}

void M01_entry(void)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_AUTH_TAG_LENGTHS_STRUCT tagLengths;

    NTSTATUS status;
    DWORD keyObjectLength = 0;
    DWORD resultLength = 0;
    ULONG ciphertextLength = 0;

    BYTE *keyObject = NULL;
    BYTE keyMaterial[AES_256_KEY_SIZE];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE authenticationTag[GCM_TAG_SIZE];

    static const BYTE plaintext[] = "String to be encrypted";
    BYTE ciphertext[sizeof(plaintext) - 1];

    BOOL succeeded = FALSE;

    ZeroMemory(keyMaterial, sizeof(keyMaterial));
    ZeroMemory(nonce, sizeof(nonce));
    ZeroMemory(authenticationTag, sizeof(authenticationTag));
    ZeroMemory(ciphertext, sizeof(ciphertext));
    ZeroMemory(&tagLengths, sizeof(tagLengths));

    /*
     * Generate the AES-256 key using the operating system CSPRNG.
     */
    if (!M01_xLoad(keyMaterial, (ULONG)sizeof(keyMaterial)))
    {
        printLine("Error generating encryption key");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error opening the AES algorithm provider");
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

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error selecting AES-GCM mode");
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &resultLength,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        resultLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Error obtaining the key object size");
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithm,
        BCRYPT_AUTH_TAG_LENGTH,
        (PUCHAR)&tagLengths,
        (ULONG)sizeof(tagLengths),
        &resultLength,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        resultLength != sizeof(tagLengths) ||
        !M01_tagLengthIsSupported(&tagLengths, GCM_TAG_SIZE))
    {
        printLine("The AES provider does not support the requested GCM tag size");
        goto cleanup;
    }

    keyObject = (BYTE *)HeapAlloc(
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
        &key,
        keyObject,
        keyObjectLength,
        keyMaterial,
        (ULONG)sizeof(keyMaterial),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error creating the AES key");
        goto cleanup;
    }

    /*
     * The raw key has been imported into the CNG key object and is no longer
     * needed in this buffer.
     */
    SecureZeroMemory(keyMaterial, sizeof(keyMaterial));

    /*
     * Generate a fresh 96-bit nonce for this encryption operation. A nonce
     * must never be reused with the same AES-GCM key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error generating the AES-GCM nonce");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * No associated data is used by this example. If unencrypted metadata
     * needs integrity protection, provide it through pbAuthData/cbAuthData.
     */
    authInfo.pbAuthData = NULL;
    authInfo.cbAuthData = 0;

    status = BCryptEncrypt(
        key,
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
        printLine("Error encrypting data with AES-GCM");
        goto cleanup;
    }

    /*
     * All three values are needed for decryption:
     *
     *   - nonce
     *   - ciphertext
     *   - authentication tag
     *
     * The nonce and tag are not secret and may be stored with the ciphertext.
     */
    printLine("AES-GCM nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

    succeeded = TRUE;

cleanup:
    if (key != NULL)
    {
        BCryptDestroyKey(key);
        key = NULL;
    }

    /*
     * The key object may contain provider-specific key state, so clear it
     * before returning the memory to the process heap.
     */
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

    SecureZeroMemory(keyMaterial, sizeof(keyMaterial));

    if (!succeeded)
    {
        SecureZeroMemory(ciphertext, sizeof(ciphertext));
        SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    }

    /*
     * Nonces do not need to be secret, but clearing the local copy keeps the
     * cleanup behavior consistent.
     */
    SecureZeroMemory(nonce, sizeof(nonce));
}
