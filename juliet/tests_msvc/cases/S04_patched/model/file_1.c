#include "common.h"

#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")

#define PAYLOAD "plaintext"

#define AES_256_KEY_SIZE 32U
#define GCM_NONCE_SIZE   12U

/*
 * This example uses a randomly generated, ephemeral AES key.
 *
 * A real application that needs to decrypt the data later should obtain the
 * key from a secure key store, HSM, TPM, or other protected secret-management
 * facility. The key must not be hard-coded into the executable.
 */
void S04_entry(void)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_AUTH_TAG_LENGTHS_STRUCT tagLengths;

    NTSTATUS status;
    DWORD bytesReturned = 0;
    DWORD keyObjectLength = 0;
    DWORD ciphertextLength = 0;
    DWORD tagLength = 0;

    BYTE keyMaterial[AES_256_KEY_SIZE];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE plaintext[] = PAYLOAD;
    BYTE ciphertext[sizeof(plaintext) - 1U];

    BYTE *keyObject = NULL;
    BYTE *authenticationTag = NULL;

    BOOL encryptionSucceeded = FALSE;

    SecureZeroMemory(keyMaterial, sizeof(keyMaterial));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(&authInfo, sizeof(authInfo));
    SecureZeroMemory(&tagLengths, sizeof(tagLengths));

    /*
     * Open the AES algorithm provider.
     */
    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        goto cleanup;
    }

    /*
     * Select authenticated AES-GCM rather than unauthenticated AES-CBC.
     */
    status = BCryptSetProperty(
        algorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        goto cleanup;
    }

    /*
     * Obtain the required size of the opaque key-object buffer.
     */
    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        sizeof(keyObjectLength),
        &bytesReturned,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        bytesReturned != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        goto cleanup;
    }

    /*
     * Determine a tag length supported by this provider.
     */
    status = BCryptGetProperty(
        algorithm,
        BCRYPT_AUTH_TAG_LENGTH,
        (PUCHAR)&tagLengths,
        sizeof(tagLengths),
        &bytesReturned,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        bytesReturned != sizeof(tagLengths) ||
        tagLengths.dwMaxLength == 0)
    {
        goto cleanup;
    }

    tagLength = tagLengths.dwMaxLength;

    keyObject = (BYTE *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    authenticationTag = (BYTE *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        tagLength);

    if (keyObject == NULL || authenticationTag == NULL)
    {
        goto cleanup;
    }

    /*
     * Generate the AES-256 key and a new 96-bit GCM nonce using the operating
     * system's cryptographically secure random-number generator.
     */
    status = BCryptGenRandom(
        NULL,
        keyMaterial,
        sizeof(keyMaterial),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        goto cleanup;
    }

    status = BCryptGenRandom(
        NULL,
        nonce,
        sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        algorithm,
        &key,
        keyObject,
        keyObjectLength,
        keyMaterial,
        sizeof(keyMaterial),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = tagLength;

    /*
     * AES-GCM does not add padding, so the ciphertext length is equal to the
     * plaintext length.
     */
    status = BCryptEncrypt(
        key,
        plaintext,
        (ULONG)(sizeof(plaintext) - 1U),
        &authInfo,
        NULL,
        0,
        ciphertext,
        sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        ciphertextLength != sizeof(ciphertext))
    {
        goto cleanup;
    }

    encryptionSucceeded = TRUE;

cleanup:
    /*
     * Do not print the plaintext or partially processed buffers on failure.
     */
    if (encryptionSucceeded)
    {
        printf("Nonce:      ");
        printBytesLine(nonce, sizeof(nonce));

        printf("Ciphertext: ");
        printBytesLine(ciphertext, ciphertextLength);

        printf("GCM tag:    ");
        printBytesLine(authenticationTag, tagLength);
    }
    else
    {
        fprintf(stderr, "Encryption failed.\n");
    }

    if (key != NULL)
    {
        BCryptDestroyKey(key);
        key = NULL;
    }

    /*
     * Clear plaintext and key material before releasing their storage.
     */
    SecureZeroMemory(plaintext, sizeof(plaintext));
    SecureZeroMemory(keyMaterial, sizeof(keyMaterial));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    if (authenticationTag != NULL)
    {
        SecureZeroMemory(authenticationTag, tagLength);
        HeapFree(GetProcessHeap(), 0, authenticationTag);
        authenticationTag = NULL;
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
    SecureZeroMemory(&tagLengths, sizeof(tagLengths));
}
