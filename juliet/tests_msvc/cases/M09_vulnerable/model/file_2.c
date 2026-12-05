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

BOOL M09_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_AUTH_TAG_LENGTHS_STRUCT tagLengths;

    BYTE plaintext[] = "String to be encrypted";
    BYTE ciphertext[sizeof(plaintext) - 1];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE authenticationTag[GCM_TAG_SIZE];

    PUCHAR keyObject = NULL;

    ULONG keyObjectLength = 0;
    ULONG propertyLength = 0;
    ULONG ciphertextLength = 0;

    NTSTATUS status;
    BOOL success = FALSE;

    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(&tagLengths, sizeof(tagLengths));

    if (cryptoKey == NULL || cryptoKeyLength != AES_256_KEY_SIZE)
    {
        printLine("Invalid AES-256 key");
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

    /*
     * Use GCM rather than unauthenticated CBC encryption. GCM provides both
     * confidentiality and protection against undetected ciphertext changes.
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
     * Confirm that the provider supports the requested 128-bit GCM tag.
     */
    status = BCryptGetProperty(
        algorithm,
        BCRYPT_AUTH_TAG_LENGTH,
        (PUCHAR)&tagLengths,
        (ULONG)sizeof(tagLengths),
        &propertyLength,
        0);

    if (!NT_SUCCESS(status) ||
        propertyLength != sizeof(tagLengths) ||
        GCM_TAG_SIZE < tagLengths.dwMinLength ||
        GCM_TAG_SIZE > tagLengths.dwMaxLength ||
        (tagLengths.dwIncrement != 0 &&
         ((GCM_TAG_SIZE - tagLengths.dwMinLength) %
          tagLengths.dwIncrement) != 0))
    {
        printLine("The AES provider does not support the requested GCM tag");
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
     * A fresh nonce is required for every encryption performed under a
     * particular GCM key. A 96-bit nonce is the standard size for GCM.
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

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * GCM does not require padding. The ciphertext has the same length as
     * the plaintext. The terminating NUL is deliberately not encrypted.
     */
    status = BCryptEncrypt(
        key,
        plaintext,
        (ULONG)(sizeof(plaintext) - 1),
        &authInfo,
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

    /*
     * The nonce and authentication tag are not secret. They must accompany
     * the ciphertext so that a recipient possessing the key can decrypt and
     * authenticate it.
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
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(&authInfo, sizeof(authInfo));
    SecureZeroMemory(&tagLengths, sizeof(tagLengths));

    return success;
}
