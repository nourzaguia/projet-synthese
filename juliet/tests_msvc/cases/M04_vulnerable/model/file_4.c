#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

BOOL M04_dUse(BYTE *cryptoKey, ULONG cryptoKeyLen)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE hAlgorithm;
    BCRYPT_KEY_HANDLE hKey;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    BYTE nonce[12];       /* Recommended 96-bit GCM nonce */
    BYTE tag[16];         /* 128-bit authentication tag */
    BYTE ciphertext[sizeof(plaintext) - 1];

    PUCHAR keyObject;
    ULONG keyObjectLen;
    ULONG propertyLen;
    ULONG ciphertextLen;
    NTSTATUS status;
    BOOL success;

    hAlgorithm = NULL;
    hKey = NULL;
    keyObject = NULL;
    keyObjectLen = 0;
    propertyLen = 0;
    ciphertextLen = 0;
    success = FALSE;

    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    if (cryptoKey == NULL || cryptoKeyLen != 32)
    {
        printLine("Invalid AES-256 key");
        goto cleanup;
    }

    /*
     * Use the system-preferred random-number generator to create a new
     * nonce for every encryption.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error generating AES-GCM nonce");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &hAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error opening AES algorithm provider");
        goto cleanup;
    }

    /*
     * Use authenticated AES-GCM rather than unauthenticated CBC.
     */
    status = BCryptSetProperty(
        hAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error enabling AES-GCM mode");
        goto cleanup;
    }

    /*
     * Determine how much memory the provider requires for the expanded
     * key object.
     */
    status = BCryptGetProperty(
        hAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLen,
        (ULONG)sizeof(keyObjectLen),
        &propertyLen,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        propertyLen != sizeof(keyObjectLen) ||
        keyObjectLen == 0)
    {
        printLine("Error obtaining AES key object size");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLen);

    if (keyObject == NULL)
    {
        printLine("Error allocating AES key object");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        hAlgorithm,
        &hKey,
        keyObject,
        keyObjectLen,
        cryptoKey,
        cryptoKeyLen,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error creating AES key");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = tag;
    authInfo.cbTag = (ULONG)sizeof(tag);

    /*
     * GCM does not require block padding, so ciphertext has the same
     * length as the plaintext. The authentication tag is returned in tag.
     */
    status = BCryptEncrypt(
        hKey,
        (PUCHAR)plaintext,
        (ULONG)(sizeof(plaintext) - 1),
        &authInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLen,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error encrypting with AES-GCM");
        goto cleanup;
    }

    /*
     * All three values are needed for later authenticated decryption.
     * The nonce and tag are not secret, but neither may be discarded.
     */
    printLine("AES-GCM nonce:");
    printBytesLine(nonce, (ULONG)sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLen);

    printLine("Authentication tag:");
    printBytesLine(tag, (ULONG)sizeof(tag));

    success = TRUE;

cleanup:
    if (hKey != NULL)
    {
        BCryptDestroyKey(hKey);
        hKey = NULL;
    }

    /*
     * The provider's key-object buffer can contain expanded key
     * material, so erase it before releasing it.
     */
    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLen);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (hAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        hAlgorithm = NULL;
    }

    /*
     * Ciphertext, nonce, and tag are not secrets, but clearing temporary
     * buffers avoids retaining unnecessary data in this demonstration.
     */
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(nonce, sizeof(nonce));

    return success;
}
