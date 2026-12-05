#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_256_KEY_SIZE 32
#define GCM_NONCE_SIZE   12
#define GCM_TAG_SIZE     16

BOOL M03_cUse(const BYTE *cryptoKey, ULONG cryptoKeyLength)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    BYTE nonce[GCM_NONCE_SIZE];
    BYTE tag[GCM_TAG_SIZE];
    BYTE ciphertext[sizeof(plaintext) - 1];

    BYTE *keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    ULONG ciphertextLength = 0;

    NTSTATUS status;
    BOOL result = FALSE;

    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    if (cryptoKey == NULL || cryptoKeyLength != AES_256_KEY_SIZE)
    {
        printLine("Invalid AES-256 key");
        goto cleanup;
    }

    /*
     * Open the AES algorithm provider.
     */
    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (status < 0)
    {
        printLine("Error opening AES algorithm provider");
        goto cleanup;
    }

    /*
     * Use GCM so encryption also provides integrity and authenticity.
     */
    status = BCryptSetProperty(
        algorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (status < 0)
    {
        printLine("Error selecting AES-GCM mode");
        goto cleanup;
    }

    /*
     * Determine how much provider-managed storage the key object needs.
     */
    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (status < 0 ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Error obtaining AES key object size");
        goto cleanup;
    }

    keyObject = (BYTE *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Error allocating AES key object");
        goto cleanup;
    }

    /*
     * Create the AES key from the randomly generated 256-bit key bytes.
     */
    status = BCryptGenerateSymmetricKey(
        algorithm,
        &key,
        keyObject,
        keyObjectLength,
        (PUCHAR)cryptoKey,
        cryptoKeyLength,
        0);

    if (status < 0)
    {
        printLine("Error creating AES key");
        goto cleanup;
    }

    /*
     * Generate a new 96-bit GCM nonce for this encryption operation.
     * The nonce is not secret, but it must not be reused with the same key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status < 0)
    {
        printLine("Error generating AES-GCM nonce");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = tag;
    authInfo.cbTag = (ULONG)sizeof(tag);

    /*
     * GCM is a streaming mode and does not add block padding, so the
     * ciphertext has the same length as the plaintext.
     */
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

    if (status < 0 || ciphertextLength != sizeof(ciphertext))
    {
        printLine("Error encrypting data with AES-GCM");
        goto cleanup;
    }

    /*
     * All three values are needed for decryption:
     *   - nonce
     *   - ciphertext
     *   - authentication tag
     *
     * The key must be supplied separately through secure key management.
     */
    printLine("Nonce:");
    printBytesLine(nonce, (int)sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, (int)ciphertextLength);

    printLine("Authentication tag:");
    printBytesLine(tag, (int)sizeof(tag));

    result = TRUE;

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

    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(nonce, sizeof(nonce));

    return result;
}
