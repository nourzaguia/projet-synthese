#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_256_KEY_SIZE 32
#define GCM_NONCE_SIZE   12
#define GCM_TAG_SIZE     16

void M05_eUse(const BYTE *cryptoKey, ULONG cryptoKeyLength)
{
    BCRYPT_ALG_HANDLE algorithmHandle = NULL;
    BCRYPT_KEY_HANDLE keyHandle = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    NTSTATUS status;
    BYTE *keyObject = NULL;
    ULONG keyObjectLength = 0;
    ULONG propertyLength = 0;
    ULONG ciphertextLength = 0;

    BYTE plaintext[] = "String to be encrypted";
    BYTE ciphertext[sizeof(plaintext) - 1] = {0};
    BYTE nonce[GCM_NONCE_SIZE] = {0};
    BYTE authenticationTag[GCM_TAG_SIZE] = {0};

    if (cryptoKey == NULL || cryptoKeyLength != AES_256_KEY_SIZE)
    {
        printLine("A 32-byte AES-256 key is required");
        return;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    status = BCryptOpenAlgorithmProvider(
        &algorithmHandle,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error opening the AES algorithm provider");
        goto cleanup;
    }

    /*
     * Select authenticated AES-GCM instead of unauthenticated CBC
     * encryption with a default or fixed IV.
     */
    status = BCryptSetProperty(
        algorithmHandle,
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
        algorithmHandle,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Error obtaining the AES key-object size");
        goto cleanup;
    }

    keyObject = (BYTE *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Error allocating the AES key object");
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

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Error creating the AES encryption key");
        goto cleanup;
    }

    /*
     * A fresh 96-bit nonce is generated for this GCM encryption operation.
     * The nonce is not secret, but it must not be reused with the same key.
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

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * No additional authenticated data is used in this example.
     * If the application has unencrypted metadata that must be protected
     * from modification, assign it to authInfo.pbAuthData/cbAuthData.
     */
    authInfo.pbAuthData = NULL;
    authInfo.cbAuthData = 0;

    status = BCryptEncrypt(
        keyHandle,
        plaintext,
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
        printLine("Error encrypting with AES-GCM");
        goto cleanup;
    }

    /*
     * The nonce and authentication tag must be retained with the ciphertext
     * for later authenticated decryption. Neither value is secret.
     */
    printLine("Nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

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

    SecureZeroMemory(plaintext, sizeof(plaintext));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(nonce, sizeof(nonce));
}
