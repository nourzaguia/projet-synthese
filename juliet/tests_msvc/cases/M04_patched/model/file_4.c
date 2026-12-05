#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <limits.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#define AES_256_KEY_SIZE          32
#define PBKDF2_SALT_SIZE          16
#define GCM_NONCE_SIZE            12
#define GCM_TAG_SIZE              16
#define PBKDF2_ITERATION_COUNT    600000ULL

void M04_dUse(const char *cryptoKey)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE hashAlgorithm = NULL;
    BCRYPT_ALG_HANDLE aesAlgorithm = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    BYTE salt[PBKDF2_SALT_SIZE];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE tag[GCM_TAG_SIZE];
    BYTE derivedKey[AES_256_KEY_SIZE];
    BYTE ciphertext[sizeof(plaintext) - 1];

    BYTE *keyObject = NULL;

    DWORD keyObjectLength = 0;
    DWORD propertyResultLength = 0;
    ULONG ciphertextLength = 0;
    ULONG passwordLength;
    size_t passwordSize;

    NTSTATUS status;
    int success = 0;

    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    if (cryptoKey == NULL)
    {
        printLine("Invalid encryption passphrase");
        goto cleanup;
    }

    passwordSize = strlen(cryptoKey);

    if (passwordSize == 0 || passwordSize > ULONG_MAX)
    {
        printLine("Invalid encryption passphrase length");
        goto cleanup;
    }

    passwordLength = (ULONG)passwordSize;

    /*
     * Generate a new random salt for every password-derived key.
     */
    status = BCryptGenRandom(
        NULL,
        salt,
        (ULONG)sizeof(salt),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to generate the PBKDF2 salt");
        goto cleanup;
    }

    /*
     * Generate a new 96-bit nonce for every AES-GCM encryption operation.
     * A nonce must never be reused with the same key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to generate the AES-GCM nonce");
        goto cleanup;
    }

    /*
     * Open SHA-256 in HMAC mode for PBKDF2-HMAC-SHA-256.
     */
    status = BCryptOpenAlgorithmProvider(
        &hashAlgorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to open the SHA-256 provider");
        goto cleanup;
    }

    /*
     * Derive a 256-bit AES key from the passphrase using a random salt and a
     * deliberately expensive iteration count.
     */
    status = BCryptDeriveKeyPBKDF2(
        hashAlgorithm,
        (PUCHAR)cryptoKey,
        passwordLength,
        salt,
        (ULONG)sizeof(salt),
        PBKDF2_ITERATION_COUNT,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to derive the AES key");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &aesAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to open the AES provider");
        goto cleanup;
    }

    /*
     * Use authenticated AES-GCM rather than unauthenticated CBC encryption.
     */
    status = BCryptSetProperty(
        aesAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to configure AES-GCM");
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyResultLength,
        0);

    if (!NT_SUCCESS(status) ||
        propertyResultLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Unable to obtain the AES key-object size");
        goto cleanup;
    }

    keyObject = (BYTE *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Unable to allocate the AES key object");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        aesAlgorithm,
        &aesKey,
        keyObject,
        keyObjectLength,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to create the AES key");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = tag;
    authInfo.cbTag = (ULONG)sizeof(tag);

    /*
     * No separate padding is required for GCM, and GCM produces ciphertext
     * with the same length as the plaintext. The authentication tag is
     * returned in 'tag'.
     */
    status = BCryptEncrypt(
        aesKey,
        (PUCHAR)plaintext,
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
        printLine("AES-GCM encryption failed");
        goto cleanup;
    }

    /*
     * The salt and nonce are not secrets. They must accompany the ciphertext.
     * The authentication tag is required to verify integrity during
     * decryption. The PBKDF2 iteration count must also be known to decrypt.
     */
    printLine("PBKDF2 iteration count: 600000");

    printLine("Salt:");
    printBytesLine(salt, sizeof(salt));

    printLine("Nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

    printLine("Authentication tag:");
    printBytesLine(tag, sizeof(tag));

    success = 1;

cleanup:
    if (aesKey != NULL)
    {
        BCryptDestroyKey(aesKey);
        aesKey = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (aesAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(aesAlgorithm, 0);
        aesAlgorithm = NULL;
    }

    if (hashAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(hashAlgorithm, 0);
        hashAlgorithm = NULL;
    }

    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    /*
     * Ciphertext, salt, nonce, and tag are not secret. Clear the temporary
     * buffers anyway after output so this function leaves minimal state.
     */
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(salt, sizeof(salt));

    if (!success)
    {
        printLine("Encryption was not completed");
    }
}
