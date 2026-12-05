#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <limits.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

#define AES_256_KEY_SIZE       32
#define PBKDF2_SALT_SIZE       16
#define GCM_NONCE_SIZE         12
#define GCM_TAG_SIZE           16
#define PBKDF2_ITERATION_COUNT 600000ULL

void M03_cUse(const char *cryptoKey)
{
    BCRYPT_ALG_HANDLE pbkdfAlgorithm = NULL;
    BCRYPT_ALG_HANDLE aesAlgorithm = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    NTSTATUS status;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authenticationInfo;

    BYTE salt[PBKDF2_SALT_SIZE];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE authenticationTag[GCM_TAG_SIZE];
    BYTE derivedKey[AES_256_KEY_SIZE];

    BYTE plaintext[] = "String to be encrypted";
    BYTE ciphertext[sizeof(plaintext) - 1];

    PUCHAR keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    ULONG ciphertextLength = 0;
    ULONG plaintextLength;
    ULONG passwordLength;

    int encryptionSucceeded = 0;

    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    if (cryptoKey == NULL)
    {
        printLine("Invalid encryption passphrase");
        goto cleanup;
    }

    if (strlen(cryptoKey) > ULONG_MAX)
    {
        printLine("Encryption passphrase is too long");
        goto cleanup;
    }

    passwordLength = (ULONG)strlen(cryptoKey);
    plaintextLength = (ULONG)(sizeof(plaintext) - 1);

    /*
     * Generate a new salt for every PBKDF2 operation. The salt is public and
     * must be stored alongside the ciphertext.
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
     * A 96-bit nonce is the standard nonce size for GCM. It must be unique
     * for every encryption performed with a particular key.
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
     * Open SHA-256 as an HMAC provider so it can be used by PBKDF2.
     */
    status = BCryptOpenAlgorithmProvider(
        &pbkdfAlgorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to open the SHA-256 provider");
        goto cleanup;
    }

    /*
     * Derive a 256-bit key using a salted and deliberately expensive
     * password-based key derivation function.
     */
    status = BCryptDeriveKeyPBKDF2(
        pbkdfAlgorithm,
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
        printLine("Unable to derive the encryption key");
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
     * GCM provides both encryption and authentication. This prevents
     * undetected ciphertext modification.
     */
    status = BCryptSetProperty(
        aesAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to select AES-GCM mode");
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!NT_SUCCESS(status) ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Unable to obtain the AES key-object size");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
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

    BCRYPT_INIT_AUTH_MODE_INFO(authenticationInfo);

    authenticationInfo.pbNonce = nonce;
    authenticationInfo.cbNonce = (ULONG)sizeof(nonce);
    authenticationInfo.pbTag = authenticationTag;
    authenticationInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * No padding flag is used for GCM. GCM can encrypt plaintext of any
     * length, and the ciphertext has the same length as the plaintext.
     */
    status = BCryptEncrypt(
        aesKey,
        plaintext,
        plaintextLength,
        &authenticationInfo,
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

    encryptionSucceeded = 1;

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

    if (pbkdfAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(pbkdfAlgorithm, 0);
        pbkdfAlgorithm = NULL;
    }

    /*
     * Remove raw key material as soon as the cryptographic operation has
     * completed.
     */
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    if (encryptionSucceeded)
    {
        /*
         * All four values are needed for decryption:
         *
         *   - Salt: used to derive the same key from the passphrase.
         *   - Nonce: supplied to AES-GCM during decryption.
         *   - Tag: used to authenticate the ciphertext.
         *   - Ciphertext: the encrypted message.
         *
         * The salt, nonce, and tag are not secret.
         */
        printLine("PBKDF2 salt:");
        printBytesLine(salt, sizeof(salt));

        printLine("AES-GCM nonce:");
        printBytesLine(nonce, sizeof(nonce));

        printLine("AES-GCM authentication tag:");
        printBytesLine(authenticationTag, sizeof(authenticationTag));

        printLine("Ciphertext:");
        printBytesLine(ciphertext, ciphertextLength);
    }

    SecureZeroMemory(plaintext, sizeof(plaintext));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(salt, sizeof(salt));
}
