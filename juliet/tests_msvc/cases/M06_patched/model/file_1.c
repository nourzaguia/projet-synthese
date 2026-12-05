#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#define CRYPTO_KEY_BUFFER_SIZE 100
#define AES_KEY_SIZE           32
#define SALT_SIZE              16
#define GCM_NONCE_SIZE         12
#define GCM_TAG_SIZE           16

/*
 * Adjust this value based on the performance requirements of the target
 * system. The salt and iteration count must be retained with the ciphertext
 * for later decryption.
 */
#define PBKDF2_ITERATIONS 600000ULL

BOOL M06_bLoad(char *cryptoKey, size_t cryptoKeyBufferSize);

void M06_entry(void)
{
    char cryptoKey[CRYPTO_KEY_BUFFER_SIZE] = { 0 };

    static const BYTE plaintext[] = "String to be encrypted";

    BYTE salt[SALT_SIZE] = { 0 };
    BYTE nonce[GCM_NONCE_SIZE] = { 0 };
    BYTE authenticationTag[GCM_TAG_SIZE] = { 0 };
    BYTE derivedKey[AES_KEY_SIZE] = { 0 };
    BYTE ciphertext[sizeof(plaintext) - 1] = { 0 };

    BCRYPT_ALG_HANDLE hPbkdf2Algorithm = NULL;
    BCRYPT_ALG_HANDLE hAesAlgorithm = NULL;
    BCRYPT_KEY_HANDLE hAesKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    PUCHAR keyObject = NULL;
    ULONG keyObjectSize = 0;
    ULONG propertyResultSize = 0;
    ULONG ciphertextSize = 0;
    ULONG passwordSize = 0;

    NTSTATUS status;
    BOOL succeeded = FALSE;

    if (!M06_bLoad(cryptoKey, sizeof(cryptoKey)))
    {
        printLine("Unable to read a valid encryption password");
        goto cleanup;
    }

    passwordSize = (ULONG)strlen(cryptoKey);

    /*
     * Generate a unique salt for password-based key derivation.
     * The salt is not secret and is printed with the ciphertext.
     */
    status = BCryptGenRandom(
        NULL,
        salt,
        sizeof(salt),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("BCryptGenRandom failed while generating the salt");
        goto cleanup;
    }

    /*
     * Generate a unique nonce for this AES-GCM encryption operation.
     * A nonce must never be reused with the same AES key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("BCryptGenRandom failed while generating the nonce");
        goto cleanup;
    }

    /*
     * Open SHA-256 as an HMAC provider so it can be used by PBKDF2.
     */
    status = BCryptOpenAlgorithmProvider(
        &hPbkdf2Algorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to open the SHA-256 HMAC provider");
        goto cleanup;
    }

    /*
     * Derive a 256-bit key using PBKDF2-HMAC-SHA-256.
     */
    status = BCryptDeriveKeyPBKDF2(
        hPbkdf2Algorithm,
        (PUCHAR)cryptoKey,
        passwordSize,
        salt,
        sizeof(salt),
        PBKDF2_ITERATIONS,
        derivedKey,
        sizeof(derivedKey),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("PBKDF2 key derivation failed");
        goto cleanup;
    }

    /*
     * The plaintext password is no longer required after key derivation.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));

    status = BCryptOpenAlgorithmProvider(
        &hAesAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to open the AES provider");
        goto cleanup;
    }

    /*
     * Select authenticated AES-GCM rather than unauthenticated CBC.
     */
    status = BCryptSetProperty(
        hAesAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to select AES-GCM mode");
        goto cleanup;
    }

    status = BCryptGetProperty(
        hAesAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectSize,
        sizeof(keyObjectSize),
        &propertyResultSize,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        propertyResultSize != sizeof(keyObjectSize) ||
        keyObjectSize == 0)
    {
        printLine("Unable to determine the AES key object size");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectSize);

    if (keyObject == NULL)
    {
        printLine("Unable to allocate the AES key object");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        hAesAlgorithm,
        &hAesKey,
        keyObject,
        keyObjectSize,
        derivedKey,
        sizeof(derivedKey),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to create the AES key");
        goto cleanup;
    }

    /*
     * BCryptGenerateSymmetricKey has imported the key, so the temporary
     * derived-key buffer is no longer needed.
     */
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = sizeof(authenticationTag);

    status = BCryptEncrypt(
        hAesKey,
        (PUCHAR)plaintext,
        sizeof(plaintext) - 1,
        &authInfo,
        NULL,
        0,
        ciphertext,
        sizeof(ciphertext),
        &ciphertextSize,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("AES-GCM encryption failed");
        goto cleanup;
    }

    if (ciphertextSize != sizeof(ciphertext))
    {
        printLine("AES-GCM returned an unexpected ciphertext size");
        goto cleanup;
    }

    /*
     * All four values below are required for decryption:
     *
     *   - PBKDF2 salt
     *   - AES-GCM nonce
     *   - ciphertext
     *   - AES-GCM authentication tag
     *
     * The PBKDF2 iteration count must also be stored by a real serialized
     * message format.
     */
    printLine("PBKDF2-HMAC-SHA-256 iterations: 600000");

    printLine("Salt:");
    printBytesLine(salt, (DWORD)sizeof(salt));

    printLine("AES-GCM nonce:");
    printBytesLine(nonce, (DWORD)sizeof(nonce));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, (DWORD)ciphertextSize);

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, (DWORD)sizeof(authenticationTag));

    succeeded = TRUE;

cleanup:
    /*
     * Wipe secrets even if an error happened before their normal lifetime
     * ended. Salt, nonce, ciphertext, and authentication tags are not secret.
     */
    SecureZeroMemory(cryptoKey, sizeof(cryptoKey));
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    if (hAesKey != NULL)
    {
        BCryptDestroyKey(hAesKey);
        hAesKey = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectSize);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (hAesAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(hAesAlgorithm, 0);
        hAesAlgorithm = NULL;
    }

    if (hPbkdf2Algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(hPbkdf2Algorithm, 0);
        hPbkdf2Algorithm = NULL;
    }

    if (!succeeded)
    {
        printLine("Encryption was not completed");
    }
}
