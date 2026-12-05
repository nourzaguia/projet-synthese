#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <limits.h>
#include <stddef.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#define M12_AES_KEY_SIZE          32
#define M12_PBKDF2_SALT_SIZE      16
#define M12_GCM_NONCE_SIZE        12
#define M12_GCM_TAG_SIZE          16
#define M12_PBKDF2_ITERATIONS     600000ULL

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

BOOL M12_bUse(const char *cryptoKey, size_t cryptoKeyLen)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE sha256Provider = NULL;
    BCRYPT_ALG_HANDLE aesProvider = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    NTSTATUS status;
    BYTE salt[M12_PBKDF2_SALT_SIZE] = { 0 };
    BYTE nonce[M12_GCM_NONCE_SIZE] = { 0 };
    BYTE tag[M12_GCM_TAG_SIZE] = { 0 };
    BYTE derivedKey[M12_AES_KEY_SIZE] = { 0 };
    BYTE ciphertext[sizeof(plaintext) - 1] = { 0 };

    PUCHAR keyObject = NULL;
    ULONG keyObjectSize = 0;
    ULONG propertySize = 0;
    ULONG ciphertextSize = 0;
    BOOL successful = FALSE;

    if (cryptoKey == NULL ||
        cryptoKeyLen == 0 ||
        cryptoKeyLen > ULONG_MAX)
    {
        printLine("Invalid encryption password");
        goto cleanup;
    }

    /*
     * Generate a fresh salt for PBKDF2. The salt is not secret and
     * must be stored with the ciphertext.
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
     * Generate a fresh 96-bit nonce, the recommended nonce size for
     * AES-GCM. A nonce must never be reused with the same AES key.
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
     * Open SHA-256 as an HMAC provider so that it can be used by
     * BCryptDeriveKeyPBKDF2.
     */
    status = BCryptOpenAlgorithmProvider(
        &sha256Provider,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to open the SHA-256 provider");
        goto cleanup;
    }

    /*
     * Derive a 256-bit key with a salt and work factor rather than
     * directly hashing the password once.
     */
    status = BCryptDeriveKeyPBKDF2(
        sha256Provider,
        (PUCHAR)cryptoKey,
        (ULONG)cryptoKeyLen,
        salt,
        (ULONG)sizeof(salt),
        M12_PBKDF2_ITERATIONS,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to derive the encryption key");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &aesProvider,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to open the AES provider");
        goto cleanup;
    }

    /*
     * Use authenticated AES-GCM instead of unauthenticated CBC with
     * a default or fixed IV.
     */
    status = BCryptSetProperty(
        aesProvider,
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
        aesProvider,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectSize,
        (ULONG)sizeof(keyObjectSize),
        &propertySize,
        0);

    if (!NT_SUCCESS(status) ||
        propertySize != sizeof(keyObjectSize) ||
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
        aesProvider,
        &aesKey,
        keyObject,
        keyObjectSize,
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
     * GCM does not pad the plaintext, so the ciphertext is the same
     * length as the plaintext. The authentication tag is returned
     * separately.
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
        &ciphertextSize,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("AES-GCM encryption failed");
        goto cleanup;
    }

    /*
     * All four values are needed for later decryption:
     *
     *   salt       - needed to derive the same key
     *   nonce      - needed by AES-GCM
     *   tag        - needed to authenticate the ciphertext
     *   ciphertext - encrypted data
     *
     * Salt, nonce, and tag are not secret and may be stored alongside
     * the ciphertext.
     */
    printLine("PBKDF2 salt:");
    printBytesLine(salt, (int)sizeof(salt));

    printLine("AES-GCM nonce:");
    printBytesLine(nonce, (int)sizeof(nonce));

    printLine("AES-GCM authentication tag:");
    printBytesLine(tag, (int)sizeof(tag));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, (int)ciphertextSize);

    successful = TRUE;

cleanup:
    if (aesKey != NULL)
    {
        BCryptDestroyKey(aesKey);
        aesKey = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectSize);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (aesProvider != NULL)
    {
        BCryptCloseAlgorithmProvider(aesProvider, 0);
        aesProvider = NULL;
    }

    if (sha256Provider != NULL)
    {
        BCryptCloseAlgorithmProvider(sha256Provider, 0);
        sha256Provider = NULL;
    }

    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    return successful;
}
