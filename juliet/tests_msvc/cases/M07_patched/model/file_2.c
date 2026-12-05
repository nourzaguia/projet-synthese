#include "common.h"
#include <windows.h>
#include <bcrypt.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#define AES_KEY_SIZE            32
#define PBKDF2_SALT_SIZE        16
#define GCM_NONCE_SIZE          12
#define GCM_TAG_SIZE            16
#define PBKDF2_ITERATION_COUNT  600000ULL

void M07_bUse(const char *cryptoKey)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE hSha256 = NULL;
    BCRYPT_ALG_HANDLE hAes = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_KEY_LENGTHS_STRUCT tagLengths;

    NTSTATUS status = 0;

    BYTE salt[PBKDF2_SALT_SIZE];
    BYTE nonce[GCM_NONCE_SIZE];
    BYTE tag[GCM_TAG_SIZE];
    BYTE keyMaterial[AES_KEY_SIZE];
    BYTE ciphertext[sizeof(plaintext) - 1];

    PUCHAR keyObject = NULL;

    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    ULONG ciphertextLength = 0;
    ULONG passwordLength = 0;
    size_t passwordLengthSize = 0;

    int encryptionSucceeded = 0;

    ZeroMemory(salt, sizeof(salt));
    ZeroMemory(nonce, sizeof(nonce));
    ZeroMemory(tag, sizeof(tag));
    ZeroMemory(keyMaterial, sizeof(keyMaterial));
    ZeroMemory(ciphertext, sizeof(ciphertext));
    ZeroMemory(&tagLengths, sizeof(tagLengths));

    if (cryptoKey == NULL)
    {
        printLine("Invalid crypto key");
        goto cleanup;
    }

    passwordLengthSize = strlen(cryptoKey);

    if (passwordLengthSize == 0 || passwordLengthSize > ULONG_MAX)
    {
        printLine("Invalid crypto key length");
        goto cleanup;
    }

    passwordLength = (ULONG)passwordLengthSize;

    /*
     * Generate a fresh salt for PBKDF2. The salt is not secret and must be
     * stored with the encrypted output.
     */
    status = BCryptGenRandom(
        NULL,
        salt,
        (ULONG)sizeof(salt),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Error generating the PBKDF2 salt");
        goto cleanup;
    }

    /*
     * Open SHA-256 in HMAC mode because PBKDF2 is based on a pseudorandom
     * function such as HMAC-SHA-256.
     */
    status = BCryptOpenAlgorithmProvider(
        &hSha256,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!NT_SUCCESS(status))
    {
        printLine("Error opening the SHA-256 provider");
        goto cleanup;
    }

    /*
     * Derive a 256-bit key using a random salt and a deliberately expensive
     * iteration count rather than hashing the password once.
     */
    status = BCryptDeriveKeyPBKDF2(
        hSha256,
        (PUCHAR)cryptoKey,
        passwordLength,
        salt,
        (ULONG)sizeof(salt),
        PBKDF2_ITERATION_COUNT,
        keyMaterial,
        (ULONG)sizeof(keyMaterial),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error deriving the encryption key");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &hAes,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error opening the AES provider");
        goto cleanup;
    }

    /*
     * AES-GCM provides both confidentiality and authentication. This avoids
     * unauthenticated CBC encryption and padding-oracle-style weaknesses.
     */
    status = BCryptSetProperty(
        hAes,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error enabling AES-GCM mode");
        goto cleanup;
    }

    /*
     * Verify that the provider supports the selected 16-byte GCM tag size.
     */
    status = BCryptGetProperty(
        hAes,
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
        hAes,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!NT_SUCCESS(status) ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Error obtaining the AES key object size");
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
        hAes,
        &hKey,
        keyObject,
        keyObjectLength,
        keyMaterial,
        (ULONG)sizeof(keyMaterial),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Error creating the AES key");
        goto cleanup;
    }

    /*
     * The BCrypt key object now contains the generated key, so the temporary
     * PBKDF2 output can be removed as soon as possible.
     */
    SecureZeroMemory(keyMaterial, sizeof(keyMaterial));

    /*
     * Every AES-GCM encryption under a key requires a unique nonce. A fresh
     * random 96-bit nonce is generated here and emitted with the ciphertext.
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
    authInfo.pbTag = tag;
    authInfo.cbTag = (ULONG)sizeof(tag);

    status = BCryptEncrypt(
        hKey,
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
        printLine("Error encrypting with AES-GCM");
        goto cleanup;
    }

    encryptionSucceeded = 1;

cleanup:
    if (encryptionSucceeded)
    {
        /*
         * All four values are required for later decryption:
         *
         * - Salt: used to derive the same key from the password.
         * - Nonce: required by AES-GCM and must be unique per encryption.
         * - Tag: authenticates the ciphertext and associated parameters.
         * - Ciphertext: the encrypted data.
         */
        printLine("PBKDF2 salt:");
        printBytesLine(salt, (DWORD)sizeof(salt));

        printLine("AES-GCM nonce:");
        printBytesLine(nonce, (DWORD)sizeof(nonce));

        printLine("AES-GCM authentication tag:");
        printBytesLine(tag, (DWORD)sizeof(tag));

        printLine("Ciphertext:");
        printBytesLine(ciphertext, (DWORD)ciphertextLength);
    }

    if (hKey != NULL)
    {
        BCryptDestroyKey(hKey);
        hKey = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (hAes != NULL)
    {
        BCryptCloseAlgorithmProvider(hAes, 0);
        hAes = NULL;
    }

    if (hSha256 != NULL)
    {
        BCryptCloseAlgorithmProvider(hSha256, 0);
        hSha256 = NULL;
    }

    SecureZeroMemory(keyMaterial, sizeof(keyMaterial));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(salt, sizeof(salt));
}
