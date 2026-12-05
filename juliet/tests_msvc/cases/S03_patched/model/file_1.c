#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#include <stdio.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

#define PASSWORD_BUFFER_SIZE 100U
#define MIN_PASSWORD_LENGTH  12U

#define SALT_LENGTH           16U
#define AES_KEY_LENGTH        32U
#define GCM_NONCE_LENGTH      12U
#define GCM_TAG_LENGTH        16U

/*
 * The iteration count should be periodically reviewed and increased as
 * hardware becomes faster. Applications should select the highest value
 * that provides acceptable latency in their environment.
 */
#define PBKDF2_ITERATIONS 600000ULL

static void clearSensitiveMemory(void *buffer, SIZE_T length)
{
    if (buffer != NULL && length != 0)
    {
        SecureZeroMemory(buffer, length);
    }
}

/*
 * Reads a complete line without silently dropping a password character.
 *
 * Returns nonzero on success and zero on failure. The newline is removed.
 * A password of exactly PASSWORD_BUFFER_SIZE - 1 characters is accepted
 * if the following character is a newline or EOF.
 */
static int readPassword(char *buffer, size_t bufferSize)
{
    size_t length;
    int nextCharacter;

    if (buffer == NULL || bufferSize < 2)
    {
        return 0;
    }

    buffer[0] = '\0';

    if (fgets(buffer, (int)bufferSize, stdin) == NULL)
    {
        printLine("Unable to read the passphrase.");
        return 0;
    }

    length = strlen(buffer);

    if (length > 0 && buffer[length - 1] == '\n')
    {
        buffer[--length] = '\0';

        /*
         * This handles streams where CR and LF were not translated into
         * a single newline character.
         */
        if (length > 0 && buffer[length - 1] == '\r')
        {
            buffer[--length] = '\0';
        }
    }
    else
    {
        /*
         * Determine whether the input ended normally or was too long for
         * the buffer. This also permits a final line with no newline.
         */
        nextCharacter = getchar();

        if (nextCharacter != '\n' && nextCharacter != EOF)
        {
            do
            {
                nextCharacter = getchar();
            }
            while (nextCharacter != '\n' && nextCharacter != EOF);

            clearSensitiveMemory(buffer, bufferSize);
            printLine("The passphrase is too long.");
            return 0;
        }

        /*
         * Strip a possible CR when the stream presents CRLF separately.
         */
        length = strlen(buffer);
        if (length > 0 && buffer[length - 1] == '\r')
        {
            buffer[length - 1] = '\0';
        }
    }

    return 1;
}

void S03_entry(void)
{
    static const unsigned char plaintext[] = "String to be encrypted";

    char password[PASSWORD_BUFFER_SIZE];

    unsigned char salt[SALT_LENGTH];
    unsigned char derivedKey[AES_KEY_LENGTH];
    unsigned char nonce[GCM_NONCE_LENGTH];
    unsigned char authenticationTag[GCM_TAG_LENGTH];
    unsigned char ciphertext[sizeof(plaintext) - 1];

    BCRYPT_ALG_HANDLE hashProvider = NULL;
    BCRYPT_ALG_HANDLE aesProvider = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    PUCHAR keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD resultLength = 0;
    ULONG ciphertextLength = 0;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    NTSTATUS status;

    size_t passwordLength = 0;
    int success = 0;

    ZeroMemory(password, sizeof(password));
    ZeroMemory(salt, sizeof(salt));
    ZeroMemory(derivedKey, sizeof(derivedKey));
    ZeroMemory(nonce, sizeof(nonce));
    ZeroMemory(authenticationTag, sizeof(authenticationTag));
    ZeroMemory(ciphertext, sizeof(ciphertext));
    ZeroMemory(&authInfo, sizeof(authInfo));

    if (!readPassword(password, sizeof(password)))
    {
        goto cleanup;
    }

    passwordLength = strlen(password);

    if (passwordLength < MIN_PASSWORD_LENGTH)
    {
        printLine("The passphrase must contain at least 12 characters.");
        goto cleanup;
    }

    /*
     * Generate a fresh random salt. The salt is not secret and must be
     * stored with the ciphertext so that the key can later be derived.
     */
    status = BCryptGenRandom(
        NULL,
        salt,
        (ULONG)sizeof(salt),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to generate the PBKDF2 salt.");
        goto cleanup;
    }

    /*
     * Open SHA-256 as an HMAC provider for PBKDF2-HMAC-SHA-256.
     */
    status = BCryptOpenAlgorithmProvider(
        &hashProvider,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to open the SHA-256 provider.");
        goto cleanup;
    }

    /*
     * Derive a 256-bit encryption key using a random salt and a substantial
     * work factor instead of applying one fast SHA-256 hash.
     */
    status = BCryptDeriveKeyPBKDF2(
        hashProvider,
        (PUCHAR)password,
        (ULONG)passwordLength,
        salt,
        (ULONG)sizeof(salt),
        PBKDF2_ITERATIONS,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to derive the encryption key.");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &aesProvider,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to open the AES provider.");
        goto cleanup;
    }

    /*
     * AES-GCM provides confidentiality and authentication. It avoids the
     * unauthenticated CBC encryption and default/predictable IV behavior
     * present in the original implementation.
     */
    status = BCryptSetProperty(
        aesProvider,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to enable AES-GCM mode.");
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesProvider,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &resultLength,
        0);

    if (!NT_SUCCESS(status) ||
        resultLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Unable to obtain the AES key-object size.");
        goto cleanup;
    }

    keyObject = (PUCHAR)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Unable to allocate the AES key object.");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        aesProvider,
        &aesKey,
        keyObject,
        keyObjectLength,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to create the AES key.");
        goto cleanup;
    }

    /*
     * A new nonce is generated for every encryption. GCM nonces must never
     * be reused with the same key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        printLine("Unable to generate the AES-GCM nonce.");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);
    authInfo.pbTag = authenticationTag;
    authInfo.cbTag = (ULONG)sizeof(authenticationTag);

    /*
     * No padding is used for GCM. The ciphertext has the same length as
     * the plaintext, while authenticationTag contains the integrity tag.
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
        printLine("AES-GCM encryption failed.");
        goto cleanup;
    }

    /*
     * All four values are required for later decryption. Salt, nonce, and
     * authentication tag are not secret and may be stored with ciphertext.
     *
     * The PBKDF2 algorithm and iteration count must also be recorded by a
     * real file/message format. They are fixed constants in this example.
     */
    printLine("Salt:");
    printBytesLine(salt, sizeof(salt));

    printLine("Nonce:");
    printBytesLine(nonce, sizeof(nonce));

    printLine("Authentication tag:");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

    printLine("Ciphertext:");
    printBytesLine(ciphertext, ciphertextLength);

    success = 1;

cleanup:
    if (aesKey != NULL)
    {
        BCryptDestroyKey(aesKey);
        aesKey = NULL;
    }

    if (keyObject != NULL)
    {
        clearSensitiveMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (aesProvider != NULL)
    {
        BCryptCloseAlgorithmProvider(aesProvider, 0);
        aesProvider = NULL;
    }

    if (hashProvider != NULL)
    {
        BCryptCloseAlgorithmProvider(hashProvider, 0);
        hashProvider = NULL;
    }

    /*
     * Remove the passphrase and derived AES key from memory on both success
     * and failure paths.
     */
    clearSensitiveMemory(password, sizeof(password));
    clearSensitiveMemory(derivedKey, sizeof(derivedKey));

    if (!success)
    {
        printLine("Encryption was not completed.");
    }
}
