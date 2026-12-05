// ===== file_1.c =====

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>

#include <stdio.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#define PASSWORD_BUFFER_SIZE 100
#define MIN_PASSWORD_LENGTH  12

#define AES_KEY_SIZE          32
#define SALT_SIZE             16
#define GCM_NONCE_SIZE        12
#define GCM_TAG_SIZE          16

/*
 * This should be selected based on performance measurements for the target
 * environment and increased over time as hardware becomes faster.
 */
#define PBKDF2_ITERATIONS 600000ULL

static void printBytesLine(const unsigned char *data, size_t length)
{
    size_t i;

    for (i = 0; i < length; ++i)
    {
        printf("%02X", data[i]);
    }

    putchar('\n');
}

static void reportBCryptError(const char *operation, NTSTATUS status)
{
    fprintf(
        stderr,
        "%s failed with NTSTATUS 0x%08lX\n",
        operation,
        (unsigned long)status);
}

/*
 * Reads one line and rejects overlong input rather than silently truncating it.
 * Returns nonzero on success and zero on failure.
 */
static int readPassword(char *buffer, size_t bufferSize)
{
    char *newline;
    size_t length;
    int character;

    if (buffer == NULL || bufferSize < 2)
    {
        return 0;
    }

    buffer[0] = '\0';

    if (fgets(buffer, (int)bufferSize, stdin) == NULL)
    {
        fprintf(stderr, "Unable to read the password from standard input.\n");
        return 0;
    }

    newline = strchr(buffer, '\n');

    if (newline != NULL)
    {
        *newline = '\0';
    }
    else
    {
        /*
         * Determine whether the input exactly filled the buffer or was longer
         * than the supported maximum. EOF is valid for a final unterminated
         * line. A newline immediately after the buffer is also valid.
         */
        character = fgetc(stdin);

        if (character != '\n' && character != EOF)
        {
            do
            {
                character = fgetc(stdin);
            }
            while (character != '\n' && character != EOF);

            fprintf(
                stderr,
                "The password is too long; the maximum is %u characters.\n",
                (unsigned int)(bufferSize - 1));

            SecureZeroMemory(buffer, bufferSize);
            return 0;
        }
    }

    /*
     * Normally Windows text mode translates CRLF to '\n'. This also handles
     * input containing an explicit trailing carriage return.
     */
    length = strlen(buffer);

    if (length > 0 && buffer[length - 1] == '\r')
    {
        buffer[length - 1] = '\0';
        --length;
    }

    if (length < MIN_PASSWORD_LENGTH)
    {
        fprintf(
            stderr,
            "The password must contain at least %u characters.\n",
            (unsigned int)MIN_PASSWORD_LENGTH);

        SecureZeroMemory(buffer, bufferSize);
        return 0;
    }

    return 1;
}

void S02_entry(void)
{
    static const unsigned char plaintext[] = "String to be encrypted";

    char password[PASSWORD_BUFFER_SIZE] = { 0 };

    unsigned char salt[SALT_SIZE] = { 0 };
    unsigned char nonce[GCM_NONCE_SIZE] = { 0 };
    unsigned char derivedKey[AES_KEY_SIZE] = { 0 };
    unsigned char authenticationTag[GCM_TAG_SIZE] = { 0 };
    unsigned char ciphertext[sizeof(plaintext) - 1] = { 0 };

    BCRYPT_ALG_HANDLE hashProvider = NULL;
    BCRYPT_ALG_HANDLE aesProvider = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authenticationInfo;

    unsigned char *keyObject = NULL;
    ULONG keyObjectLength = 0;
    ULONG propertyLength = 0;
    ULONG ciphertextLength = 0;

    NTSTATUS status;

    printf(
        "Enter a password of at least %u characters: ",
        (unsigned int)MIN_PASSWORD_LENGTH);
    fflush(stdout);

    if (!readPassword(password, sizeof(password)))
    {
        goto cleanup;
    }

    /*
     * Generate a fresh salt for PBKDF2. The salt is public and must be stored
     * with the ciphertext so that the key can later be derived again.
     */
    status = BCryptGenRandom(
        NULL,
        salt,
        (ULONG)sizeof(salt),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptGenRandom(salt)", status);
        goto cleanup;
    }

    /*
     * Generate a fresh 96-bit GCM nonce. A nonce must never be reused with the
     * same AES-GCM key.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptGenRandom(nonce)", status);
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
        reportBCryptError(
            "BCryptOpenAlgorithmProvider(SHA-256)",
            status);
        goto cleanup;
    }

    /*
     * Derive a 256-bit key using a salted and deliberately expensive password
     * KDF rather than a single fast SHA-256 operation.
     */
    status = BCryptDeriveKeyPBKDF2(
        hashProvider,
        (PUCHAR)password,
        (ULONG)strlen(password),
        salt,
        (ULONG)sizeof(salt),
        PBKDF2_ITERATIONS,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0);

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptDeriveKeyPBKDF2", status);
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &aesProvider,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        reportBCryptError(
            "BCryptOpenAlgorithmProvider(AES)",
            status);
        goto cleanup;
    }

    /*
     * GCM provides both encryption and authentication. This avoids the
     * malleability and missing-integrity problems of unauthenticated CBC.
     */
    status = BCryptSetProperty(
        aesProvider,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptSetProperty(GCM)", status);
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesProvider,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!NT_SUCCESS(status))
    {
        reportBCryptError(
            "BCryptGetProperty(BCRYPT_OBJECT_LENGTH)",
            status);
        goto cleanup;
    }

    if (propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        fprintf(stderr, "The AES provider returned an invalid key-object size.\n");
        goto cleanup;
    }

    keyObject = (unsigned char *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        fprintf(stderr, "Unable to allocate the AES key object.\n");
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
        reportBCryptError("BCryptGenerateSymmetricKey", status);
        goto cleanup;
    }

    /*
     * The CNG key object now owns the operational key state, so the direct
     * copy of the derived key is no longer needed.
     */
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    BCRYPT_INIT_AUTH_MODE_INFO(authenticationInfo);

    authenticationInfo.pbNonce = nonce;
    authenticationInfo.cbNonce = (ULONG)sizeof(nonce);
    authenticationInfo.pbTag = authenticationTag;
    authenticationInfo.cbTag = (ULONG)sizeof(authenticationTag);

    status = BCryptEncrypt(
        aesKey,
        (PUCHAR)plaintext,
        (ULONG)(sizeof(plaintext) - 1),
        &authenticationInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (!NT_SUCCESS(status))
    {
        reportBCryptError("BCryptEncrypt(AES-GCM)", status);
        goto cleanup;
    }

    /*
     * All of these fields, along with the iteration count and algorithms,
     * are needed for decryption. Salt, nonce, tag, and ciphertext are not
     * secret. Only the password and derived AES key must remain secret.
     */
    printf("KDF: PBKDF2-HMAC-SHA-256\n");
    printf(
        "PBKDF2 iterations: %llu\n",
        (unsigned long long)PBKDF2_ITERATIONS);

    printf("Salt: ");
    printBytesLine(salt, sizeof(salt));

    printf("Nonce: ");
    printBytesLine(nonce, sizeof(nonce));

    printf("Ciphertext: ");
    printBytesLine(ciphertext, ciphertextLength);

    printf("Authentication tag: ");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

cleanup:
    /*
     * Destroy the CNG key before erasing and freeing its backing key object.
     */
    if (aesKey != NULL)
    {
        BCryptDestroyKey(aesKey);
        aesKey = NULL;
    }

    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(password, sizeof(password));

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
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
}
