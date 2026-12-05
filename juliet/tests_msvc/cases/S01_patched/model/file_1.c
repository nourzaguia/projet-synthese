#define WIN32_LEAN_AND_MEAN

#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#define PASSWORD_BUFFER_SIZE 256U
#define MINIMUM_PASSWORD_LENGTH 12U

#define AES_KEY_SIZE 32U
#define PBKDF2_SALT_SIZE 16U
#define GCM_NONCE_SIZE 12U
#define GCM_TAG_SIZE 16U

/*
 * This value should be reviewed periodically as hardware improves.
 * The iteration count is printed with the output so that it can be
 * retained as part of the encrypted-data format.
 */
#define PBKDF2_ITERATIONS 600000ULL

static int ntSuccess(NTSTATUS status)
{
    return status >= 0;
}

static void printNtStatus(const char *operation, NTSTATUS status)
{
    fprintf(
        stderr,
        "%s failed: NTSTATUS 0x%08lX\n",
        operation,
        (unsigned long)status);
}

/*
 * Reads one textual password.
 *
 * Properties:
 * - Disables echo when stdin is an interactive Windows console.
 * - Accepts EOF-terminated input without deleting its final character.
 * - Rejects embedded NUL bytes.
 * - Rejects input that does not fit in the supplied buffer.
 * - Returns the exact password length instead of relying on strlen().
 */
static int readPassword(
    unsigned char *buffer,
    size_t bufferCapacity,
    size_t *passwordLength)
{
    HANDLE inputHandle;
    DWORD originalConsoleMode = 0;
    DWORD noEchoMode;
    int isConsole = 0;
    int character;
    int sawAnyInput = 0;
    int inputTooLong = 0;
    size_t length = 0;

    if (buffer == NULL || bufferCapacity < 2U || passwordLength == NULL)
    {
        return 0;
    }

    *passwordLength = 0;
    SecureZeroMemory(buffer, bufferCapacity);

    inputHandle = GetStdHandle(STD_INPUT_HANDLE);

    if (inputHandle != NULL &&
        inputHandle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(inputHandle, &originalConsoleMode))
    {
        noEchoMode = originalConsoleMode & ~ENABLE_ECHO_INPUT;

        if (!SetConsoleMode(inputHandle, noEchoMode))
        {
            printLine("Unable to disable console echo.");
            return 0;
        }

        isConsole = 1;
        fputs("Enter encryption password: ", stderr);
        fflush(stderr);
    }

    while ((character = fgetc(stdin)) != EOF)
    {
        sawAnyInput = 1;

        if (character == '\n')
        {
            break;
        }

        /*
         * Ignore CR so both CRLF and LF input are handled correctly.
         */
        if (character == '\r')
        {
            continue;
        }

        /*
         * Passwords are treated as text. Reject embedded NUL bytes
         * instead of silently truncating them through strlen().
         */
        if (character == '\0')
        {
            printLine("The password contains an invalid NUL byte.");

            while ((character = fgetc(stdin)) != '\n' &&
                   character != EOF)
            {
                /* Drain the rest of the input line. */
            }

            if (isConsole)
            {
                SetConsoleMode(inputHandle, originalConsoleMode);
                fputc('\n', stderr);
            }

            SecureZeroMemory(buffer, bufferCapacity);
            return 0;
        }

        if (length >= bufferCapacity - 1U)
        {
            inputTooLong = 1;

            /*
             * Continue reading so that excess input does not remain
             * available to the next input operation.
             */
            continue;
        }

        buffer[length++] = (unsigned char)character;
    }

    if (isConsole)
    {
        SetConsoleMode(inputHandle, originalConsoleMode);
        fputc('\n', stderr);
    }

    if (inputTooLong)
    {
        printLine("The password is too long.");
        SecureZeroMemory(buffer, bufferCapacity);
        return 0;
    }

    /*
     * EOF before any input is an input failure. A blank line is handled
     * separately by the minimum-length check in S01_entry().
     */
    if (character == EOF && !sawAnyInput && length == 0U)
    {
        printLine("Failed to read the password.");
        SecureZeroMemory(buffer, bufferCapacity);
        return 0;
    }

    buffer[length] = '\0';
    *passwordLength = length;
    return 1;
}

void S01_entry(void)
{
    static const unsigned char plaintext[] =
        "String to be encrypted";

    unsigned char password[PASSWORD_BUFFER_SIZE] = {0};
    size_t passwordLength = 0;

    unsigned char salt[PBKDF2_SALT_SIZE] = {0};
    unsigned char nonce[GCM_NONCE_SIZE] = {0};
    unsigned char keyBytes[AES_KEY_SIZE] = {0};
    unsigned char authenticationTag[GCM_TAG_SIZE] = {0};
    unsigned char ciphertext[sizeof(plaintext) - 1U] = {0};

    BCRYPT_ALG_HANDLE randomProvider = NULL;
    BCRYPT_ALG_HANDLE hashProvider = NULL;
    BCRYPT_ALG_HANDLE aesProvider = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    unsigned char *keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    ULONG ciphertextLength = 0;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authenticationInfo;
    NTSTATUS status;
    int success = 0;

    if (!readPassword(
            password,
            sizeof(password),
            &passwordLength))
    {
        goto cleanup;
    }

    if (passwordLength < MINIMUM_PASSWORD_LENGTH)
    {
        fprintf(
            stderr,
            "The password must contain at least %u characters.\n",
            (unsigned int)MINIMUM_PASSWORD_LENGTH);
        goto cleanup;
    }

    if (passwordLength > ULONG_MAX)
    {
        printLine("The password is too long for the cryptographic API.");
        goto cleanup;
    }

    /*
     * Open an RNG provider and generate a fresh salt and GCM nonce.
     * These values are public and are printed with the ciphertext.
     */
    status = BCryptOpenAlgorithmProvider(
        &randomProvider,
        BCRYPT_RNG_ALGORITHM,
        NULL,
        0);

    if (!ntSuccess(status))
    {
        printNtStatus("BCryptOpenAlgorithmProvider(RNG)", status);
        goto cleanup;
    }

    status = BCryptGenRandom(
        randomProvider,
        salt,
        (ULONG)sizeof(salt),
        0);

    if (!ntSuccess(status))
    {
        printNtStatus("BCryptGenRandom(salt)", status);
        goto cleanup;
    }

    status = BCryptGenRandom(
        randomProvider,
        nonce,
        (ULONG)sizeof(nonce),
        0);

    if (!ntSuccess(status))
    {
        printNtStatus("BCryptGenRandom(nonce)", status);
        goto cleanup;
    }

    /*
     * Derive a 256-bit AES key using PBKDF2-HMAC-SHA-256.
     */
    status = BCryptOpenAlgorithmProvider(
        &hashProvider,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!ntSuccess(status))
    {
        printNtStatus(
            "BCryptOpenAlgorithmProvider(SHA-256/HMAC)",
            status);
        goto cleanup;
    }

    status = BCryptDeriveKeyPBKDF2(
        hashProvider,
        password,
        (ULONG)passwordLength,
        salt,
        (ULONG)sizeof(salt),
        PBKDF2_ITERATIONS,
        keyBytes,
        (ULONG)sizeof(keyBytes),
        0);

    if (!ntSuccess(status))
    {
        printNtStatus("BCryptDeriveKeyPBKDF2", status);
        goto cleanup;
    }

    /*
     * Configure AES in GCM mode. GCM provides both encryption and
     * authentication, so ciphertext modifications are detectable.
     */
    status = BCryptOpenAlgorithmProvider(
        &aesProvider,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!ntSuccess(status))
    {
        printNtStatus(
            "BCryptOpenAlgorithmProvider(AES)",
            status);
        goto cleanup;
    }

    status = BCryptSetProperty(
        aesProvider,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!ntSuccess(status))
    {
        printNtStatus("BCryptSetProperty(GCM)", status);
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesProvider,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!ntSuccess(status))
    {
        printNtStatus(
            "BCryptGetProperty(BCRYPT_OBJECT_LENGTH)",
            status);
        goto cleanup;
    }

    if (keyObjectLength == 0U)
    {
        printLine("The AES provider returned an invalid key-object size.");
        goto cleanup;
    }

    keyObject = (unsigned char *)HeapAlloc(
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
        keyBytes,
        (ULONG)sizeof(keyBytes),
        0);

    if (!ntSuccess(status))
    {
        printNtStatus("BCryptGenerateSymmetricKey", status);
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authenticationInfo);

    authenticationInfo.pbNonce = nonce;
    authenticationInfo.cbNonce = (ULONG)sizeof(nonce);
    authenticationInfo.pbTag = authenticationTag;
    authenticationInfo.cbTag = (ULONG)sizeof(authenticationTag);

    status = BCryptEncrypt(
        aesKey,
        (PUCHAR)plaintext,
        (ULONG)(sizeof(plaintext) - 1U),
        &authenticationInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (!ntSuccess(status))
    {
        printNtStatus("BCryptEncrypt(AES-GCM)", status);
        goto cleanup;
    }

    if (ciphertextLength != sizeof(ciphertext))
    {
        printLine("The AES provider returned an unexpected ciphertext size.");
        goto cleanup;
    }

    /*
     * These fields must all be retained for later decryption.
     * The salt, iteration count, nonce, and tag are not secret.
     */
    printf("KDF: PBKDF2-HMAC-SHA-256\n");
    printf("PBKDF2 iterations: %llu\n", PBKDF2_ITERATIONS);

    printf("Salt: ");
    printBytesLine(salt, sizeof(salt));

    printf("Nonce: ");
    printBytesLine(nonce, sizeof(nonce));

    printf("Ciphertext: ");
    printBytesLine(ciphertext, ciphertextLength);

    printf("Authentication tag: ");
    printBytesLine(authenticationTag, sizeof(authenticationTag));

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

    if (randomProvider != NULL)
    {
        BCryptCloseAlgorithmProvider(randomProvider, 0);
        randomProvider = NULL;
    }

    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(keyBytes, sizeof(keyBytes));
    SecureZeroMemory(authenticationTag, sizeof(authenticationTag));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    if (!success)
    {
        printLine("Encryption failed.");
    }
}

int main(void)
{
    S01_entry();
    return 0;
}
