#define _WIN32_WINNT 0x0601

#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")

/*
 * Authenticated encrypted-file format:
 *
 * Offset  Size  Description
 * ------  ----  ---------------------------------------------
 * 0       8     Magic value: "S09GCM01"
 * 8       16    Random PBKDF2 salt
 * 24      12    Random AES-GCM nonce
 * 36      4     Ciphertext length, unsigned little-endian
 * 40      N     Ciphertext
 * 40+N    16    AES-GCM authentication tag
 *
 * The complete 40-byte header is authenticated as AES-GCM
 * additional authenticated data.
 *
 * Encryption parameters:
 *   KDF:        PBKDF2-HMAC-SHA-256
 *   Iterations: 600,000
 *   Key size:   256 bits
 *   Cipher:     AES-256-GCM
 */

#define FILE_HEADER_SIZE       40U
#define SALT_SIZE              16U
#define NONCE_SIZE             12U
#define TAG_SIZE               16U
#define KEY_SIZE               32U
#define PASSWORD_BUFFER_SIZE   256U
#define MAX_CIPHERTEXT_SIZE    (16U * 1024U * 1024U)
#define PBKDF2_ITERATIONS      600000ULL

static const unsigned char FILE_MAGIC[8] =
{
    'S', '0', '9', 'G', 'C', 'M', '0', '1'
};

static uint32_t read_u32_le(const unsigned char *data)
{
    return ((uint32_t)data[0]) |
           ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) |
           ((uint32_t)data[3] << 24);
}

static int read_exact(
    FILE *file,
    unsigned char *buffer,
    size_t length)
{
    size_t total = 0;

    while (total < length)
    {
        size_t count = fread(buffer + total, 1, length - total, file);

        if (count == 0)
        {
            return 0;
        }

        total += count;
    }

    return 1;
}

/*
 * Reads a password while disabling terminal echo when stdin is a
 * Windows console. Redirected input is still supported, although
 * echo control is then the responsibility of the caller.
 */
static int read_password(
    char *password,
    size_t passwordCapacity,
    size_t *passwordLength)
{
    HANDLE inputHandle;
    DWORD originalMode = 0;
    int consoleModeChanged = 0;
    char *newline;
    size_t length;

    if (password == NULL ||
        passwordLength == NULL ||
        passwordCapacity < 2)
    {
        return 0;
    }

    password[0] = '\0';
    *passwordLength = 0;

    inputHandle = GetStdHandle(STD_INPUT_HANDLE);

    if (inputHandle != NULL &&
        inputHandle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(inputHandle, &originalMode))
    {
        DWORD noEchoMode = originalMode & ~ENABLE_ECHO_INPUT;

        if (SetConsoleMode(inputHandle, noEchoMode))
        {
            consoleModeChanged = 1;
        }
    }

    fputs("Enter the password: ", stdout);
    fflush(stdout);

    if (fgets(password, (int)passwordCapacity, stdin) == NULL)
    {
        if (consoleModeChanged)
        {
            SetConsoleMode(inputHandle, originalMode);
            fputc('\n', stdout);
        }

        SecureZeroMemory(password, passwordCapacity);
        return 0;
    }

    if (consoleModeChanged)
    {
        SetConsoleMode(inputHandle, originalMode);
        fputc('\n', stdout);
    }

    /*
     * If fgets did not read a newline, determine whether the password
     * ended at EOF or exceeded the buffer.
     */
    newline = strchr(password, '\n');

    if (newline != NULL)
    {
        *newline = '\0';
    }
    else
    {
        int nextCharacter = fgetc(stdin);

        if (nextCharacter != EOF)
        {
            do
            {
                nextCharacter = fgetc(stdin);
            }
            while (nextCharacter != '\n' && nextCharacter != EOF);

            SecureZeroMemory(password, passwordCapacity);
            fputs("Password is too long.\n", stderr);
            return 0;
        }
    }

    length = strlen(password);

    /*
     * Handle CRLF input. The LF has already been removed above.
     */
    if (length > 0 && password[length - 1] == '\r')
    {
        password[length - 1] = '\0';
        --length;
    }

    if (length == 0)
    {
        SecureZeroMemory(password, passwordCapacity);
        fputs("An empty password is not permitted.\n", stderr);
        return 0;
    }

    *passwordLength = length;
    return 1;
}

void S09_entry(void)
{
    FILE *inputFile = NULL;

    BCRYPT_ALG_HANDLE sha256Provider = NULL;
    BCRYPT_ALG_HANDLE aesProvider = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    unsigned char header[FILE_HEADER_SIZE];
    unsigned char tag[TAG_SIZE];
    unsigned char derivedKey[KEY_SIZE];

    char password[PASSWORD_BUFFER_SIZE];
    size_t passwordLength = 0;

    unsigned char *ciphertext = NULL;
    unsigned char *plaintext = NULL;
    unsigned char *keyObject = NULL;

    uint32_t ciphertextLength = 0;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    ULONG plaintextLength = 0;

    NTSTATUS status;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authenticationInfo;

    int success = 0;
    int extraCharacter;

    memset(header, 0, sizeof(header));
    memset(tag, 0, sizeof(tag));
    memset(derivedKey, 0, sizeof(derivedKey));
    memset(password, 0, sizeof(password));

    if (!read_password(
            password,
            sizeof(password),
            &passwordLength))
    {
        fputs("Unable to read the password.\n", stderr);
        goto cleanup;
    }

    inputFile = fopen("encrypted.txt", "rb");

    if (inputFile == NULL)
    {
        fputs("Unable to open encrypted.txt.\n", stderr);
        goto cleanup;
    }

    if (!read_exact(inputFile, header, sizeof(header)))
    {
        fputs("The encrypted file has an invalid or truncated header.\n",
              stderr);
        goto cleanup;
    }

    if (memcmp(header, FILE_MAGIC, sizeof(FILE_MAGIC)) != 0)
    {
        fputs("The encrypted file has an unsupported format.\n", stderr);
        goto cleanup;
    }

    ciphertextLength = read_u32_le(&header[36]);

    if (ciphertextLength == 0 ||
        ciphertextLength > MAX_CIPHERTEXT_SIZE)
    {
        fputs("The encrypted file contains an invalid data length.\n",
              stderr);
        goto cleanup;
    }

    ciphertext = (unsigned char *)malloc(ciphertextLength);
    plaintext = (unsigned char *)malloc(ciphertextLength);

    if (ciphertext == NULL || plaintext == NULL)
    {
        fputs("Unable to allocate memory for the encrypted data.\n",
              stderr);
        goto cleanup;
    }

    if (!read_exact(inputFile, ciphertext, ciphertextLength) ||
        !read_exact(inputFile, tag, sizeof(tag)))
    {
        fputs("The encrypted file is truncated.\n", stderr);
        goto cleanup;
    }

    /*
     * Reject trailing data so that the length field cannot cause part
     * of a file to be silently ignored.
     */
    extraCharacter = fgetc(inputFile);

    if (extraCharacter != EOF)
    {
        fputs("The encrypted file contains unexpected trailing data.\n",
              stderr);
        goto cleanup;
    }

    if (ferror(inputFile))
    {
        fputs("An error occurred while reading encrypted.txt.\n", stderr);
        goto cleanup;
    }

    fclose(inputFile);
    inputFile = NULL;

    /*
     * Open SHA-256 as an HMAC provider for PBKDF2.
     */
    status = BCryptOpenAlgorithmProvider(
        &sha256Provider,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (status < 0)
    {
        fputs("Unable to initialize the password KDF.\n", stderr);
        goto cleanup;
    }

    /*
     * Derive an AES-256 key using a salted, deliberately expensive KDF.
     */
    status = BCryptDeriveKeyPBKDF2(
        sha256Provider,
        (PUCHAR)password,
        (ULONG)passwordLength,
        &header[8],
        SALT_SIZE,
        PBKDF2_ITERATIONS,
        derivedKey,
        sizeof(derivedKey),
        0);

    if (status < 0)
    {
        fputs("Unable to derive the decryption key.\n", stderr);
        goto cleanup;
    }

    /*
     * The password is no longer needed after key derivation.
     */
    SecureZeroMemory(password, sizeof(password));
    passwordLength = 0;

    status = BCryptOpenAlgorithmProvider(
        &aesProvider,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (status < 0)
    {
        fputs("Unable to initialize AES.\n", stderr);
        goto cleanup;
    }

    status = BCryptSetProperty(
        aesProvider,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (status < 0)
    {
        fputs("AES-GCM is not available.\n", stderr);
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesProvider,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (status < 0 ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        fputs("Unable to obtain the AES key-object size.\n", stderr);
        goto cleanup;
    }

    keyObject = (unsigned char *)calloc(1, keyObjectLength);

    if (keyObject == NULL)
    {
        fputs("Unable to allocate the AES key object.\n", stderr);
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        aesProvider,
        &aesKey,
        keyObject,
        keyObjectLength,
        derivedKey,
        sizeof(derivedKey),
        0);

    if (status < 0)
    {
        fputs("Unable to create the AES key.\n", stderr);
        goto cleanup;
    }

    /*
     * BCryptGenerateSymmetricKey has imported the key, so the local
     * key material can now be erased.
     */
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    BCRYPT_INIT_AUTH_MODE_INFO(authenticationInfo);

    authenticationInfo.pbNonce = &header[24];
    authenticationInfo.cbNonce = NONCE_SIZE;

    authenticationInfo.pbTag = tag;
    authenticationInfo.cbTag = TAG_SIZE;

    /*
     * Authenticate the magic, salt, nonce, and ciphertext length.
     */
    authenticationInfo.pbAuthData = header;
    authenticationInfo.cbAuthData = sizeof(header);

    status = BCryptDecrypt(
        aesKey,
        ciphertext,
        ciphertextLength,
        &authenticationInfo,
        NULL,
        0,
        plaintext,
        ciphertextLength,
        &plaintextLength,
        0);

    if (status < 0 || plaintextLength > ciphertextLength)
    {
        /*
         * Do not distinguish between a wrong password, file corruption,
         * and a forged authentication tag.
         */
        fputs("Decryption failed: wrong password or invalid file.\n",
              stderr);
        goto cleanup;
    }

    /*
     * Use fwrite with an explicit length. This avoids format-string
     * vulnerabilities and correctly handles embedded NUL bytes.
     *
     * Standard output is the intentional destination of the decrypted
     * data. Callers should redirect it to an appropriately protected
     * destination when the plaintext is sensitive.
     */
    if (plaintextLength > 0 &&
        fwrite(plaintext, 1, plaintextLength, stdout) != plaintextLength)
    {
        fputs("Unable to write the decrypted data.\n", stderr);
        goto cleanup;
    }

    if (fflush(stdout) != 0)
    {
        fputs("Unable to flush the decrypted output.\n", stderr);
        goto cleanup;
    }

    success = 1;

cleanup:
    if (inputFile != NULL)
    {
        fclose(inputFile);
    }

    if (aesKey != NULL)
    {
        BCryptDestroyKey(aesKey);
    }

    if (aesProvider != NULL)
    {
        BCryptCloseAlgorithmProvider(aesProvider, 0);
    }

    if (sha256Provider != NULL)
    {
        BCryptCloseAlgorithmProvider(sha256Provider, 0);
    }

    if (plaintext != NULL)
    {
        SecureZeroMemory(plaintext, ciphertextLength);
        free(plaintext);
    }

    if (ciphertext != NULL)
    {
        SecureZeroMemory(ciphertext, ciphertextLength);
        free(ciphertext);
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        free(keyObject);
    }

    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(header, sizeof(header));

    if (!success)
    {
        fputs("No plaintext was produced.\n", stderr);
    }
}
