#define WIN32_LEAN_AND_MEAN

#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

#define PASSWORD_BUFFER_SIZE       256U
#define AES_256_KEY_SIZE           32U
#define SALT_SIZE                  16U
#define GCM_NONCE_SIZE             12U
#define GCM_TAG_SIZE               16U

/*
 * Iteration counts read from an attacker-controlled file must be bounded.
 * The lower bound prevents accepting deliberately weak files. The upper
 * bound prevents excessive CPU use.
 */
#define MIN_PBKDF2_ITERATIONS      100000U
#define MAX_PBKDF2_ITERATIONS      10000000U

/*
 * Prevent an attacker-controlled file from causing an unbounded allocation.
 * Change this limit if the application legitimately handles larger files.
 */
#define MAX_CIPHERTEXT_SIZE        (64ULL * 1024ULL * 1024ULL)

/*
 * File format, in order:
 *
 *     8 bytes   magic: "S09GCM01"
 *     4 bytes   PBKDF2 iteration count, little endian
 *     16 bytes  PBKDF2 salt
 *     12 bytes  AES-GCM nonce
 *     16 bytes  AES-GCM authentication tag
 *     8 bytes   ciphertext length, little endian
 *     N bytes   ciphertext
 *
 * The following fields are supplied to GCM as additional authenticated data:
 *
 *     magic || iteration count || salt || nonce || ciphertext length
 *
 * Consequently, both the ciphertext and relevant metadata are authenticated.
 *
 * The program that creates encrypted.txt must use this same format and AAD.
 */

static const unsigned char FILE_MAGIC[8] =
{
    'S', '0', '9', 'G', 'C', 'M', '0', '1'
};

#define AUTHENTICATED_HEADER_SIZE \
    (sizeof(FILE_MAGIC) + 4U + SALT_SIZE + GCM_NONCE_SIZE + 8U)

#define NT_SUCCESS_STATUS(status) (((NTSTATUS)(status)) >= 0)

static int read_exact(
    FILE *file,
    unsigned char *buffer,
    size_t length)
{
    if (length == 0U)
    {
        return 1;
    }

    return fread(buffer, 1U, length, file) == length;
}

static uint32_t decode_uint32_le(const unsigned char bytes[4])
{
    return ((uint32_t)bytes[0]) |
           ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) |
           ((uint32_t)bytes[3] << 24);
}

static uint64_t decode_uint64_le(const unsigned char bytes[8])
{
    return ((uint64_t)bytes[0]) |
           ((uint64_t)bytes[1] << 8) |
           ((uint64_t)bytes[2] << 16) |
           ((uint64_t)bytes[3] << 24) |
           ((uint64_t)bytes[4] << 32) |
           ((uint64_t)bytes[5] << 40) |
           ((uint64_t)bytes[6] << 48) |
           ((uint64_t)bytes[7] << 56);
}

/*
 * Reads a password and disables console echo when stdin is a Windows console.
 *
 * Passwords supplied through redirected input cannot be hidden by this
 * function, because echo behavior is then controlled by the input source.
 */
static int read_password(
    char *password,
    size_t passwordCapacity,
    size_t *passwordLength)
{
    HANDLE inputHandle;
    DWORD originalConsoleMode;
    int consoleModeChanged;
    char *result;
    size_t length;
    int character;

    if (password == NULL ||
        passwordLength == NULL ||
        passwordCapacity < 2U)
    {
        return 0;
    }

    password[0] = '\0';
    *passwordLength = 0U;

    inputHandle = GetStdHandle(STD_INPUT_HANDLE);
    originalConsoleMode = 0U;
    consoleModeChanged = 0;

    /*
     * GetConsoleMode fails for redirected input, which is acceptable.
     */
    if (inputHandle != NULL &&
        inputHandle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(inputHandle, &originalConsoleMode))
    {
        DWORD hiddenMode = originalConsoleMode & ~ENABLE_ECHO_INPUT;

        if (SetConsoleMode(inputHandle, hiddenMode))
        {
            consoleModeChanged = 1;
        }
    }

    fputs("Enter the password: ", stdout);
    fflush(stdout);

    result = fgets(password, (int)passwordCapacity, stdin);

    if (consoleModeChanged)
    {
        (void)SetConsoleMode(inputHandle, originalConsoleMode);
        fputc('\n', stdout);
    }

    if (result == NULL)
    {
        SecureZeroMemory(password, passwordCapacity);
        return 0;
    }

    length = strlen(password);

    /*
     * Remove CR/LF only when actually present. Do not blindly remove the
     * final password character.
     */
    while (length > 0U &&
           (password[length - 1U] == '\n' ||
            password[length - 1U] == '\r'))
    {
        password[length - 1U] = '\0';
        --length;
    }

    /*
     * If fgets filled the buffer without seeing a newline and stdin has not
     * reached EOF, the password was truncated. Flush the remaining line and
     * reject it instead of silently deriving a key from a prefix.
     */
    if (length == passwordCapacity - 1U && !feof(stdin))
    {
        do
        {
            character = fgetc(stdin);
        }
        while (character != '\n' && character != EOF);

        SecureZeroMemory(password, passwordCapacity);
        return 0;
    }

    if (length == 0U)
    {
        SecureZeroMemory(password, passwordCapacity);
        return 0;
    }

    *passwordLength = length;
    return 1;
}

void S09_entry(void)
{
    FILE *file = NULL;

    char password[PASSWORD_BUFFER_SIZE];
    size_t passwordLength = 0U;

    unsigned char magic[sizeof(FILE_MAGIC)];
    unsigned char iterationBytes[4];
    unsigned char salt[SALT_SIZE];
    unsigned char nonce[GCM_NONCE_SIZE];
    unsigned char tag[GCM_TAG_SIZE];
    unsigned char ciphertextLengthBytes[8];
    unsigned char authenticatedHeader[AUTHENTICATED_HEADER_SIZE];

    uint32_t iterations;
    uint64_t ciphertextLength64;
    ULONG ciphertextLength;
    size_t aadOffset;

    unsigned char derivedKey[AES_256_KEY_SIZE];

    unsigned char *ciphertext = NULL;
    unsigned char *plaintext = NULL;
    unsigned char *keyObject = NULL;

    BCRYPT_ALG_HANDLE sha256Algorithm = NULL;
    BCRYPT_ALG_HANDLE aesAlgorithm = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    DWORD keyObjectLength = 0U;
    DWORD propertyLength = 0U;
    ULONG plaintextLength = 0U;

    NTSTATUS status;
    int result = 0;
    int extraByte;

    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(authenticatedHeader, sizeof(authenticatedHeader));

    if (!read_password(
            password,
            sizeof(password),
            &passwordLength))
    {
        fputs("Unable to read password, password is empty, or password is too long.\n",
              stderr);
        goto cleanup;
    }

    if (fopen_s(&file, "encrypted.txt", "rb") != 0 || file == NULL)
    {
        fputs("Unable to open encrypted.txt.\n", stderr);
        goto cleanup;
    }

    if (!read_exact(file, magic, sizeof(magic)) ||
        memcmp(magic, FILE_MAGIC, sizeof(FILE_MAGIC)) != 0)
    {
        fputs("The encrypted file has an invalid format or version.\n", stderr);
        goto cleanup;
    }

    if (!read_exact(file, iterationBytes, sizeof(iterationBytes)) ||
        !read_exact(file, salt, sizeof(salt)) ||
        !read_exact(file, nonce, sizeof(nonce)) ||
        !read_exact(file, tag, sizeof(tag)) ||
        !read_exact(
            file,
            ciphertextLengthBytes,
            sizeof(ciphertextLengthBytes)))
    {
        fputs("The encrypted file header is truncated.\n", stderr);
        goto cleanup;
    }

    iterations = decode_uint32_le(iterationBytes);
    ciphertextLength64 =
        decode_uint64_le(ciphertextLengthBytes);

    if (iterations < MIN_PBKDF2_ITERATIONS ||
        iterations > MAX_PBKDF2_ITERATIONS)
    {
        fputs("The PBKDF2 iteration count is outside the accepted range.\n",
              stderr);
        goto cleanup;
    }

    if (ciphertextLength64 > MAX_CIPHERTEXT_SIZE ||
        ciphertextLength64 > (uint64_t)ULONG_MAX ||
        ciphertextLength64 > (uint64_t)SIZE_MAX)
    {
        fputs("The ciphertext is too large.\n", stderr);
        goto cleanup;
    }

    ciphertextLength = (ULONG)ciphertextLength64;

    /*
     * Allocate at least one byte because malloc(0) is implementation-defined.
     */
    ciphertext = (unsigned char *)malloc(
        ciphertextLength == 0U ? 1U : (size_t)ciphertextLength);

    plaintext = (unsigned char *)malloc(
        ciphertextLength == 0U ? 1U : (size_t)ciphertextLength);

    if (ciphertext == NULL || plaintext == NULL)
    {
        fputs("Unable to allocate ciphertext buffers.\n", stderr);
        goto cleanup;
    }

    if (!read_exact(file, ciphertext, (size_t)ciphertextLength))
    {
        fputs("The ciphertext is truncated.\n", stderr);
        goto cleanup;
    }

    /*
     * Reject trailing data so the file length has one unambiguous
     * interpretation.
     */
    extraByte = fgetc(file);
    if (extraByte != EOF)
    {
        fputs("The encrypted file contains unexpected trailing data.\n",
              stderr);
        goto cleanup;
    }

    if (ferror(file))
    {
        fputs("An error occurred while reading encrypted.txt.\n", stderr);
        goto cleanup;
    }

    /*
     * Construct the same AAD that must have been used during encryption.
     * The authentication tag itself is intentionally not included.
     */
    aadOffset = 0U;

    memcpy(authenticatedHeader + aadOffset, magic, sizeof(magic));
    aadOffset += sizeof(magic);

    memcpy(authenticatedHeader + aadOffset,
           iterationBytes,
           sizeof(iterationBytes));
    aadOffset += sizeof(iterationBytes);

    memcpy(authenticatedHeader + aadOffset, salt, sizeof(salt));
    aadOffset += sizeof(salt);

    memcpy(authenticatedHeader + aadOffset, nonce, sizeof(nonce));
    aadOffset += sizeof(nonce);

    memcpy(authenticatedHeader + aadOffset,
           ciphertextLengthBytes,
           sizeof(ciphertextLengthBytes));
    aadOffset += sizeof(ciphertextLengthBytes);

    if (aadOffset != sizeof(authenticatedHeader))
    {
        fputs("Internal authenticated-header construction error.\n", stderr);
        goto cleanup;
    }

    /*
     * Open SHA-256 as an HMAC algorithm provider, as required by
     * BCryptDeriveKeyPBKDF2.
     */
    status = BCryptOpenAlgorithmProvider(
        &sha256Algorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!NT_SUCCESS_STATUS(status))
    {
        fputs("Unable to initialize SHA-256.\n", stderr);
        goto cleanup;
    }

    status = BCryptDeriveKeyPBKDF2(
        sha256Algorithm,
        (PUCHAR)password,
        (ULONG)passwordLength,
        salt,
        (ULONG)sizeof(salt),
        (ULONGLONG)iterations,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0U);

    if (!NT_SUCCESS_STATUS(status))
    {
        fputs("PBKDF2 key derivation failed.\n", stderr);
        goto cleanup;
    }

    /*
     * The password is no longer needed after key derivation.
     */
    SecureZeroMemory(password, sizeof(password));
    passwordLength = 0U;

    status = BCryptOpenAlgorithmProvider(
        &aesAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0U);

    if (!NT_SUCCESS_STATUS(status))
    {
        fputs("Unable to initialize AES.\n", stderr);
        goto cleanup;
    }

    status = BCryptSetProperty(
        aesAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0U);

    if (!NT_SUCCESS_STATUS(status))
    {
        fputs("Unable to configure AES-GCM.\n", stderr);
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0U);

    if (!NT_SUCCESS_STATUS(status) ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0U)
    {
        fputs("Unable to determine the AES key-object size.\n", stderr);
        goto cleanup;
    }

    keyObject = (unsigned char *)malloc((size_t)keyObjectLength);
    if (keyObject == NULL)
    {
        fputs("Unable to allocate the AES key object.\n", stderr);
        goto cleanup;
    }

    SecureZeroMemory(keyObject, (size_t)keyObjectLength);

    status = BCryptGenerateSymmetricKey(
        aesAlgorithm,
        &aesKey,
        keyObject,
        keyObjectLength,
        derivedKey,
        (ULONG)sizeof(derivedKey),
        0U);

    /*
     * BCryptGenerateSymmetricKey has copied the key into its key object.
     */
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    if (!NT_SUCCESS_STATUS(status))
    {
        fputs("Unable to create the AES key.\n", stderr);
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);

    authInfo.pbTag = tag;
    authInfo.cbTag = (ULONG)sizeof(tag);

    authInfo.pbAuthData = authenticatedHeader;
    authInfo.cbAuthData = (ULONG)sizeof(authenticatedHeader);

    /*
     * GCM is a streaming mode and does not use CBC-style padding.
     * The plaintext cannot be longer than the ciphertext.
     */
    status = BCryptDecrypt(
        aesKey,
        ciphertext,
        ciphertextLength,
        &authInfo,
        NULL,
        0U,
        plaintext,
        ciphertextLength,
        &plaintextLength,
        0U);

    if (!NT_SUCCESS_STATUS(status))
    {
        /*
         * Do not distinguish an incorrect password from a corrupt or
         * maliciously modified file. Both cause authentication failure.
         */
        fputs("Decryption failed: incorrect password or corrupted file.\n",
              stderr);
        goto cleanup;
    }

    /*
     * Do not use printf(plaintext) or assume the plaintext is NUL-terminated.
     * fwrite safely handles embedded NUL bytes and format characters.
     */
    if (plaintextLength > 0U &&
        fwrite(plaintext, 1U, plaintextLength, stdout) != plaintextLength)
    {
        fputs("\nUnable to write the decrypted data.\n", stderr);
        goto cleanup;
    }

    fputc('\n', stdout);
    result = 1;

cleanup:
    /*
     * Sensitive data is erased before its storage is released.
     */
    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    if (plaintext != NULL)
    {
        SecureZeroMemory(
            plaintext,
            ciphertextLength == 0U ? 1U : (size_t)ciphertextLength);
        free(plaintext);
    }

    if (ciphertext != NULL)
    {
        /*
         * Ciphertext is not secret, but clearing it avoids retaining a copy
         * unnecessarily.
         */
        SecureZeroMemory(
            ciphertext,
            ciphertextLength == 0U ? 1U : (size_t)ciphertextLength);
        free(ciphertext);
    }

    if (aesKey != NULL)
    {
        (void)BCryptDestroyKey(aesKey);
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, (size_t)keyObjectLength);
        free(keyObject);
    }

    if (aesAlgorithm != NULL)
    {
        (void)BCryptCloseAlgorithmProvider(aesAlgorithm, 0U);
    }

    if (sha256Algorithm != NULL)
    {
        (void)BCryptCloseAlgorithmProvider(sha256Algorithm, 0U);
    }

    if (file != NULL)
    {
        fclose(file);
    }

    SecureZeroMemory(authenticatedHeader, sizeof(authenticatedHeader));
    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(tag, sizeof(tag));

    if (!result)
    {
        /*
         * S09_entry retains its original void interface. A production API
         * should preferably return an error code to its caller.
         */
        return;
    }
}
