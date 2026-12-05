#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "bcrypt.lib")

#define PASSWORD_INPUT_SIZE 128
#define SALT_SIZE 16
#define HASH_SIZE 32

/*
 * Tune this value for the target environment. Stored hashes with fewer
 * iterations are rejected so that an attacker cannot downgrade the work
 * factor by replacing the password file.
 */
#define MIN_PBKDF2_ITERATIONS 600000UL
#define MAX_PBKDF2_ITERATIONS 10000000UL

#define PASSWORD_FILE_NAME L"password.txt"
#define PASSWORD_FILE_ALGORITHM "PBKDF2-SHA256"

/*
 * Return values:
 *   1  = input read successfully
 *   0  = invalid input, such as an embedded NUL or an overlong line
 *  -1  = EOF or an I/O error before any input was read
 */
static int read_password(
    unsigned char password[PASSWORD_INPUT_SIZE],
    size_t *passwordLength)
{
    size_t length = 0;
    int character;
    int receivedAnything = 0;
    int invalid = 0;

    if (password == NULL || passwordLength == NULL)
    {
        return -1;
    }

    *passwordLength = 0;

    while ((character = fgetc(stdin)) != EOF)
    {
        receivedAnything = 1;

        if (character == '\n')
        {
            break;
        }

        /*
         * Reject embedded NUL bytes rather than allowing strlen-like
         * truncation semantics.
         */
        if (character == '\0')
        {
            invalid = 1;
            continue;
        }

        if (length >= PASSWORD_INPUT_SIZE - 1)
        {
            /*
             * Continue consuming the line, but reject it rather than
             * silently authenticating only a prefix.
             */
            invalid = 1;
            continue;
        }

        password[length++] = (unsigned char)character;
    }

    if (ferror(stdin))
    {
        return -1;
    }

    if (!receivedAnything && character == EOF)
    {
        return -1;
    }

    /*
     * Remove a trailing carriage return if input was not translated from
     * CRLF to LF by the C runtime.
     */
    if (length > 0 && password[length - 1] == '\r')
    {
        --length;
    }

    if (invalid)
    {
        return 0;
    }

    *passwordLength = length;
    return 1;
}

static int hex_value(unsigned char character)
{
    if (character >= '0' && character <= '9')
    {
        return character - '0';
    }

    if (character >= 'a' && character <= 'f')
    {
        return character - 'a' + 10;
    }

    if (character >= 'A' && character <= 'F')
    {
        return character - 'A' + 10;
    }

    return -1;
}

static int decode_hex(
    const char *input,
    unsigned char *output,
    size_t outputSize)
{
    size_t expectedLength;
    size_t i;

    if (input == NULL || output == NULL)
    {
        return 0;
    }

    if (outputSize > ((size_t)-1) / 2)
    {
        return 0;
    }

    expectedLength = outputSize * 2;

    if (strlen(input) != expectedLength)
    {
        return 0;
    }

    for (i = 0; i < outputSize; ++i)
    {
        int high = hex_value((unsigned char)input[i * 2]);
        int low = hex_value((unsigned char)input[i * 2 + 1]);

        if (high < 0 || low < 0)
        {
            SecureZeroMemory(output, outputSize);
            return 0;
        }

        output[i] = (unsigned char)((high << 4) | low);
    }

    return 1;
}

/*
 * Avoid memcmp because it may stop at the first unequal byte.
 */
static int constant_time_equal(
    const unsigned char *left,
    const unsigned char *right,
    size_t length)
{
    volatile unsigned char difference = 0;
    size_t i;

    if (left == NULL || right == NULL)
    {
        return 0;
    }

    for (i = 0; i < length; ++i)
    {
        difference |= (unsigned char)(left[i] ^ right[i]);
    }

    return difference == 0;
}

/*
 * Resolve password.txt relative to the executable, not relative to the
 * process's potentially attacker-controlled current working directory.
 *
 * The executable directory and password.txt must also be protected with
 * appropriate Windows ACLs during installation.
 */
static int get_password_file_path(
    wchar_t *path,
    size_t pathCapacity)
{
    DWORD result;
    wchar_t *lastBackslash;
    wchar_t *lastForwardSlash;
    wchar_t *separator;
    size_t directoryLength;
    size_t fileNameLength;

    if (path == NULL || pathCapacity == 0 ||
        pathCapacity > MAXDWORD)
    {
        return 0;
    }

    result = GetModuleFileNameW(
        NULL,
        path,
        (DWORD)pathCapacity);

    if (result == 0 || result >= pathCapacity)
    {
        return 0;
    }

    lastBackslash = wcsrchr(path, L'\\');
    lastForwardSlash = wcsrchr(path, L'/');

    if (lastBackslash == NULL)
    {
        separator = lastForwardSlash;
    }
    else if (lastForwardSlash == NULL)
    {
        separator = lastBackslash;
    }
    else
    {
        separator = lastBackslash > lastForwardSlash
            ? lastBackslash
            : lastForwardSlash;
    }

    if (separator == NULL)
    {
        return 0;
    }

    directoryLength = (size_t)(separator - path) + 1;
    fileNameLength = wcslen(PASSWORD_FILE_NAME);

    if (directoryLength + fileNameLength + 1 > pathCapacity)
    {
        return 0;
    }

    memcpy(
        path + directoryLength,
        PASSWORD_FILE_NAME,
        (fileNameLength + 1) * sizeof(wchar_t));

    return 1;
}

/*
 * Expected password.txt format:
 *
 * PBKDF2-SHA256 <iterations> <32 hex salt characters> <64 hex hash characters>
 *
 * Example shape:
 *
 * PBKDF2-SHA256 600000 00112233445566778899aabbccddeeff <64 hex characters>
 *
 * The salt must be randomly generated independently for each password.
 */
static int read_stored_password(
    const wchar_t *path,
    unsigned long *iterations,
    unsigned char salt[SALT_SIZE],
    unsigned char savedHash[HASH_SIZE])
{
    FILE *file = NULL;
    char algorithm[32] = {0};
    char saltHex[SALT_SIZE * 2 + 1] = {0};
    char hashHex[HASH_SIZE * 2 + 1] = {0};
    char extra[2] = {0};
    unsigned long parsedIterations = 0;
    int fieldCount;
    int success = 0;

    if (path == NULL || iterations == NULL ||
        salt == NULL || savedHash == NULL)
    {
        return 0;
    }

    if (_wfopen_s(&file, path, L"r") != 0 || file == NULL)
    {
        goto cleanup;
    }

    /*
     * Widths reserve space for each terminating NUL. The final field
     * detects unexpected trailing non-whitespace data.
     */
    fieldCount = fscanf(
        file,
        "%31s %lu %32s %64s %1s",
        algorithm,
        &parsedIterations,
        saltHex,
        hashHex,
        extra);

    if (fieldCount != 4)
    {
        goto cleanup;
    }

    if (strcmp(algorithm, PASSWORD_FILE_ALGORITHM) != 0)
    {
        goto cleanup;
    }

    if (parsedIterations < MIN_PBKDF2_ITERATIONS ||
        parsedIterations > MAX_PBKDF2_ITERATIONS)
    {
        goto cleanup;
    }

    if (!decode_hex(saltHex, salt, SALT_SIZE))
    {
        goto cleanup;
    }

    if (!decode_hex(hashHex, savedHash, HASH_SIZE))
    {
        goto cleanup;
    }

    *iterations = parsedIterations;
    success = 1;

cleanup:
    if (file != NULL)
    {
        fclose(file);
    }

    SecureZeroMemory(algorithm, sizeof(algorithm));
    SecureZeroMemory(saltHex, sizeof(saltHex));
    SecureZeroMemory(hashHex, sizeof(hashHex));
    SecureZeroMemory(extra, sizeof(extra));

    if (!success)
    {
        SecureZeroMemory(salt, SALT_SIZE);
        SecureZeroMemory(savedHash, HASH_SIZE);
    }

    return success;
}

void S10_entry(void)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    wchar_t passwordFilePath[MAX_PATH] = {0};

    unsigned char password[PASSWORD_INPUT_SIZE] = {0};
    unsigned char salt[SALT_SIZE] = {0};
    unsigned char savedHash[HASH_SIZE] = {0};
    unsigned char calculatedHash[HASH_SIZE] = {0};

    size_t passwordLength = 0;
    unsigned long iterations = 0;
    int inputResult;
    int authenticated = 0;
    int fatalError = 1;
    NTSTATUS status;

    if (!get_password_file_path(
            passwordFilePath,
            sizeof(passwordFilePath) / sizeof(passwordFilePath[0])))
    {
        goto cleanup;
    }

    if (!read_stored_password(
            passwordFilePath,
            &iterations,
            salt,
            savedHash))
    {
        goto cleanup;
    }

    inputResult = read_password(password, &passwordLength);

    if (inputResult < 0)
    {
        goto cleanup;
    }

    if (inputResult == 0)
    {
        /*
         * Overlong input or embedded NUL: treat it as a failed
         * authentication attempt rather than using a partial password.
         */
        fatalError = 0;
        authenticated = 0;
        goto authentication_complete;
    }

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (status != 0)
    {
        goto cleanup;
    }

    status = BCryptDeriveKeyPBKDF2(
        algorithm,
        password,
        (ULONG)passwordLength,
        salt,
        SALT_SIZE,
        (ULONGLONG)iterations,
        calculatedHash,
        HASH_SIZE,
        0);

    if (status != 0)
    {
        goto cleanup;
    }

    authenticated = constant_time_equal(
        savedHash,
        calculatedHash,
        HASH_SIZE);

    fatalError = 0;

authentication_complete:
    if (authenticated)
    {
        printLine("Access granted");
    }
    else
    {
        /*
         * This delay provides basic throttling for this process. A real
         * authentication service should additionally enforce centralized,
         * persistent per-account and per-source rate limiting.
         */
        Sleep(1000);
        printLine("Access denied");
    }

cleanup:
    if (algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(savedHash, sizeof(savedHash));
    SecureZeroMemory(calculatedHash, sizeof(calculatedHash));
    SecureZeroMemory(passwordFilePath, sizeof(passwordFilePath));

    if (fatalError)
    {
        exit(EXIT_FAILURE);
    }
}
