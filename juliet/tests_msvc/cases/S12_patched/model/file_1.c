#define WIN32_LEAN_AND_MEAN

#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "bcrypt.lib")

#define PASSWORD_MAX_BYTES       1024U
#define PASSWORD_FILE_MAX_BYTES  511U

#define SALT_SIZE                16U
#define DERIVED_KEY_SIZE         32U

/*
 * Raise this value periodically as hardware improves.
 * The maximum prevents a corrupted file from causing effectively
 * unbounded computation.
 */
#define PBKDF2_MIN_ITERATIONS     600000ULL
#define PBKDF2_MAX_ITERATIONS    5000000ULL

#define PASSWORD_FILE_NAME       L"password.txt"
#define PASSWORD_FILE_VERSION    "PBKDF2-SHA256"

#ifndef BCRYPT_SUCCESS
#define BCRYPT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

static volatile LONG failureCount = 0;

/*
 * Returns an absolute path to password.txt in the executable directory.
 * This avoids resolving password.txt relative to an attacker-controlled
 * current working directory.
 */
static BOOL getPasswordFilePath(WCHAR *path, size_t pathCapacity)
{
    DWORD length;
    WCHAR *separator;
    size_t directoryLength;
    size_t fileNameLength;

    if (path == NULL || pathCapacity == 0)
    {
        return FALSE;
    }

    length = GetModuleFileNameW(NULL, path, (DWORD)pathCapacity);
    if (length == 0 || length >= pathCapacity)
    {
        return FALSE;
    }

    separator = wcsrchr(path, L'\\');
    if (separator == NULL)
    {
        return FALSE;
    }

    directoryLength = (size_t)(separator - path) + 1;
    fileNameLength = wcslen(PASSWORD_FILE_NAME);

    if (directoryLength + fileNameLength + 1 > pathCapacity)
    {
        return FALSE;
    }

    memcpy(
        path + directoryLength,
        PASSWORD_FILE_NAME,
        (fileNameLength + 1) * sizeof(WCHAR)
    );

    return TRUE;
}

/*
 * Reads the password verifier file through a Windows handle.
 * Reparse points are rejected to reduce symlink/junction-style path attacks.
 *
 * The installer must additionally give this file a restrictive ACL, for
 * example allowing modification only by Administrators and SYSTEM.
 */
static BOOL readPasswordFile(char *buffer, size_t bufferCapacity)
{
    WCHAR path[32768];
    HANDLE file = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION information;
    LARGE_INTEGER fileSize;
    DWORD bytesRead;
    BOOL result = FALSE;

    if (buffer == NULL || bufferCapacity < 2)
    {
        return FALSE;
    }

    if (!getPasswordFilePath(path, sizeof(path) / sizeof(path[0])))
    {
        goto cleanup;
    }

    file = CreateFileW(
        path,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );

    if (file == INVALID_HANDLE_VALUE)
    {
        goto cleanup;
    }

    if (!GetFileInformationByHandle(file, &information))
    {
        goto cleanup;
    }

    if ((information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        goto cleanup;
    }

    if ((information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
    {
        goto cleanup;
    }

    if (!GetFileSizeEx(file, &fileSize))
    {
        goto cleanup;
    }

    if (fileSize.QuadPart <= 0 ||
        fileSize.QuadPart > PASSWORD_FILE_MAX_BYTES ||
        fileSize.QuadPart >= (LONGLONG)bufferCapacity)
    {
        goto cleanup;
    }

    if (!ReadFile(
            file,
            buffer,
            (DWORD)fileSize.QuadPart,
            &bytesRead,
            NULL))
    {
        goto cleanup;
    }

    if (bytesRead != (DWORD)fileSize.QuadPart)
    {
        goto cleanup;
    }

    /*
     * Embedded NULs could otherwise cause only part of the record to
     * be parsed.
     */
    if (memchr(buffer, '\0', bytesRead) != NULL)
    {
        goto cleanup;
    }

    buffer[bytesRead] = '\0';

    while (bytesRead > 0 &&
           (buffer[bytesRead - 1] == '\r' ||
            buffer[bytesRead - 1] == '\n'))
    {
        buffer[--bytesRead] = '\0';
    }

    result = bytesRead != 0;

cleanup:
    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }

    SecureZeroMemory(path, sizeof(path));

    if (!result && buffer != NULL && bufferCapacity != 0)
    {
        SecureZeroMemory(buffer, bufferCapacity);
    }

    return result;
}

static int hexValue(unsigned char character)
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

static BOOL decodeHex(
    const char *text,
    unsigned char *output,
    size_t outputLength)
{
    size_t i;

    if (text == NULL || output == NULL)
    {
        return FALSE;
    }

    if (strlen(text) != outputLength * 2)
    {
        return FALSE;
    }

    for (i = 0; i < outputLength; ++i)
    {
        int high = hexValue((unsigned char)text[i * 2]);
        int low = hexValue((unsigned char)text[i * 2 + 1]);

        if (high < 0 || low < 0)
        {
            SecureZeroMemory(output, outputLength);
            return FALSE;
        }

        output[i] = (unsigned char)((high << 4) | low);
    }

    return TRUE;
}

/*
 * Expected password.txt format:
 *
 * PBKDF2-SHA256$600000$<32 hex salt characters>$<64 hex key characters>
 */
static BOOL parsePasswordRecord(
    char *record,
    ULONGLONG *iterations,
    unsigned char salt[SALT_SIZE],
    unsigned char expectedKey[DERIVED_KEY_SIZE])
{
    char *algorithm;
    char *iterationText;
    char *saltText;
    char *keyText;
    char *separator;
    char *end;
    unsigned long long parsedIterations;

    if (record == NULL ||
        iterations == NULL ||
        salt == NULL ||
        expectedKey == NULL)
    {
        return FALSE;
    }

    algorithm = record;

    separator = strchr(algorithm, '$');
    if (separator == NULL)
    {
        return FALSE;
    }
    *separator = '\0';
    iterationText = separator + 1;

    separator = strchr(iterationText, '$');
    if (separator == NULL)
    {
        return FALSE;
    }
    *separator = '\0';
    saltText = separator + 1;

    separator = strchr(saltText, '$');
    if (separator == NULL)
    {
        return FALSE;
    }
    *separator = '\0';
    keyText = separator + 1;

    if (strchr(keyText, '$') != NULL)
    {
        return FALSE;
    }

    if (strcmp(algorithm, PASSWORD_FILE_VERSION) != 0)
    {
        return FALSE;
    }

    if (*iterationText == '\0' || *saltText == '\0' || *keyText == '\0')
    {
        return FALSE;
    }

    errno = 0;
    end = NULL;
    parsedIterations = strtoull(iterationText, &end, 10);

    if (errno == ERANGE ||
        end == iterationText ||
        *end != '\0' ||
        parsedIterations < PBKDF2_MIN_ITERATIONS ||
        parsedIterations > PBKDF2_MAX_ITERATIONS)
    {
        return FALSE;
    }

    if (!decodeHex(saltText, salt, SALT_SIZE))
    {
        return FALSE;
    }

    if (!decodeHex(keyText, expectedKey, DERIVED_KEY_SIZE))
    {
        SecureZeroMemory(salt, SALT_SIZE);
        return FALSE;
    }

    *iterations = (ULONGLONG)parsedIterations;
    return TRUE;
}

/*
 * Reads an entire input line without silently truncating it.
 *
 * Return values:
 *   1  success
 *   0  EOF before any input
 *  -1  invalid or overlong input
 */
static int readPassword(
    unsigned char *password,
    size_t passwordCapacity,
    size_t *passwordLength)
{
    HANDLE inputHandle;
    DWORD originalConsoleMode = 0;
    BOOL consoleModeChanged = FALSE;
    size_t length = 0;
    BOOL invalid = FALSE;
    int character;

    if (password == NULL ||
        passwordLength == NULL ||
        passwordCapacity < 2)
    {
        return -1;
    }

    inputHandle = GetStdHandle(STD_INPUT_HANDLE);

    if (inputHandle != NULL &&
        inputHandle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(inputHandle, &originalConsoleMode))
    {
        DWORD newMode = originalConsoleMode & ~ENABLE_ECHO_INPUT;

        if (SetConsoleMode(inputHandle, newMode))
        {
            consoleModeChanged = TRUE;
        }
    }

    while ((character = getchar()) != EOF)
    {
        if (character == '\n')
        {
            break;
        }

        if (character == '\r')
        {
            int next = getchar();

            if (next != '\n' && next != EOF)
            {
                ungetc(next, stdin);
            }

            break;
        }

        if (character == '\0')
        {
            invalid = TRUE;
            continue;
        }

        if (length >= passwordCapacity - 1)
        {
            invalid = TRUE;
            continue;
        }

        password[length++] = (unsigned char)character;
    }

    if (consoleModeChanged)
    {
        SetConsoleMode(inputHandle, originalConsoleMode);
        fputs("\n", stdout);
    }

    if (character == EOF && length == 0 && !invalid)
    {
        SecureZeroMemory(password, passwordCapacity);
        return 0;
    }

    if (invalid)
    {
        SecureZeroMemory(password, passwordCapacity);
        return -1;
    }

    password[length] = '\0';
    *passwordLength = length;
    return 1;
}

/*
 * Returns TRUE only when every byte is equal. Execution does not stop
 * at the first differing byte.
 */
static BOOL constantTimeEqual(
    const unsigned char *left,
    const unsigned char *right,
    size_t length)
{
    volatile unsigned char difference = 0;
    size_t i;

    for (i = 0; i < length; ++i)
    {
        difference |= (unsigned char)(left[i] ^ right[i]);
    }

    return difference == 0;
}

static void delayAfterFailure(void)
{
    LONG count;
    DWORD delayMilliseconds;

    count = InterlockedIncrement(&failureCount);

    /*
     * Process-level exponential delay: 1, 2, 4, 8, 16, then 30 seconds.
     * A service should additionally use persistent or account-level
     * throttling that cannot be reset by restarting a client process.
     */
    if (count <= 1)
    {
        delayMilliseconds = 1000;
    }
    else if (count == 2)
    {
        delayMilliseconds = 2000;
    }
    else if (count == 3)
    {
        delayMilliseconds = 4000;
    }
    else if (count == 4)
    {
        delayMilliseconds = 8000;
    }
    else if (count == 5)
    {
        delayMilliseconds = 16000;
    }
    else
    {
        delayMilliseconds = 30000;
    }

    Sleep(delayMilliseconds);
}

void S12_entry(void)
{
    char record[PASSWORD_FILE_MAX_BYTES + 1];
    unsigned char password[PASSWORD_MAX_BYTES + 1];
    unsigned char salt[SALT_SIZE];
    unsigned char expectedKey[DERIVED_KEY_SIZE];
    unsigned char calculatedKey[DERIVED_KEY_SIZE];

    size_t passwordLength = 0;
    ULONGLONG iterations = 0;

    BCRYPT_ALG_HANDLE algorithm = NULL;
    NTSTATUS status;
    int inputResult;
    BOOL authenticated = FALSE;
    BOOL operationalError = FALSE;

    SecureZeroMemory(record, sizeof(record));
    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(expectedKey, sizeof(expectedKey));
    SecureZeroMemory(calculatedKey, sizeof(calculatedKey));

    if (!readPasswordFile(record, sizeof(record)))
    {
        operationalError = TRUE;
        goto cleanup;
    }

    if (!parsePasswordRecord(
            record,
            &iterations,
            salt,
            expectedKey))
    {
        operationalError = TRUE;
        goto cleanup;
    }

    inputResult = readPassword(
        password,
        sizeof(password),
        &passwordLength
    );

    if (inputResult <= 0)
    {
        operationalError = TRUE;
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG
    );

    if (!BCRYPT_SUCCESS(status))
    {
        operationalError = TRUE;
        goto cleanup;
    }

    status = BCryptDeriveKeyPBKDF2(
        algorithm,
        password,
        (ULONG)passwordLength,
        salt,
        SALT_SIZE,
        iterations,
        calculatedKey,
        DERIVED_KEY_SIZE,
        0
    );

    if (!BCRYPT_SUCCESS(status))
    {
        operationalError = TRUE;
        goto cleanup;
    }

    authenticated = constantTimeEqual(
        expectedKey,
        calculatedKey,
        DERIVED_KEY_SIZE
    );

cleanup:
    if (algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    /*
     * Erase plaintext and derived authentication material before
     * reporting the result.
     */
    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(calculatedKey, sizeof(calculatedKey));
    SecureZeroMemory(expectedKey, sizeof(expectedKey));
    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(record, sizeof(record));
    passwordLength = 0;
    iterations = 0;

    if (operationalError)
    {
        /*
         * Avoid exposing whether the verifier file exists, is malformed,
         * or whether a cryptographic operation failed.
         */
        delayAfterFailure();
        printLine("Authentication failed");
    }
    else if (authenticated)
    {
        InterlockedExchange(&failureCount, 0);
        printLine("Access granted");
    }
    else
    {
        delayAfterFailure();
        printLine("Access denied");
    }
}
