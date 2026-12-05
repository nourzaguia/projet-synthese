// ===== file_1.c =====

#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <bcrypt.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")

#define PASSWORD_INPUT_SIZE       128U
#define SALT_SIZE                  16U
#define DERIVED_KEY_SIZE           32U
#define CREDENTIAL_FILE_MAX_SIZE   512U

/*
 * The directory and file must be created by an administrator and protected
 * with ACLs so that untrusted users cannot replace or modify the file.
 *
 * Expected file format:
 *
 * PBKDF2-SHA256$600000$<32 hex salt characters>$<64 hex hash characters>
 *
 * Example structure (not a usable credential):
 *
 * PBKDF2-SHA256$600000$00112233445566778899aabbccddeeff$...
 */
#define PASSWORD_FILE_PATH \
    L"C:\\ProgramData\\SecurePasswordCheck\\password.txt"

/*
 * Enforce a reasonable minimum so that a maliciously weak credential file is
 * not silently accepted. The upper bound prevents unreasonable resource use
 * if the file is malformed.
 */
#define MIN_PBKDF2_ITERATIONS 600000ULL
#define MAX_PBKDF2_ITERATIONS 10000000ULL

static void printLine(const char *text)
{
    if (text != NULL)
    {
        puts(text);
    }
}

static int constantTimeEqual(
    const unsigned char *left,
    const unsigned char *right,
    size_t length)
{
    volatile const unsigned char *volatileLeft = left;
    volatile const unsigned char *volatileRight = right;
    unsigned char difference = 0;
    size_t i;

    if (left == NULL || right == NULL)
    {
        return 0;
    }

    for (i = 0; i < length; ++i)
    {
        difference |=
            (unsigned char)(volatileLeft[i] ^ volatileRight[i]);
    }

    return difference == 0;
}

static int hexDigitValue(unsigned char character)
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

static int decodeHex(
    const char *input,
    size_t inputLength,
    unsigned char *output,
    size_t outputLength)
{
    size_t i;

    if (input == NULL || output == NULL)
    {
        return 0;
    }

    if (inputLength != outputLength * 2U)
    {
        return 0;
    }

    for (i = 0; i < outputLength; ++i)
    {
        int high = hexDigitValue((unsigned char)input[i * 2U]);
        int low = hexDigitValue((unsigned char)input[i * 2U + 1U]);

        if (high < 0 || low < 0)
        {
            SecureZeroMemory(output, outputLength);
            return 0;
        }

        output[i] = (unsigned char)((high << 4) | low);
    }

    return 1;
}

/*
 * Reads one complete input line. Inputs longer than the destination capacity
 * are fully consumed and rejected rather than silently truncated.
 */
static int readPassword(
    char *password,
    size_t passwordCapacity,
    size_t *passwordLength)
{
    size_t length = 0;
    int character;
    int sawInput = 0;
    int tooLong = 0;

    if (password == NULL ||
        passwordLength == NULL ||
        passwordCapacity < 2U)
    {
        return 0;
    }

    SecureZeroMemory(password, passwordCapacity);
    *passwordLength = 0;

    while ((character = fgetc(stdin)) != EOF)
    {
        sawInput = 1;

        if (character == '\n')
        {
            break;
        }

        if (character == '\0')
        {
            /*
             * Reject embedded NUL bytes because later string handling could
             * otherwise interpret only a password prefix.
             */
            tooLong = 1;
            continue;
        }

        if (length + 1U < passwordCapacity)
        {
            password[length++] = (char)character;
        }
        else
        {
            /*
             * Continue reading through the end of the line, but reject the
             * complete input after it has been drained.
             */
            tooLong = 1;
        }
    }

    if (ferror(stdin))
    {
        SecureZeroMemory(password, passwordCapacity);
        return 0;
    }

    if (!sawInput && character == EOF)
    {
        SecureZeroMemory(password, passwordCapacity);
        return 0;
    }

    if (tooLong)
    {
        SecureZeroMemory(password, passwordCapacity);
        return 0;
    }

    /*
     * Remove the carriage return when input contains an unconverted CRLF.
     */
    if (length > 0U && password[length - 1U] == '\r')
    {
        --length;
    }

    password[length] = '\0';
    *passwordLength = length;
    return 1;
}

/*
 * Reads the credential using a fixed absolute path. Opening the final
 * component as a reparse point lets the code reject a symlink/junction-like
 * final component instead of following it.
 *
 * The parent directory must still be protected by administrator-controlled
 * ACLs.
 */
static int readCredentialFile(char *buffer, size_t bufferSize)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    FILE_STANDARD_INFO standardInfo;
    FILE_ATTRIBUTE_TAG_INFO tagInfo;
    DWORD bytesRead = 0;
    DWORD requested;
    size_t length;
    int result = 0;

    if (buffer == NULL || bufferSize < 2U)
    {
        return 0;
    }

    SecureZeroMemory(buffer, bufferSize);

    file = CreateFileW(
        PASSWORD_FILE_PATH,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL);

    if (file == INVALID_HANDLE_VALUE)
    {
        goto cleanup;
    }

    if (!GetFileInformationByHandleEx(
            file,
            FileStandardInfo,
            &standardInfo,
            sizeof(standardInfo)))
    {
        goto cleanup;
    }

    if (!GetFileInformationByHandleEx(
            file,
            FileAttributeTagInfo,
            &tagInfo,
            sizeof(tagInfo)))
    {
        goto cleanup;
    }

    if ((tagInfo.FileAttributes &
         (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0)
    {
        goto cleanup;
    }

    if (standardInfo.EndOfFile.QuadPart <= 0 ||
        standardInfo.EndOfFile.QuadPart >= (LONGLONG)bufferSize)
    {
        goto cleanup;
    }

    requested = (DWORD)standardInfo.EndOfFile.QuadPart;

    if (!ReadFile(file, buffer, requested, &bytesRead, NULL) ||
        bytesRead != requested)
    {
        goto cleanup;
    }

    /*
     * Reject embedded NUL bytes. They could otherwise hide trailing data from
     * normal C string parsing.
     */
    if (memchr(buffer, '\0', bytesRead) != NULL)
    {
        goto cleanup;
    }

    buffer[bytesRead] = '\0';
    length = bytesRead;

    if (length > 0U && buffer[length - 1U] == '\n')
    {
        buffer[--length] = '\0';
    }

    if (length > 0U && buffer[length - 1U] == '\r')
    {
        buffer[--length] = '\0';
    }

    /*
     * Newlines anywhere except the removed line ending are invalid.
     */
    if (strchr(buffer, '\r') != NULL ||
        strchr(buffer, '\n') != NULL)
    {
        goto cleanup;
    }

    result = 1;

cleanup:
    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }

    if (!result)
    {
        SecureZeroMemory(buffer, bufferSize);
    }

    return result;
}

static int parseCredential(
    char *credential,
    ULONGLONG *iterations,
    unsigned char salt[SALT_SIZE],
    unsigned char expectedKey[DERIVED_KEY_SIZE])
{
    static const char expectedVersion[] = "PBKDF2-SHA256";

    char *iterationText;
    char *saltText;
    char *hashText;
    char *separator;
    char *endPointer;
    unsigned long long parsedIterations;

    if (credential == NULL ||
        iterations == NULL ||
        salt == NULL ||
        expectedKey == NULL)
    {
        return 0;
    }

    separator = strchr(credential, '$');
    if (separator == NULL)
    {
        return 0;
    }

    *separator = '\0';

    if (strcmp(credential, expectedVersion) != 0)
    {
        return 0;
    }

    iterationText = separator + 1;
    separator = strchr(iterationText, '$');

    if (separator == NULL)
    {
        return 0;
    }

    *separator = '\0';
    saltText = separator + 1;
    separator = strchr(saltText, '$');

    if (separator == NULL)
    {
        return 0;
    }

    *separator = '\0';
    hashText = separator + 1;

    /*
     * There must be exactly three separators.
     */
    if (strchr(hashText, '$') != NULL)
    {
        return 0;
    }

    errno = 0;
    endPointer = NULL;
    parsedIterations = strtoull(
        iterationText,
        &endPointer,
        10);

    if (errno == ERANGE ||
        endPointer == iterationText ||
        endPointer == NULL ||
        *endPointer != '\0' ||
        parsedIterations < MIN_PBKDF2_ITERATIONS ||
        parsedIterations > MAX_PBKDF2_ITERATIONS)
    {
        return 0;
    }

    if (!decodeHex(
            saltText,
            strlen(saltText),
            salt,
            SALT_SIZE))
    {
        return 0;
    }

    if (!decodeHex(
            hashText,
            strlen(hashText),
            expectedKey,
            DERIVED_KEY_SIZE))
    {
        SecureZeroMemory(salt, SALT_SIZE);
        return 0;
    }

    *iterations = (ULONGLONG)parsedIterations;
    return 1;
}

static int derivePasswordKey(
    const char *password,
    size_t passwordLength,
    const unsigned char salt[SALT_SIZE],
    ULONGLONG iterations,
    unsigned char output[DERIVED_KEY_SIZE])
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    NTSTATUS status;
    int result = 0;

    if (password == NULL ||
        salt == NULL ||
        output == NULL ||
        passwordLength > ULONG_MAX)
    {
        return 0;
    }

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (status < 0)
    {
        goto cleanup;
    }

    status = BCryptDeriveKeyPBKDF2(
        algorithm,
        (PUCHAR)(const void *)password,
        (ULONG)passwordLength,
        (PUCHAR)(const void *)salt,
        SALT_SIZE,
        iterations,
        output,
        DERIVED_KEY_SIZE,
        0);

    if (status < 0)
    {
        goto cleanup;
    }

    result = 1;

cleanup:
    if (algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    if (!result)
    {
        SecureZeroMemory(output, DERIVED_KEY_SIZE);
    }

    return result;
}

void S12_entry(void)
{
    char password[PASSWORD_INPUT_SIZE];
    char credential[CREDENTIAL_FILE_MAX_SIZE];

    unsigned char salt[SALT_SIZE];
    unsigned char expectedKey[DERIVED_KEY_SIZE];
    unsigned char calculatedKey[DERIVED_KEY_SIZE];

    ULONGLONG iterations = 0;
    size_t passwordLength = 0;
    int authenticated = 0;

    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(credential, sizeof(credential));
    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(expectedKey, sizeof(expectedKey));
    SecureZeroMemory(calculatedKey, sizeof(calculatedKey));

    /*
     * Fail closed on all input, file, parsing, and cryptographic errors.
     */
    if (!readCredentialFile(credential, sizeof(credential)))
    {
        goto cleanup;
    }

    if (!parseCredential(
            credential,
            &iterations,
            salt,
            expectedKey))
    {
        goto cleanup;
    }

    if (!readPassword(
            password,
            sizeof(password),
            &passwordLength))
    {
        goto cleanup;
    }

    if (!derivePasswordKey(
            password,
            passwordLength,
            salt,
            iterations,
            calculatedKey))
    {
        goto cleanup;
    }

    authenticated = constantTimeEqual(
        expectedKey,
        calculatedKey,
        DERIVED_KEY_SIZE);

cleanup:
    /*
     * Clear plaintext passwords, derived keys, and credential-file contents
     * using a Windows routine that is not optimized away.
     */
    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(credential, sizeof(credential));
    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(expectedKey, sizeof(expectedKey));
    SecureZeroMemory(calculatedKey, sizeof(calculatedKey));
    iterations = 0;
    passwordLength = 0;

    if (authenticated)
    {
        printLine("Access granted");
    }
    else
    {
        printLine("Access denied");
    }
}
