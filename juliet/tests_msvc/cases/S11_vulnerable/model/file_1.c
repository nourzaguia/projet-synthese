#define _CRT_SECURE_NO_WARNINGS

#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <aclapi.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

#define PASSWORD_MAX_SIZE       1024U
#define SALT_SIZE               16U
#define HASH_SIZE               32U

/*
 * This should point to an administrator-controlled location.
 *
 * The file and directory should be created by the installer. Ordinary users
 * may be granted read access, but only Administrators and SYSTEM should have
 * write, delete, ownership, or ACL-changing access.
 */
#define PASSWORD_FILE_PATH \
    L"C:\\ProgramData\\SecurePasswordCheck\\password.txt"

#define VERIFIER_PREFIX          "PBKDF2-SHA256$"
#define MIN_PBKDF2_ITERATIONS    600000UL
#define MAX_PBKDF2_ITERATIONS    10000000UL
#define VERIFIER_FILE_MAX_SIZE   256U

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

typedef struct PasswordVerifier
{
    ULONG iterations;
    UCHAR salt[SALT_SIZE];
    UCHAR hash[HASH_SIZE];
} PasswordVerifier;

static int is_trusted_writer_sid(PSID sid)
{
    if (sid == NULL || !IsValidSid(sid))
    {
        return 0;
    }

    return IsWellKnownSid(sid, WinLocalSystemSid) ||
           IsWellKnownSid(sid, WinBuiltinAdministratorsSid);
}

/*
 * Return nonzero if this mask allows modification, deletion, ownership
 * changes, or ACL changes.
 */
static int mask_allows_modification(ACCESS_MASK mask)
{
    const ACCESS_MASK dangerous =
        FILE_WRITE_DATA |
        FILE_APPEND_DATA |
        FILE_WRITE_EA |
        FILE_WRITE_ATTRIBUTES |
        DELETE |
        WRITE_DAC |
        WRITE_OWNER |
        GENERIC_WRITE |
        GENERIC_ALL;

    return (mask & dangerous) != 0;
}

/*
 * Require:
 *   - a valid, non-NULL DACL;
 *   - ownership by SYSTEM or Administrators;
 *   - no write-capable allow ACE for identities other than SYSTEM or
 *     Administrators.
 *
 * This is intentionally conservative. Unusual object/callback allow ACEs
 * carrying write permissions are rejected.
 */
static int verify_password_file_security(HANDLE file)
{
    DWORD result;
    PSID owner = NULL;
    PACL dacl = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    ACL_SIZE_INFORMATION aclInfo;
    DWORD i;
    int valid = 0;

    result = GetSecurityInfo(
        file,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner,
        NULL,
        &dacl,
        NULL,
        &descriptor);

    if (result != ERROR_SUCCESS)
    {
        goto cleanup;
    }

    if (!is_trusted_writer_sid(owner))
    {
        goto cleanup;
    }

    /*
     * A NULL DACL grants full access to everyone.
     */
    if (dacl == NULL)
    {
        goto cleanup;
    }

    ZeroMemory(&aclInfo, sizeof(aclInfo));

    if (!GetAclInformation(
            dacl,
            &aclInfo,
            sizeof(aclInfo),
            AclSizeInformation))
    {
        goto cleanup;
    }

    for (i = 0; i < aclInfo.AceCount; ++i)
    {
        void *acePointer = NULL;
        ACE_HEADER *header;

        if (!GetAce(dacl, i, &acePointer))
        {
            goto cleanup;
        }

        header = (ACE_HEADER *)acePointer;

        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE)
        {
            ACCESS_ALLOWED_ACE *ace = (ACCESS_ALLOWED_ACE *)acePointer;
            PSID sid = (PSID)&ace->SidStart;

            if (mask_allows_modification(ace->Mask) &&
                !is_trusted_writer_sid(sid))
            {
                goto cleanup;
            }
        }
        else if (header->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
                 header->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE ||
                 header->AceType ==
                     ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE)
        {
            /*
             * ACCESS_MASK immediately follows ACE_HEADER for these ACE types.
             * Reject unusual write-capable allow ACEs rather than attempting
             * to interpret every possible object/callback condition.
             */
            ACCESS_MASK mask;

            if (header->AceSize < sizeof(ACE_HEADER) + sizeof(ACCESS_MASK))
            {
                goto cleanup;
            }

            memcpy(
                &mask,
                ((const BYTE *)acePointer) + sizeof(ACE_HEADER),
                sizeof(mask));

            if (mask_allows_modification(mask))
            {
                goto cleanup;
            }
        }
    }

    valid = 1;

cleanup:
    if (descriptor != NULL)
    {
        LocalFree(descriptor);
    }

    return valid;
}

/*
 * Open and read the verifier through one handle. Reparse points are rejected,
 * and the handle is not shared for writing or deletion while in use.
 */
static int read_verifier_file(char *buffer, size_t capacity)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    FILE_ATTRIBUTE_TAG_INFO tagInfo;
    DWORD bytesRead = 0;
    DWORD extraRead = 0;
    BYTE extraByte;
    int success = 0;

    if (buffer == NULL || capacity < 2 || capacity > MAXDWORD)
    {
        return 0;
    }

    file = CreateFileW(
        PASSWORD_FILE_PATH,
        GENERIC_READ | READ_CONTROL,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL);

    if (file == INVALID_HANDLE_VALUE)
    {
        goto cleanup;
    }

    if (GetFileType(file) != FILE_TYPE_DISK)
    {
        goto cleanup;
    }

    ZeroMemory(&tagInfo, sizeof(tagInfo));

    if (!GetFileInformationByHandleEx(
            file,
            FileAttributeTagInfo,
            &tagInfo,
            sizeof(tagInfo)))
    {
        goto cleanup;
    }

    if ((tagInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        goto cleanup;
    }

    if (!verify_password_file_security(file))
    {
        goto cleanup;
    }

    if (!ReadFile(
            file,
            buffer,
            (DWORD)(capacity - 1),
            &bytesRead,
            NULL))
    {
        goto cleanup;
    }

    /*
     * Make sure the verifier was not silently truncated.
     */
    if (!ReadFile(file, &extraByte, 1, &extraRead, NULL))
    {
        goto cleanup;
    }

    if (extraRead != 0)
    {
        goto cleanup;
    }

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

    success = bytesRead != 0;

cleanup:
    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }

    return success;
}

static int hex_nibble(char character, UCHAR *value)
{
    if (character >= '0' && character <= '9')
    {
        *value = (UCHAR)(character - '0');
        return 1;
    }

    if (character >= 'a' && character <= 'f')
    {
        *value = (UCHAR)(character - 'a' + 10);
        return 1;
    }

    if (character >= 'A' && character <= 'F')
    {
        *value = (UCHAR)(character - 'A' + 10);
        return 1;
    }

    return 0;
}

static int decode_hex_exact(
    const char *input,
    size_t inputLength,
    UCHAR *output,
    size_t outputLength)
{
    size_t i;

    if (input == NULL || output == NULL ||
        inputLength != outputLength * 2)
    {
        return 0;
    }

    for (i = 0; i < outputLength; ++i)
    {
        UCHAR high;
        UCHAR low;

        if (!hex_nibble(input[i * 2], &high) ||
            !hex_nibble(input[i * 2 + 1], &low))
        {
            SecureZeroMemory(output, outputLength);
            return 0;
        }

        output[i] = (UCHAR)((high << 4) | low);
    }

    return 1;
}

static int parse_verifier(
    const char *text,
    PasswordVerifier *verifier)
{
    const char *iterationsStart;
    const char *iterationsEnd;
    const char *saltStart;
    const char *saltEnd;
    const char *hashStart;
    char iterationsBuffer[16];
    size_t iterationsLength;
    size_t saltLength;
    size_t hashLength;
    char *conversionEnd = NULL;
    unsigned long iterations;

    if (text == NULL || verifier == NULL)
    {
        return 0;
    }

    ZeroMemory(verifier, sizeof(*verifier));

    if (strncmp(
            text,
            VERIFIER_PREFIX,
            sizeof(VERIFIER_PREFIX) - 1) != 0)
    {
        return 0;
    }

    iterationsStart = text + sizeof(VERIFIER_PREFIX) - 1;
    iterationsEnd = strchr(iterationsStart, '$');

    if (iterationsEnd == NULL)
    {
        return 0;
    }

    saltStart = iterationsEnd + 1;
    saltEnd = strchr(saltStart, '$');

    if (saltEnd == NULL)
    {
        return 0;
    }

    hashStart = saltEnd + 1;

    /*
     * No additional fields are allowed.
     */
    if (strchr(hashStart, '$') != NULL)
    {
        return 0;
    }

    iterationsLength = (size_t)(iterationsEnd - iterationsStart);
    saltLength = (size_t)(saltEnd - saltStart);
    hashLength = strlen(hashStart);

    if (iterationsLength == 0 ||
        iterationsLength >= sizeof(iterationsBuffer))
    {
        return 0;
    }

    memcpy(
        iterationsBuffer,
        iterationsStart,
        iterationsLength);

    iterationsBuffer[iterationsLength] = '\0';

    errno = 0;
    iterations = strtoul(
        iterationsBuffer,
        &conversionEnd,
        10);

    if (errno != 0 ||
        conversionEnd == iterationsBuffer ||
        *conversionEnd != '\0' ||
        iterations < MIN_PBKDF2_ITERATIONS ||
        iterations > MAX_PBKDF2_ITERATIONS)
    {
        return 0;
    }

    if (!decode_hex_exact(
            saltStart,
            saltLength,
            verifier->salt,
            sizeof(verifier->salt)))
    {
        return 0;
    }

    if (!decode_hex_exact(
            hashStart,
            hashLength,
            verifier->hash,
            sizeof(verifier->hash)))
    {
        SecureZeroMemory(verifier, sizeof(*verifier));
        return 0;
    }

    verifier->iterations = (ULONG)iterations;
    return 1;
}

/*
 * Reads the entire input line and rejects:
 *   - embedded NUL bytes;
 *   - empty passwords;
 *   - passwords exceeding PASSWORD_MAX_SIZE.
 *
 * The function tracks the exact length instead of using strlen().
 */
static int read_password(
    UCHAR *password,
    size_t capacity,
    size_t *passwordLength)
{
    HANDLE inputHandle;
    DWORD originalConsoleMode = 0;
    int consoleModeChanged = 0;
    int character;
    int overflow = 0;
    int invalid = 0;
    size_t length = 0;

    if (password == NULL ||
        passwordLength == NULL ||
        capacity == 0)
    {
        return 0;
    }

    *passwordLength = 0;

    inputHandle = GetStdHandle(STD_INPUT_HANDLE);

    if (inputHandle != INVALID_HANDLE_VALUE &&
        inputHandle != NULL &&
        GetConsoleMode(inputHandle, &originalConsoleMode))
    {
        DWORD newMode =
            originalConsoleMode & ~(ENABLE_ECHO_INPUT);

        if (SetConsoleMode(inputHandle, newMode))
        {
            consoleModeChanged = 1;
        }
    }

    for (;;)
    {
        character = fgetc(stdin);

        if (character == EOF || character == '\n')
        {
            break;
        }

        if (character == '\r')
        {
            int next = fgetc(stdin);

            if (next != '\n' && next != EOF)
            {
                (void)ungetc(next, stdin);
            }

            break;
        }

        if (character == 0)
        {
            invalid = 1;
            continue;
        }

        if (length >= capacity)
        {
            overflow = 1;
            continue;
        }

        password[length++] = (UCHAR)character;
    }

    if (consoleModeChanged)
    {
        (void)SetConsoleMode(inputHandle, originalConsoleMode);
        fputc('\n', stdout);
    }

    if (ferror(stdin) || overflow || invalid || length == 0)
    {
        SecureZeroMemory(password, capacity);
        return 0;
    }

    *passwordLength = length;
    return 1;
}

static int derive_password_hash(
    const UCHAR *password,
    size_t passwordLength,
    const UCHAR salt[SALT_SIZE],
    ULONG iterations,
    UCHAR output[HASH_SIZE])
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    NTSTATUS status;
    int success = 0;

    if (password == NULL ||
        passwordLength > ULONG_MAX ||
        salt == NULL ||
        output == NULL)
    {
        return 0;
    }

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!NT_SUCCESS(status))
    {
        goto cleanup;
    }

    status = BCryptDeriveKeyPBKDF2(
        algorithm,
        (PUCHAR)password,
        (ULONG)passwordLength,
        (PUCHAR)salt,
        SALT_SIZE,
        (ULONGLONG)iterations,
        output,
        HASH_SIZE,
        0);

    if (!NT_SUCCESS(status))
    {
        SecureZeroMemory(output, HASH_SIZE);
        goto cleanup;
    }

    success = 1;

cleanup:
    if (algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    return success;
}

/*
 * Constant-time comparison for equal-sized byte arrays.
 */
static int constant_time_equal(
    const UCHAR *left,
    const UCHAR *right,
    size_t length)
{
    volatile UCHAR difference = 0;
    size_t i;

    for (i = 0; i < length; ++i)
    {
        difference |= (UCHAR)(left[i] ^ right[i]);
    }

    return difference == 0;
}

void S11_entry(void)
{
    char verifierText[VERIFIER_FILE_MAX_SIZE];
    PasswordVerifier verifier;
    UCHAR password[PASSWORD_MAX_SIZE];
    UCHAR calculatedHash[HASH_SIZE];
    size_t passwordLength = 0;
    int authenticated = 0;
    int passwordWasRead = 0;

    ZeroMemory(verifierText, sizeof(verifierText));
    ZeroMemory(&verifier, sizeof(verifier));
    ZeroMemory(password, sizeof(password));
    ZeroMemory(calculatedHash, sizeof(calculatedHash));

    if (!read_verifier_file(
            verifierText,
            sizeof(verifierText)))
    {
        printLine("Authentication error");
        goto cleanup;
    }

    if (!parse_verifier(verifierText, &verifier))
    {
        printLine("Authentication error");
        goto cleanup;
    }

    if (!read_password(
            password,
            sizeof(password),
            &passwordLength))
    {
        printLine("Authentication error");
        goto cleanup;
    }

    passwordWasRead = 1;

    if (!derive_password_hash(
            password,
            passwordLength,
            verifier.salt,
            verifier.iterations,
            calculatedHash))
    {
        printLine("Authentication error");
        goto cleanup;
    }

    authenticated = constant_time_equal(
        verifier.hash,
        calculatedHash,
        sizeof(calculatedHash));

    /*
     * A delay limits simple repeated online guessing. A service or other
     * long-running application should additionally implement persistent,
     * account-aware rate limiting outside this function.
     */
    if (!authenticated)
    {
        Sleep(1000);
        printLine("Access denied");
    }
    else
    {
        printLine("Access granted");
    }

cleanup:
    if (passwordWasRead)
    {
        SecureZeroMemory(password, sizeof(password));
    }
    else
    {
        SecureZeroMemory(password, sizeof(password));
    }

    SecureZeroMemory(calculatedHash, sizeof(calculatedHash));
    SecureZeroMemory(&verifier, sizeof(verifier));
    SecureZeroMemory(verifierText, sizeof(verifierText));
}
