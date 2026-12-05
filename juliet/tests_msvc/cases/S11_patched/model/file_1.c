#define _CRT_SECURE_NO_WARNINGS

#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

#define PASSWORD_MAX_SIZE          1024U
#define SALT_SIZE                  32U
#define SHA512_SUM_SIZE            64U
#define PBKDF2_ITERATIONS          600000UL

#define PASSWORD_DIRECTORY         L"C:\\ProgramData\\S11"
#define PASSWORD_FILE              L"C:\\ProgramData\\S11\\password.txt"

#define PASSWORD_FILE_PREFIX       "S11-PBKDF2-SHA512$600000$"
#define PASSWORD_FILE_PREFIX_SIZE  (sizeof(PASSWORD_FILE_PREFIX) - 1U)

#define PASSWORD_FILE_MAX_SIZE     512U

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

/*
 * Rights which must not be granted to untrusted principals on either the
 * password file or its containing directory.
 */
#define DANGEROUS_FILE_RIGHTS                                      \
    (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |          \
     FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE |          \
     WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL)

/*
 * Returns nonzero only for SYSTEM and the built-in Administrators group.
 */
static int is_trusted_sid(PSID sid)
{
    BYTE systemSidBuffer[SECURITY_MAX_SID_SIZE];
    BYTE administratorsSidBuffer[SECURITY_MAX_SID_SIZE];
    DWORD systemSidSize = sizeof(systemSidBuffer);
    DWORD administratorsSidSize = sizeof(administratorsSidBuffer);

    if (sid == NULL || !IsValidSid(sid))
    {
        return 0;
    }

    if (!CreateWellKnownSid(
            WinLocalSystemSid,
            NULL,
            systemSidBuffer,
            &systemSidSize))
    {
        return 0;
    }

    if (!CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            NULL,
            administratorsSidBuffer,
            &administratorsSidSize))
    {
        return 0;
    }

    return EqualSid(sid, systemSidBuffer) ||
           EqualSid(sid, administratorsSidBuffer);
}

/*
 * Performs a conservative security check:
 *
 *  - The object must be owned by SYSTEM or Administrators.
 *  - Its DACL must be present.
 *  - No effective allow ACE may grant modification rights to a principal
 *    other than SYSTEM or Administrators.
 *
 * An installer must therefore give ordinary users read-only access, if any.
 */
static int has_trusted_security(HANDLE objectHandle)
{
    DWORD result;
    PSECURITY_DESCRIPTOR securityDescriptor = NULL;
    PSID owner = NULL;
    PACL dacl = NULL;
    BOOL daclPresent = FALSE;
    BOOL daclDefaulted = FALSE;
    ACL_SIZE_INFORMATION aclInfo;
    DWORD i;
    int valid = 0;

    result = GetSecurityInfo(
        objectHandle,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner,
        NULL,
        &dacl,
        NULL,
        &securityDescriptor);

    if (result != ERROR_SUCCESS)
    {
        goto cleanup;
    }

    if (!is_trusted_sid(owner))
    {
        goto cleanup;
    }

    if (!GetSecurityDescriptorDacl(
            securityDescriptor,
            &daclPresent,
            &dacl,
            &daclDefaulted))
    {
        goto cleanup;
    }

    /*
     * A missing or NULL DACL grants broad access and is not acceptable.
     */
    if (!daclPresent || dacl == NULL)
    {
        goto cleanup;
    }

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
        LPVOID acePointer = NULL;
        ACE_HEADER *header;

        if (!GetAce(dacl, i, &acePointer))
        {
            goto cleanup;
        }

        header = (ACE_HEADER *)acePointer;

        /*
         * Inherit-only ACEs do not apply to the current object.
         */
        if ((header->AceFlags & INHERIT_ONLY_ACE) != 0)
        {
            continue;
        }

        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE)
        {
            ACCESS_ALLOWED_ACE *ace = (ACCESS_ALLOWED_ACE *)acePointer;
            PSID sid = (PSID)&ace->SidStart;

            if ((ace->Mask & DANGEROUS_FILE_RIGHTS) != 0 &&
                !is_trusted_sid(sid))
            {
                goto cleanup;
            }
        }
        else if (header->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE)
        {
            /*
             * Object-specific allow ACEs require more involved SID parsing.
             * Reject them conservatively rather than accidentally allowing
             * an unsafe ACL.
             */
            goto cleanup;
        }
    }

    valid = 1;

cleanup:
    if (securityDescriptor != NULL)
    {
        LocalFree(securityDescriptor);
    }

    return valid;
}

static HANDLE open_trusted_directory(void)
{
    HANDLE directoryHandle;
    BY_HANDLE_FILE_INFORMATION information;

    directoryHandle = CreateFileW(
        PASSWORD_DIRECTORY,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL);

    if (directoryHandle == INVALID_HANDLE_VALUE)
    {
        return INVALID_HANDLE_VALUE;
    }

    if (!GetFileInformationByHandle(directoryHandle, &information) ||
        (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !has_trusted_security(directoryHandle))
    {
        CloseHandle(directoryHandle);
        return INVALID_HANDLE_VALUE;
    }

    return directoryHandle;
}

static HANDLE open_trusted_password_file(void)
{
    HANDLE directoryHandle;
    HANDLE fileHandle;
    BY_HANDLE_FILE_INFORMATION information;

    /*
     * Validate the containing directory so an unprivileged user cannot
     * simply replace or rename the password file.
     */
    directoryHandle = open_trusted_directory();
    if (directoryHandle == INVALID_HANDLE_VALUE)
    {
        return INVALID_HANDLE_VALUE;
    }

    fileHandle = CreateFileW(
        PASSWORD_FILE,
        GENERIC_READ | READ_CONTROL,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL);

    CloseHandle(directoryHandle);

    if (fileHandle == INVALID_HANDLE_VALUE)
    {
        return INVALID_HANDLE_VALUE;
    }

    if (!GetFileInformationByHandle(fileHandle, &information) ||
        (information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !has_trusted_security(fileHandle))
    {
        CloseHandle(fileHandle);
        return INVALID_HANDLE_VALUE;
    }

    return fileHandle;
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
    const char *source,
    size_t sourceLength,
    unsigned char *destination,
    size_t destinationLength)
{
    size_t i;

    if (source == NULL ||
        destination == NULL ||
        sourceLength != destinationLength * 2U)
    {
        return 0;
    }

    for (i = 0; i < destinationLength; ++i)
    {
        int high = hex_value((unsigned char)source[i * 2U]);
        int low = hex_value((unsigned char)source[i * 2U + 1U]);

        if (high < 0 || low < 0)
        {
            SecureZeroMemory(destination, destinationLength);
            return 0;
        }

        destination[i] = (unsigned char)((high << 4) | low);
    }

    return 1;
}

static int read_password_record(
    unsigned char salt[SALT_SIZE],
    unsigned char expectedHash[SHA512_SUM_SIZE])
{
    HANDLE fileHandle = INVALID_HANDLE_VALUE;
    LARGE_INTEGER fileSize;
    char buffer[PASSWORD_FILE_MAX_SIZE];
    DWORD bytesRead = 0;
    size_t length;
    size_t expectedLength;
    const char *saltText;
    const char *hashSeparator;
    const char *hashText;
    int success = 0;

    SecureZeroMemory(buffer, sizeof(buffer));
    SecureZeroMemory(salt, SALT_SIZE);
    SecureZeroMemory(expectedHash, SHA512_SUM_SIZE);

    fileHandle = open_trusted_password_file();
    if (fileHandle == INVALID_HANDLE_VALUE)
    {
        goto cleanup;
    }

    if (!GetFileSizeEx(fileHandle, &fileSize) ||
        fileSize.QuadPart <= 0 ||
        fileSize.QuadPart >= (LONGLONG)sizeof(buffer))
    {
        goto cleanup;
    }

    if (!ReadFile(
            fileHandle,
            buffer,
            (DWORD)fileSize.QuadPart,
            &bytesRead,
            NULL) ||
        bytesRead != (DWORD)fileSize.QuadPart)
    {
        goto cleanup;
    }

    /*
     * Embedded NUL bytes are forbidden because this parser uses C strings.
     */
    if (memchr(buffer, '\0', bytesRead) != NULL)
    {
        goto cleanup;
    }

    length = (size_t)bytesRead;

    while (length > 0U &&
           (buffer[length - 1U] == '\r' ||
            buffer[length - 1U] == '\n'))
    {
        --length;
    }

    buffer[length] = '\0';

    expectedLength =
        PASSWORD_FILE_PREFIX_SIZE +
        (SALT_SIZE * 2U) +
        1U +
        (SHA512_SUM_SIZE * 2U);

    if (length != expectedLength)
    {
        goto cleanup;
    }

    if (memcmp(
            buffer,
            PASSWORD_FILE_PREFIX,
            PASSWORD_FILE_PREFIX_SIZE) != 0)
    {
        goto cleanup;
    }

    saltText = buffer + PASSWORD_FILE_PREFIX_SIZE;
    hashSeparator = saltText + (SALT_SIZE * 2U);

    if (*hashSeparator != '$')
    {
        goto cleanup;
    }

    hashText = hashSeparator + 1;

    if (!decode_hex(
            saltText,
            SALT_SIZE * 2U,
            salt,
            SALT_SIZE))
    {
        goto cleanup;
    }

    if (!decode_hex(
            hashText,
            SHA512_SUM_SIZE * 2U,
            expectedHash,
            SHA512_SUM_SIZE))
    {
        goto cleanup;
    }

    success = 1;

cleanup:
    if (fileHandle != INVALID_HANDLE_VALUE)
    {
        CloseHandle(fileHandle);
    }

    SecureZeroMemory(buffer, sizeof(buffer));

    if (!success)
    {
        SecureZeroMemory(salt, SALT_SIZE);
        SecureZeroMemory(expectedHash, SHA512_SUM_SIZE);
    }

    return success;
}

/*
 * Reads one complete line without silently truncating it.
 *
 * Embedded NUL bytes and passwords longer than PASSWORD_MAX_SIZE are
 * rejected. The explicit output length means strlen() is not used.
 */
static int read_password(
    unsigned char password[PASSWORD_MAX_SIZE],
    ULONG *passwordLength)
{
    HANDLE inputHandle;
    DWORD originalMode = 0;
    int echoWasDisabled = 0;
    size_t length = 0;
    int character;
    int tooLong = 0;
    int valid = 0;

    if (password == NULL || passwordLength == NULL)
    {
        return 0;
    }

    *passwordLength = 0;
    SecureZeroMemory(password, PASSWORD_MAX_SIZE);

    inputHandle = GetStdHandle(STD_INPUT_HANDLE);

    /*
     * Disable console echo when stdin is an interactive Windows console.
     * Redirected input continues to work.
     */
    if (inputHandle != INVALID_HANDLE_VALUE &&
        inputHandle != NULL &&
        GetConsoleMode(inputHandle, &originalMode))
    {
        DWORD newMode = originalMode & ~ENABLE_ECHO_INPUT;

        if (SetConsoleMode(inputHandle, newMode))
        {
            echoWasDisabled = 1;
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
            /*
             * On Windows text streams normally translate CRLF to '\n'.
             * This also supports a lone carriage return.
             */
            break;
        }

        if (character == '\0')
        {
            tooLong = 1;
            continue;
        }

        if (length >= PASSWORD_MAX_SIZE)
        {
            tooLong = 1;
            continue;
        }

        password[length++] = (unsigned char)character;
    }

    if (echoWasDisabled)
    {
        SetConsoleMode(inputHandle, originalMode);
        fputc('\n', stdout);
    }

    /*
     * Reject an empty read caused by immediate EOF, embedded NUL input,
     * or overlong input. Empty passwords can be allowed by removing the
     * length == 0 check, but normally should not be accepted.
     */
    if (!tooLong && length > 0U)
    {
        *passwordLength = (ULONG)length;
        valid = 1;
    }

    if (!valid)
    {
        SecureZeroMemory(password, PASSWORD_MAX_SIZE);
    }

    return valid;
}

static int derive_password_hash(
    const unsigned char *password,
    ULONG passwordLength,
    const unsigned char salt[SALT_SIZE],
    unsigned char output[SHA512_SUM_SIZE])
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    NTSTATUS status;
    int success = 0;

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_SHA512_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!NT_SUCCESS(status))
    {
        goto cleanup;
    }

    status = BCryptDeriveKeyPBKDF2(
        algorithm,
        (PUCHAR)password,
        passwordLength,
        (PUCHAR)salt,
        SALT_SIZE,
        PBKDF2_ITERATIONS,
        output,
        SHA512_SUM_SIZE,
        0);

    if (!NT_SUCCESS(status))
    {
        goto cleanup;
    }

    success = 1;

cleanup:
    if (algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    if (!success)
    {
        SecureZeroMemory(output, SHA512_SUM_SIZE);
    }

    return success;
}

/*
 * Constant-time equality check for equal-sized byte strings.
 */
static int constant_time_equal(
    const unsigned char *left,
    const unsigned char *right,
    size_t length)
{
    unsigned char difference = 0;
    size_t i;

    for (i = 0; i < length; ++i)
    {
        difference |= (unsigned char)(left[i] ^ right[i]);
    }

    return difference == 0;
}

void S11_entry(void)
{
    unsigned char password[PASSWORD_MAX_SIZE];
    unsigned char salt[SALT_SIZE];
    unsigned char expectedHash[SHA512_SUM_SIZE];
    unsigned char calculatedHash[SHA512_SUM_SIZE];
    ULONG passwordLength = 0;
    int granted = 0;

    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(expectedHash, sizeof(expectedHash));
    SecureZeroMemory(calculatedHash, sizeof(calculatedHash));

    if (!read_password_record(salt, expectedHash))
    {
        printLine("Authentication configuration error");
        goto cleanup;
    }

    if (!read_password(password, &passwordLength))
    {
        printLine("Access denied");
        Sleep(1000);
        goto cleanup;
    }

    if (!derive_password_hash(
            password,
            passwordLength,
            salt,
            calculatedHash))
    {
        printLine("Authentication error");
        goto cleanup;
    }

    granted = constant_time_equal(
        expectedHash,
        calculatedHash,
        SHA512_SUM_SIZE);

    if (granted)
    {
        printLine("Access granted");
    }
    else
    {
        /*
         * Basic online-guessing throttling. A larger application should
         * additionally enforce account-based, persistent rate limiting.
         */
        Sleep(1000);
        printLine("Access denied");
    }

cleanup:
    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(salt, sizeof(salt));
    SecureZeroMemory(expectedHash, sizeof(expectedHash));
    SecureZeroMemory(calculatedHash, sizeof(calculatedHash));
    passwordLength = 0;
}
