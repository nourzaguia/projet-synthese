#define _CRT_SECURE_NO_WARNINGS
#define WIN32_NO_STATUS

#include "password_store.h"
#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <sddl.h>
#include <shlobj.h>
#include <strsafe.h>
#include <stdint.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

#define PASSWORD_DIRECTORY_NAME L"SecurePasswordVerifier"
#define PASSWORD_FILE_NAME      L"password.dat"

#define RECORD_MAGIC_SIZE 4
#define RECORD_SIZE \
    (RECORD_MAGIC_SIZE + 4 + PASSWORD_SALT_SIZE + PASSWORD_HASH_SIZE)

static const UCHAR RECORD_MAGIC[RECORD_MAGIC_SIZE] =
{
    'S', 'P', 'V', '1'
};

static void storeUint32LE(UCHAR output[4], ULONG value)
{
    output[0] = (UCHAR)(value & 0xffU);
    output[1] = (UCHAR)((value >> 8) & 0xffU);
    output[2] = (UCHAR)((value >> 16) & 0xffU);
    output[3] = (UCHAR)((value >> 24) & 0xffU);
}

static ULONG loadUint32LE(const UCHAR input[4])
{
    return
        ((ULONG)input[0]) |
        ((ULONG)input[1] << 8) |
        ((ULONG)input[2] << 16) |
        ((ULONG)input[3] << 24);
}

static BOOL getPasswordPaths(
    WCHAR *directory,
    size_t directoryCount,
    WCHAR *filePath,
    size_t filePathCount)
{
    PWSTR programData = NULL;
    HRESULT hr;
    BOOL result = FALSE;

    hr = SHGetKnownFolderPath(
        &FOLDERID_ProgramData,
        KF_FLAG_DEFAULT,
        NULL,
        &programData);

    if (FAILED(hr))
    {
        SetLastError(ERROR_PATH_NOT_FOUND);
        return FALSE;
    }

    hr = StringCchPrintfW(
        directory,
        directoryCount,
        L"%s\\%s",
        programData,
        PASSWORD_DIRECTORY_NAME);

    if (FAILED(hr))
    {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        goto cleanup;
    }

    hr = StringCchPrintfW(
        filePath,
        filePathCount,
        L"%s\\%s",
        directory,
        PASSWORD_FILE_NAME);

    if (FAILED(hr))
    {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        goto cleanup;
    }

    result = TRUE;

cleanup:
    CoTaskMemFree(programData);
    return result;
}

static BOOL setSecureDirectoryAcl(const WCHAR *directory)
{
    /*
     * SYSTEM and Administrators: full access.
     * Built-in Users: generic read only.
     * D:P protects the DACL from inheriting weaker permissions.
     */
    static const WCHAR sddl[] =
        L"D:P"
        L"(A;OICI;FA;;;SY)"
        L"(A;OICI;FA;;;BA)"
        L"(A;OICI;GR;;;BU)";

    PSECURITY_DESCRIPTOR descriptor = NULL;
    BOOL result;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,
            SDDL_REVISION_1,
            &descriptor,
            NULL))
    {
        return FALSE;
    }

    result = SetFileSecurityW(
        directory,
        DACL_SECURITY_INFORMATION |
            PROTECTED_DACL_SECURITY_INFORMATION,
        descriptor);

    LocalFree(descriptor);
    return result;
}

static BOOL isExpectedRecordFile(HANDLE file)
{
    BY_HANDLE_FILE_INFORMATION info;

    if (!GetFileInformationByHandle(file, &info))
    {
        return FALSE;
    }

    /*
     * Reject reparse points so that password.dat cannot redirect the program
     * to another filesystem object.
     */
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        SetLastError(ERROR_REPARSE_TAG_INVALID);
        return FALSE;
    }

    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
    {
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }

    if (info.nFileSizeHigh != 0 || info.nFileSizeLow != RECORD_SIZE)
    {
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }

    return TRUE;
}

BOOL derivePasswordHash(
    const char *password,
    size_t passwordLength,
    const UCHAR salt[PASSWORD_SALT_SIZE],
    ULONG iterations,
    UCHAR output[PASSWORD_HASH_SIZE])
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    NTSTATUS status;

    if (password == NULL || salt == NULL || output == NULL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    if (passwordLength > ULONG_MAX ||
        iterations < PASSWORD_MIN_ITERATIONS ||
        iterations > PASSWORD_MAX_ITERATIONS)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_SHA512_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!BCRYPT_SUCCESS(status))
    {
        SetLastError(ERROR_GEN_FAILURE);
        return FALSE;
    }

    status = BCryptDeriveKeyPBKDF2(
        algorithm,
        (PUCHAR)password,
        (ULONG)passwordLength,
        (PUCHAR)salt,
        PASSWORD_SALT_SIZE,
        (ULONGLONG)iterations,
        output,
        PASSWORD_HASH_SIZE,
        0);

    BCryptCloseAlgorithmProvider(algorithm, 0);

    if (!BCRYPT_SUCCESS(status))
    {
        clearSensitiveMemory(output, PASSWORD_HASH_SIZE);
        SetLastError(ERROR_GEN_FAILURE);
        return FALSE;
    }

    return TRUE;
}

BOOL constantTimeEqual(
    const UCHAR *left,
    const UCHAR *right,
    size_t length)
{
    volatile UCHAR difference = 0;
    size_t i;

    if (left == NULL || right == NULL)
    {
        return FALSE;
    }

    for (i = 0; i < length; ++i)
    {
        difference |= (UCHAR)(left[i] ^ right[i]);
    }

    return difference == 0;
}

BOOL loadPasswordRecord(PasswordRecord *record)
{
    WCHAR directory[MAX_PATH];
    WCHAR filePath[MAX_PATH];
    HANDLE file = INVALID_HANDLE_VALUE;
    UCHAR encoded[RECORD_SIZE];
    DWORD bytesRead = 0;
    BOOL result = FALSE;

    if (record == NULL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    ZeroMemory(record, sizeof(*record));
    ZeroMemory(encoded, sizeof(encoded));

    if (!getPasswordPaths(
            directory,
            ARRAYSIZE(directory),
            filePath,
            ARRAYSIZE(filePath)))
    {
        goto cleanup;
    }

    file = CreateFileW(
        filePath,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL |
            FILE_FLAG_OPEN_REPARSE_POINT |
            FILE_FLAG_SEQUENTIAL_SCAN,
        NULL);

    if (file == INVALID_HANDLE_VALUE)
    {
        goto cleanup;
    }

    if (!isExpectedRecordFile(file))
    {
        goto cleanup;
    }

    if (!ReadFile(file, encoded, sizeof(encoded), &bytesRead, NULL) ||
        bytesRead != sizeof(encoded))
    {
        SetLastError(ERROR_INVALID_DATA);
        goto cleanup;
    }

    if (!constantTimeEqual(encoded, RECORD_MAGIC, RECORD_MAGIC_SIZE))
    {
        SetLastError(ERROR_INVALID_DATA);
        goto cleanup;
    }

    record->iterations = loadUint32LE(encoded + RECORD_MAGIC_SIZE);

    if (record->iterations < PASSWORD_MIN_ITERATIONS ||
        record->iterations > PASSWORD_MAX_ITERATIONS)
    {
        SetLastError(ERROR_INVALID_DATA);
        goto cleanup;
    }

    CopyMemory(
        record->salt,
        encoded + RECORD_MAGIC_SIZE + 4,
        PASSWORD_SALT_SIZE);

    CopyMemory(
        record->hash,
        encoded + RECORD_MAGIC_SIZE + 4 + PASSWORD_SALT_SIZE,
        PASSWORD_HASH_SIZE);

    result = TRUE;

cleanup:
    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }

    clearSensitiveMemory(encoded, sizeof(encoded));

    if (!result)
    {
        clearSensitiveMemory(record, sizeof(*record));
    }

    return result;
}

BOOL savePasswordRecord(const PasswordRecord *record)
{
    WCHAR directory[MAX_PATH];
    WCHAR filePath[MAX_PATH];
    DWORD attributes;
    HANDLE file = INVALID_HANDLE_VALUE;
    UCHAR encoded[RECORD_SIZE];
    DWORD bytesWritten = 0;
    BOOL result = FALSE;

    if (record == NULL ||
        record->iterations < PASSWORD_MIN_ITERATIONS ||
        record->iterations > PASSWORD_MAX_ITERATIONS)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    ZeroMemory(encoded, sizeof(encoded));

    if (!getPasswordPaths(
            directory,
            ARRAYSIZE(directory),
            filePath,
            ARRAYSIZE(filePath)))
    {
        goto cleanup;
    }

    attributes = GetFileAttributesW(directory);

    if (attributes == INVALID_FILE_ATTRIBUTES)
    {
        if (!CreateDirectoryW(directory, NULL) &&
            GetLastError() != ERROR_ALREADY_EXISTS)
        {
            goto cleanup;
        }
    }
    else if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
             (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        SetLastError(ERROR_INVALID_DATA);
        goto cleanup;
    }

    if (!setSecureDirectoryAcl(directory))
    {
        goto cleanup;
    }

    CopyMemory(encoded, RECORD_MAGIC, RECORD_MAGIC_SIZE);
    storeUint32LE(encoded + RECORD_MAGIC_SIZE, record->iterations);

    CopyMemory(
        encoded + RECORD_MAGIC_SIZE + 4,
        record->salt,
        PASSWORD_SALT_SIZE);

    CopyMemory(
        encoded + RECORD_MAGIC_SIZE + 4 + PASSWORD_SALT_SIZE,
        record->hash,
        PASSWORD_HASH_SIZE);

    file = CreateFileW(
        filePath,
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL |
            FILE_FLAG_OPEN_REPARSE_POINT |
            FILE_FLAG_WRITE_THROUGH,
        NULL);

    if (file == INVALID_HANDLE_VALUE)
    {
        goto cleanup;
    }

    if (!WriteFile(file, encoded, sizeof(encoded), &bytesWritten, NULL) ||
        bytesWritten != sizeof(encoded))
    {
        goto cleanup;
    }

    if (!FlushFileBuffers(file))
    {
        goto cleanup;
    }

    result = TRUE;

cleanup:
    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }

    clearSensitiveMemory(encoded, sizeof(encoded));
    return result;
}
