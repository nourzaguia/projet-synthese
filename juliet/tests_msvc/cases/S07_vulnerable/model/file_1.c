#define WIN32_LEAN_AND_MEAN

#include "common.h"

#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "bcrypt.lib")

#define MAGIC_SIZE              8U
#define ITERATION_SIZE          4U
#define SALT_SIZE              16U
#define NONCE_SIZE             12U
#define TAG_SIZE               16U
#define KEY_SIZE               32U

#define ITERATION_OFFSET        MAGIC_SIZE
#define SALT_OFFSET             (ITERATION_OFFSET + ITERATION_SIZE)
#define NONCE_OFFSET            (SALT_OFFSET + SALT_SIZE)
#define AAD_SIZE                (NONCE_OFFSET + NONCE_SIZE)
#define MIN_FILE_SIZE           (AAD_SIZE + TAG_SIZE)

/*
 * Reject unreasonably expensive iteration counts supplied by an
 * untrusted file. Files created by the corresponding encryptor should
 * normally use RECOMMENDED_PBKDF2_ITERATIONS.
 */
#define MIN_PBKDF2_ITERATIONS          100000U
#define RECOMMENDED_PBKDF2_ITERATIONS  600000U
#define MAX_PBKDF2_ITERATIONS        10000000U

/* Prevent an attacker-controlled file from causing unbounded allocation. */
#define MAX_CIPHERTEXT_SIZE (64U * 1024U * 1024U)

#define PASSWORD_WCHARS 256U

static const BYTE FILE_MAGIC[MAGIC_SIZE] = {
    'S', '0', '7', 'E', 'N', 'C', '0', '1'
};

static void report_error(const char *message)
{
    if (message != NULL)
    {
        (void)fprintf(stderr, "%s\n", message);
    }
}

static uint32_t read_u32_le(const BYTE *input)
{
    return ((uint32_t)input[0]) |
           ((uint32_t)input[1] << 8) |
           ((uint32_t)input[2] << 16) |
           ((uint32_t)input[3] << 24);
}

/*
 * Builds a path to encrypted.txt in the executable's directory instead
 * of relying on the process's current working directory.
 */
static BOOL get_encrypted_file_path(WCHAR *path, size_t pathCapacity)
{
    DWORD length;
    WCHAR *separator;
    static const WCHAR fileName[] = L"encrypted.txt";
    size_t directoryLength;
    size_t fileNameLength;

    if (path == NULL || pathCapacity == 0 ||
        pathCapacity > (size_t)DWORD_MAX)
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
        separator = wcsrchr(path, L'/');
    }

    if (separator == NULL)
    {
        return FALSE;
    }

    directoryLength = (size_t)(separator - path) + 1U;
    fileNameLength = wcslen(fileName);

    if (directoryLength + fileNameLength + 1U > pathCapacity)
    {
        return FALSE;
    }

    memcpy(
        path + directoryLength,
        fileName,
        (fileNameLength + 1U) * sizeof(WCHAR)
    );

    return TRUE;
}

static BOOL read_entire_encrypted_file(
    const WCHAR *path,
    BYTE **fileData,
    DWORD *fileLength)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION information;
    LARGE_INTEGER size;
    BYTE *buffer = NULL;
    DWORD totalRead = 0;
    BOOL result = FALSE;

    if (path == NULL || fileData == NULL || fileLength == NULL)
    {
        return FALSE;
    }

    *fileData = NULL;
    *fileLength = 0;

    /*
     * FILE_FLAG_OPEN_REPARSE_POINT prevents transparently following a
     * file-level symbolic link or other reparse point.
     */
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
        report_error("Could not open encrypted.txt.");
        goto cleanup;
    }

    if (!GetFileInformationByHandle(file, &information))
    {
        report_error("Could not inspect encrypted.txt.");
        goto cleanup;
    }

    if ((information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        report_error("Refusing to open encrypted.txt through a reparse point.");
        goto cleanup;
    }

    if ((information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
    {
        report_error("encrypted.txt is not a regular file.");
        goto cleanup;
    }

    if (!GetFileSizeEx(file, &size))
    {
        report_error("Could not determine the encrypted file size.");
        goto cleanup;
    }

    if (size.QuadPart < (LONGLONG)MIN_FILE_SIZE ||
        size.QuadPart > (LONGLONG)(AAD_SIZE +
                                   MAX_CIPHERTEXT_SIZE +
                                   TAG_SIZE))
    {
        report_error("The encrypted file has an invalid size.");
        goto cleanup;
    }

    if (size.QuadPart > (LONGLONG)DWORD_MAX ||
        size.QuadPart > (LONGLONG)SIZE_MAX)
    {
        report_error("The encrypted file is too large.");
        goto cleanup;
    }

    buffer = (BYTE *)malloc((size_t)size.QuadPart);
    if (buffer == NULL)
    {
        report_error("Could not allocate memory for the encrypted file.");
        goto cleanup;
    }

    while (totalRead < (DWORD)size.QuadPart)
    {
        DWORD bytesRead = 0;
        DWORD remaining = (DWORD)size.QuadPart - totalRead;

        if (!ReadFile(
                file,
                buffer + totalRead,
                remaining,
                &bytesRead,
                NULL))
        {
            report_error("Could not read encrypted.txt.");
            goto cleanup;
        }

        if (bytesRead == 0)
        {
            report_error("Unexpected end of encrypted.txt.");
            goto cleanup;
        }

        totalRead += bytesRead;
    }

    *fileData = buffer;
    *fileLength = totalRead;
    buffer = NULL;
    result = TRUE;

cleanup:
    if (buffer != NULL)
    {
        SecureZeroMemory(buffer, (size_t)size.QuadPart);
        free(buffer);
    }

    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }

    return result;
}

/*
 * Reads a Unicode password from a real Windows console with echo disabled,
 * and converts it to UTF-8 for deterministic PBKDF2 input.
 *
 * Redirected stdin is rejected so the password is not accidentally read
 * from an insecure or unintended source.
 */
static BOOL read_password(BYTE **password, ULONG *passwordLength)
{
    HANDLE inputHandle;
    DWORD originalMode = 0;
    DWORD noEchoMode;
    WCHAR widePassword[PASSWORD_WCHARS];
    DWORD charactersRead = 0;
    size_t wideLength;
    int utf8Length;
    BYTE *utf8Password = NULL;
    BOOL modeChanged = FALSE;
    BOOL result = FALSE;

    if (password == NULL || passwordLength == NULL)
    {
        return FALSE;
    }

    *password = NULL;
    *passwordLength = 0;

    SecureZeroMemory(widePassword, sizeof(widePassword));

    inputHandle = GetStdHandle(STD_INPUT_HANDLE);
    if (inputHandle == NULL || inputHandle == INVALID_HANDLE_VALUE)
    {
        report_error("Standard input is unavailable.");
        goto cleanup;
    }

    if (!GetConsoleMode(inputHandle, &originalMode))
    {
        report_error("A console is required for secure password input.");
        goto cleanup;
    }

    noEchoMode = originalMode & ~ENABLE_ECHO_INPUT;

    if (!SetConsoleMode(inputHandle, noEchoMode))
    {
        report_error("Could not disable password echo.");
        goto cleanup;
    }

    modeChanged = TRUE;

    (void)fprintf(stderr, "Enter the password: ");
    (void)fflush(stderr);

    if (!ReadConsoleW(
            inputHandle,
            widePassword,
            PASSWORD_WCHARS - 1U,
            &charactersRead,
            NULL))
    {
        report_error("Could not read the password.");
        goto cleanup;
    }

    (void)fprintf(stderr, "\n");

    widePassword[charactersRead] = L'\0';
    wideLength = (size_t)charactersRead;

    while (wideLength > 0 &&
           (widePassword[wideLength - 1U] == L'\r' ||
            widePassword[wideLength - 1U] == L'\n'))
    {
        --wideLength;
        widePassword[wideLength] = L'\0';
    }

    /*
     * If the buffer filled without a newline, reject rather than silently
     * truncating the password.
     */
    if (charactersRead == PASSWORD_WCHARS - 1U &&
        charactersRead > 0 &&
        widePassword[charactersRead - 1U] != L'\n' &&
        widePassword[charactersRead - 1U] != L'\r')
    {
        report_error("The password is too long.");
        goto cleanup;
    }

    if (wideLength == 0)
    {
        report_error("The password may not be empty.");
        goto cleanup;
    }

    if (wideLength > (size_t)INT_MAX)
    {
        report_error("The password is too long.");
        goto cleanup;
    }

    utf8Length = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        widePassword,
        (int)wideLength,
        NULL,
        0,
        NULL,
        NULL
    );

    if (utf8Length <= 0)
    {
        report_error("Could not encode the password.");
        goto cleanup;
    }

    utf8Password = (BYTE *)malloc((size_t)utf8Length);
    if (utf8Password == NULL)
    {
        report_error("Could not allocate memory for the password.");
        goto cleanup;
    }

    if (WideCharToMultiByte(
            CP_UTF8,
            WC_ERR_INVALID_CHARS,
            widePassword,
            (int)wideLength,
            (char *)utf8Password,
            utf8Length,
            NULL,
            NULL) != utf8Length)
    {
        report_error("Could not encode the password.");
        goto cleanup;
    }

    *password = utf8Password;
    *passwordLength = (ULONG)utf8Length;
    utf8Password = NULL;
    result = TRUE;

cleanup:
    if (modeChanged)
    {
        (void)SetConsoleMode(inputHandle, originalMode);
    }

    SecureZeroMemory(widePassword, sizeof(widePassword));

    if (utf8Password != NULL)
    {
        SecureZeroMemory(utf8Password, (size_t)utf8Length);
        free(utf8Password);
    }

    return result;
}

static BOOL write_plaintext_to_console(
    const BYTE *plaintext,
    DWORD plaintextLength)
{
    HANDLE outputHandle;
    DWORD consoleMode;
    DWORD totalWritten = 0;

    if (plaintext == NULL && plaintextLength != 0)
    {
        return FALSE;
    }

    outputHandle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (outputHandle == NULL || outputHandle == INVALID_HANDLE_VALUE)
    {
        report_error("Standard output is unavailable.");
        return FALSE;
    }

    /*
     * Refuse redirected output to reduce accidental disclosure into logs,
     * files, or pipelines. Remove this policy if redirected plaintext
     * output is an explicit requirement.
     */
    if (!GetConsoleMode(outputHandle, &consoleMode))
    {
        report_error("Refusing to write plaintext to redirected output.");
        return FALSE;
    }

    while (totalWritten < plaintextLength)
    {
        DWORD bytesWritten = 0;

        if (!WriteFile(
                outputHandle,
                plaintext + totalWritten,
                plaintextLength - totalWritten,
                &bytesWritten,
                NULL))
        {
            report_error("Could not write the decrypted data.");
            return FALSE;
        }

        if (bytesWritten == 0)
        {
            report_error("Could not complete plaintext output.");
            return FALSE;
        }

        totalWritten += bytesWritten;
    }

    return TRUE;
}

void S07_entry(void)
{
    WCHAR encryptedPath[32768];

    BYTE *fileData = NULL;
    DWORD fileLength = 0;

    BYTE *password = NULL;
    ULONG passwordLength = 0;

    BYTE keyBytes[KEY_SIZE];

    BYTE *keyObject = NULL;
    DWORD keyObjectLength = 0;

    BYTE *plaintext = NULL;
    DWORD plaintextLength = 0;
    DWORD ciphertextLength = 0;

    uint32_t iterations;

    BCRYPT_ALG_HANDLE sha256Provider = NULL;
    BCRYPT_ALG_HANDLE aesProvider = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    DWORD resultLength = 0;
    NTSTATUS status;
    BOOL decryptionSucceeded = FALSE;

    SecureZeroMemory(encryptedPath, sizeof(encryptedPath));
    SecureZeroMemory(keyBytes, sizeof(keyBytes));
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    if (!get_encrypted_file_path(
            encryptedPath,
            sizeof(encryptedPath) / sizeof(encryptedPath[0])))
    {
        report_error("Could not construct the encrypted file path.");
        goto cleanup;
    }

    if (!read_entire_encrypted_file(
            encryptedPath,
            &fileData,
            &fileLength))
    {
        goto cleanup;
    }

    if (memcmp(fileData, FILE_MAGIC, MAGIC_SIZE) != 0)
    {
        report_error("The encrypted file has an unsupported format.");
        goto cleanup;
    }

    iterations = read_u32_le(fileData + ITERATION_OFFSET);

    if (iterations < MIN_PBKDF2_ITERATIONS ||
        iterations > MAX_PBKDF2_ITERATIONS)
    {
        report_error("The PBKDF2 iteration count is outside the allowed range.");
        goto cleanup;
    }

    ciphertextLength = fileLength - AAD_SIZE - TAG_SIZE;

    if (ciphertextLength > MAX_CIPHERTEXT_SIZE)
    {
        report_error("The ciphertext is too large.");
        goto cleanup;
    }

    if (!read_password(&password, &passwordLength))
    {
        goto cleanup;
    }

    /*
     * Open SHA-256 as an HMAC provider for PBKDF2-HMAC-SHA-256.
     */
    status = BCryptOpenAlgorithmProvider(
        &sha256Provider,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG
    );

    if (status < 0)
    {
        report_error("Could not initialize SHA-256.");
        goto cleanup;
    }

    status = BCryptDeriveKeyPBKDF2(
        sha256Provider,
        password,
        passwordLength,
        fileData + SALT_OFFSET,
        SALT_SIZE,
        (ULONGLONG)iterations,
        keyBytes,
        KEY_SIZE,
        0
    );

    if (status < 0)
    {
        report_error("Could not derive the decryption key.");
        goto cleanup;
    }

    /*
     * The password is no longer needed after key derivation.
     */
    SecureZeroMemory(password, passwordLength);
    free(password);
    password = NULL;
    passwordLength = 0;

    status = BCryptOpenAlgorithmProvider(
        &aesProvider,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0
    );

    if (status < 0)
    {
        report_error("Could not initialize AES.");
        goto cleanup;
    }

    status = BCryptSetProperty(
        aesProvider,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0
    );

    if (status < 0)
    {
        report_error("AES-GCM is unavailable.");
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesProvider,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        sizeof(keyObjectLength),
        &resultLength,
        0
    );

    if (status < 0 ||
        resultLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        report_error("Could not determine the AES key-object size.");
        goto cleanup;
    }

    keyObject = (BYTE *)calloc(1, keyObjectLength);
    if (keyObject == NULL)
    {
        report_error("Could not allocate the AES key object.");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        aesProvider,
        &aesKey,
        keyObject,
        keyObjectLength,
        keyBytes,
        KEY_SIZE,
        0
    );

    /*
     * BCryptGenerateSymmetricKey has copied/imported the key, so the
     * standalone key buffer can now be cleared.
     */
    SecureZeroMemory(keyBytes, sizeof(keyBytes));

    if (status < 0)
    {
        report_error("Could not create the AES key.");
        goto cleanup;
    }

    /*
     * Allocate at least one byte because calloc(0, ...) has
     * implementation-dependent behavior.
     */
    plaintext = (BYTE *)calloc(
        1,
        ciphertextLength == 0 ? 1U : (size_t)ciphertextLength
    );

    if (plaintext == NULL)
    {
        report_error("Could not allocate the plaintext buffer.");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = fileData + NONCE_OFFSET;
    authInfo.cbNonce = NONCE_SIZE;

    /* Authenticate the magic, iteration count, salt, and nonce. */
    authInfo.pbAuthData = fileData;
    authInfo.cbAuthData = AAD_SIZE;

    authInfo.pbTag = fileData + fileLength - TAG_SIZE;
    authInfo.cbTag = TAG_SIZE;

    status = BCryptDecrypt(
        aesKey,
        fileData + AAD_SIZE,
        ciphertextLength,
        &authInfo,
        NULL,
        0,
        plaintext,
        ciphertextLength,
        &plaintextLength,
        0
    );

    if (status < 0)
    {
        /*
         * Do not distinguish an incorrect password from corrupted or
         * malicious ciphertext.
         */
        report_error(
            "Decryption failed: the password is incorrect or the file "
            "has been modified."
        );
        goto cleanup;
    }

    decryptionSucceeded = TRUE;

    if (!write_plaintext_to_console(plaintext, plaintextLength))
    {
        goto cleanup;
    }

cleanup:
    if (plaintext != NULL)
    {
        /*
         * Clear the entire allocation, not only the returned plaintext
         * length, because the provider may have written intermediate data.
         */
        SecureZeroMemory(
            plaintext,
            ciphertextLength == 0 ? 1U : (size_t)ciphertextLength
        );
        free(plaintext);
    }

    if (aesKey != NULL)
    {
        BCryptDestroyKey(aesKey);
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        free(keyObject);
    }

    SecureZeroMemory(keyBytes, sizeof(keyBytes));

    if (aesProvider != NULL)
    {
        BCryptCloseAlgorithmProvider(aesProvider, 0);
    }

    if (sha256Provider != NULL)
    {
        BCryptCloseAlgorithmProvider(sha256Provider, 0);
    }

    if (password != NULL)
    {
        SecureZeroMemory(password, passwordLength);
        free(password);
    }

    if (fileData != NULL)
    {
        SecureZeroMemory(fileData, fileLength);
        free(fileData);
    }

    SecureZeroMemory(encryptedPath, sizeof(encryptedPath));

    /*
     * Avoid a compiler warning if this function is later changed to return
     * status. It also documents that authentication must have succeeded
     * before any plaintext was emitted.
     */
    (void)decryptionSucceeded;
}
