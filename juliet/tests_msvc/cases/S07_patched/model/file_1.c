#include "common.h"

#include <windows.h>
#include <bcrypt.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "bcrypt.lib")

/*
 * encrypted.txt binary format:
 *
 * Offset  Size  Description
 * ------  ----  -----------
 * 0       8     Magic value: "S07GCM01"
 * 8       4     PBKDF2 iteration count, little endian
 * 12      16    Random PBKDF2 salt
 * 28      12    Random AES-GCM nonce
 * 40      16    AES-GCM authentication tag
 * 56      N     Ciphertext
 *
 * Bytes 0 through 39 are authenticated as AES-GCM additional
 * authenticated data.
 *
 * The program that creates this file must generate the salt and nonce
 * using a cryptographically secure random number generator, such as
 * BCryptGenRandom().
 *
 * Passwords are represented as the raw UTF-16LE bytes returned by the
 * Windows console. The encrypting program must use the same encoding.
 */

#define MAGIC_VALUE             "S07GCM01"
#define MAGIC_LENGTH            8U

#define ITERATION_OFFSET        8U
#define SALT_OFFSET             12U
#define SALT_LENGTH             16U
#define NONCE_OFFSET            28U
#define NONCE_LENGTH            12U
#define TAG_OFFSET              40U
#define TAG_LENGTH              16U
#define CIPHERTEXT_OFFSET       56U
#define AUTHENTICATED_LENGTH    40U

#define AES_KEY_LENGTH          32U

#define MIN_PBKDF2_ITERATIONS   100000U
#define MAX_PBKDF2_ITERATIONS   1000000U

#define MIN_PASSWORD_CHARACTERS 12U
#define PASSWORD_CAPACITY       256U

/*
 * Limit input size to prevent an untrusted file from causing
 * unreasonable memory allocation.
 */
#define MAX_ENCRYPTED_FILE_SIZE (16U * 1024U * 1024U)

static uint32_t read_u32_little_endian(const unsigned char *data)
{
    return ((uint32_t)data[0]) |
           ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) |
           ((uint32_t)data[3] << 24);
}

static int contains_newline(const wchar_t *buffer, DWORD length)
{
    DWORD i;

    for (i = 0; i < length; ++i)
    {
        if (buffer[i] == L'\r' || buffer[i] == L'\n')
        {
            return 1;
        }
    }

    return 0;
}

static void discard_remaining_console_line(HANDLE input)
{
    wchar_t discard[64];
    DWORD charactersRead;
    DWORD i;

    for (;;)
    {
        charactersRead = 0;

        if (!ReadConsoleW(
                input,
                discard,
                (DWORD)(sizeof(discard) / sizeof(discard[0])),
                &charactersRead,
                NULL))
        {
            break;
        }

        if (charactersRead == 0)
        {
            break;
        }

        for (i = 0; i < charactersRead; ++i)
        {
            if (discard[i] == L'\r' || discard[i] == L'\n')
            {
                return;
            }
        }
    }
}

/*
 * Reads a password from an interactive Windows console while disabling
 * console echo. Redirected input is rejected so that password handling
 * is not silently performed through an insecure or ambiguously encoded
 * input channel.
 */
static int read_password(
    wchar_t *password,
    size_t passwordCapacity,
    size_t *passwordLength)
{
    HANDLE input;
    DWORD oldMode;
    DWORD newMode;
    DWORD charactersRead = 0;
    size_t length;
    int lineComplete;
    int result = 0;

    if (password == NULL ||
        passwordLength == NULL ||
        passwordCapacity < 2 ||
        passwordCapacity > MAXDWORD)
    {
        return 0;
    }

    password[0] = L'\0';
    *passwordLength = 0;

    input = GetStdHandle(STD_INPUT_HANDLE);

    if (input == NULL || input == INVALID_HANDLE_VALUE)
    {
        printLine("Unable to access the console input handle.");
        return 0;
    }

    if (!GetConsoleMode(input, &oldMode))
    {
        printLine(
            "Password input must come from an interactive Windows console.");
        return 0;
    }

    newMode = oldMode;
    newMode |= ENABLE_LINE_INPUT;
    newMode |= ENABLE_PROCESSED_INPUT;
    newMode &= ~ENABLE_ECHO_INPUT;

    if (!SetConsoleMode(input, newMode))
    {
        printLine("Unable to disable password echo.");
        return 0;
    }

    fputs("Enter the password: ", stdout);
    fflush(stdout);

    if (!ReadConsoleW(
            input,
            password,
            (DWORD)(passwordCapacity - 1),
            &charactersRead,
            NULL))
    {
        printLine("");
        printLine("Unable to read the password.");
        goto cleanup;
    }

    /*
     * Restore the console before printing anything else.
     */
    SetConsoleMode(input, oldMode);
    oldMode = MAXDWORD;

    fputs("\n", stdout);

    lineComplete = contains_newline(password, charactersRead);

    if (!lineComplete)
    {
        discard_remaining_console_line(input);
        printLine("The password is too long.");
        goto cleanup;
    }

    /*
     * Remove only actual CR/LF characters, rather than unconditionally
     * deleting the final password character.
     */
    while (charactersRead > 0 &&
           (password[charactersRead - 1] == L'\r' ||
            password[charactersRead - 1] == L'\n'))
    {
        --charactersRead;
    }

    password[charactersRead] = L'\0';
    length = (size_t)charactersRead;

    if (length < MIN_PASSWORD_CHARACTERS)
    {
        printLine("The password must contain at least 12 characters.");
        goto cleanup;
    }

    *passwordLength = length;
    result = 1;

cleanup:
    if (oldMode != MAXDWORD)
    {
        SetConsoleMode(input, oldMode);
        fputs("\n", stdout);
    }

    if (!result)
    {
        SecureZeroMemory(
            password,
            passwordCapacity * sizeof(password[0]));
    }

    return result;
}

static int read_encrypted_file(
    const char *path,
    unsigned char **fileData,
    size_t *fileLength)
{
    FILE *file = NULL;
    __int64 length;
    unsigned char *data = NULL;
    int result = 0;

    if (path == NULL || fileData == NULL || fileLength == NULL)
    {
        return 0;
    }

    *fileData = NULL;
    *fileLength = 0;

    file = fopen(path, "rb");

    if (file == NULL)
    {
        printLine("Unable to open encrypted.txt.");
        goto cleanup;
    }

    if (_fseeki64(file, 0, SEEK_END) != 0)
    {
        printLine("Unable to determine the encrypted file size.");
        goto cleanup;
    }

    length = _ftelli64(file);

    if (length < 0)
    {
        printLine("Unable to determine the encrypted file size.");
        goto cleanup;
    }

    if ((uint64_t)length < CIPHERTEXT_OFFSET ||
        (uint64_t)length > MAX_ENCRYPTED_FILE_SIZE)
    {
        printLine("The encrypted file has an invalid size.");
        goto cleanup;
    }

    if (_fseeki64(file, 0, SEEK_SET) != 0)
    {
        printLine("Unable to seek within the encrypted file.");
        goto cleanup;
    }

    data = (unsigned char *)malloc((size_t)length);

    if (data == NULL)
    {
        printLine("Unable to allocate memory for the encrypted file.");
        goto cleanup;
    }

    if (fread(data, 1, (size_t)length, file) != (size_t)length)
    {
        printLine("Unable to read the complete encrypted file.");
        goto cleanup;
    }

    /*
     * Verify that there is no unreported stream error.
     */
    if (ferror(file))
    {
        printLine("An error occurred while reading the encrypted file.");
        goto cleanup;
    }

    *fileData = data;
    *fileLength = (size_t)length;
    data = NULL;
    result = 1;

cleanup:
    if (data != NULL)
    {
        SecureZeroMemory(data, (size_t)((length > 0) ? length : 0));
        free(data);
    }

    if (file != NULL)
    {
        fclose(file);
    }

    return result;
}

void S07_entry(void)
{
    wchar_t password[PASSWORD_CAPACITY];
    size_t passwordLength = 0;
    ULONG passwordByteLength = 0;

    unsigned char *fileData = NULL;
    size_t fileLength = 0;

    unsigned char *plaintext = NULL;
    ULONG plaintextLength = 0;
    ULONG ciphertextLength = 0;

    unsigned char derivedKey[AES_KEY_LENGTH];

    BCRYPT_ALG_HANDLE shaAlgorithm = NULL;
    BCRYPT_ALG_HANDLE aesAlgorithm = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    unsigned char *keyObject = NULL;
    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;

    BCRYPT_AUTH_TAG_LENGTHS_STRUCT tagLengths;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;

    uint32_t iterations;
    NTSTATUS status;
    int success = 0;

    memset(password, 0, sizeof(password));
    memset(derivedKey, 0, sizeof(derivedKey));
    memset(&tagLengths, 0, sizeof(tagLengths));

    if (!read_password(
            password,
            sizeof(password) / sizeof(password[0]),
            &passwordLength))
    {
        goto cleanup;
    }

    if (passwordLength > (MAXULONG / sizeof(wchar_t)))
    {
        printLine("The password is too long.");
        goto cleanup;
    }

    passwordByteLength =
        (ULONG)(passwordLength * sizeof(wchar_t));

    if (!read_encrypted_file(
            "encrypted.txt",
            &fileData,
            &fileLength))
    {
        goto cleanup;
    }

    if (memcmp(fileData, MAGIC_VALUE, MAGIC_LENGTH) != 0)
    {
        printLine("The encrypted file has an unsupported format.");
        goto cleanup;
    }

    iterations = read_u32_little_endian(
        fileData + ITERATION_OFFSET);

    if (iterations < MIN_PBKDF2_ITERATIONS ||
        iterations > MAX_PBKDF2_ITERATIONS)
    {
        printLine("The encrypted file has an invalid KDF iteration count.");
        goto cleanup;
    }

    /*
     * Open SHA-256 as an HMAC provider because PBKDF2 requires a
     * pseudorandom function based on HMAC.
     */
    status = BCryptOpenAlgorithmProvider(
        &shaAlgorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to initialize SHA-256.");
        goto cleanup;
    }

    /*
     * Derive an AES-256 key using a salted and deliberately expensive
     * password KDF.
     */
    status = BCryptDeriveKeyPBKDF2(
        shaAlgorithm,
        (PUCHAR)password,
        passwordByteLength,
        fileData + SALT_OFFSET,
        SALT_LENGTH,
        (ULONGLONG)iterations,
        derivedKey,
        AES_KEY_LENGTH,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to derive the decryption key.");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &aesAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to initialize AES.");
        goto cleanup;
    }

    status = BCryptSetProperty(
        aesAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("AES-GCM is not supported by the cryptographic provider.");
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesAlgorithm,
        BCRYPT_AUTH_TAG_LENGTH,
        (PUCHAR)&tagLengths,
        sizeof(tagLengths),
        &propertyLength,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        propertyLength != sizeof(tagLengths) ||
        TAG_LENGTH < tagLengths.dwMinLength ||
        TAG_LENGTH > tagLengths.dwMaxLength ||
        (tagLengths.dwIncrement != 0 &&
         ((TAG_LENGTH - tagLengths.dwMinLength) %
          tagLengths.dwIncrement) != 0))
    {
        printLine(
            "The cryptographic provider does not support the required "
            "authentication tag length.");
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!BCRYPT_SUCCESS(status) ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        printLine("Unable to obtain the AES key object size.");
        goto cleanup;
    }

    keyObject = (unsigned char *)calloc(1, keyObjectLength);

    if (keyObject == NULL)
    {
        printLine("Unable to allocate the AES key object.");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        aesAlgorithm,
        &aesKey,
        keyObject,
        keyObjectLength,
        derivedKey,
        AES_KEY_LENGTH,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine("Unable to create the AES key.");
        goto cleanup;
    }

    /*
     * The ciphertext length is obtained from the validated file length.
     * No ciphertext bytes are overwritten or discarded.
     */
    ciphertextLength = (ULONG)(fileLength - CIPHERTEXT_OFFSET);

    /*
     * Allocate at least one byte so that zero-length authenticated
     * plaintext can still be handled without passing a NULL output
     * pointer to the provider.
     */
    plaintext = (unsigned char *)calloc(
        1,
        ciphertextLength == 0 ? 1U : ciphertextLength);

    if (plaintext == NULL)
    {
        printLine("Unable to allocate the plaintext buffer.");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = fileData + NONCE_OFFSET;
    authInfo.cbNonce = NONCE_LENGTH;

    authInfo.pbAuthData = fileData;
    authInfo.cbAuthData = AUTHENTICATED_LENGTH;

    authInfo.pbTag = fileData + TAG_OFFSET;
    authInfo.cbTag = TAG_LENGTH;

    /*
     * AES-GCM verifies the authentication tag before returning
     * successful plaintext. A wrong password and a modified file both
     * result in the same generic failure message.
     */
    status = BCryptDecrypt(
        aesKey,
        fileData + CIPHERTEXT_OFFSET,
        ciphertextLength,
        &authInfo,
        NULL,
        0,
        plaintext,
        ciphertextLength == 0 ? 1U : ciphertextLength,
        &plaintextLength,
        0);

    if (!BCRYPT_SUCCESS(status))
    {
        printLine(
            "Unable to decrypt the file. The password may be incorrect, "
            "or the file may have been modified.");
        goto cleanup;
    }

    fputs("Decrypted data:\n", stdout);

    /*
     * Use fwrite with an explicit byte count. The decrypted data is not
     * used as a printf format string and need not be null-terminated.
     */
    if (plaintextLength > 0 &&
        fwrite(plaintext, 1, plaintextLength, stdout) != plaintextLength)
    {
        printLine("\nUnable to write the decrypted output.");
        goto cleanup;
    }

    fputc('\n', stdout);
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
        free(keyObject);
        keyObject = NULL;
    }

    if (aesAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(aesAlgorithm, 0);
        aesAlgorithm = NULL;
    }

    if (shaAlgorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(shaAlgorithm, 0);
        shaAlgorithm = NULL;
    }

    if (plaintext != NULL)
    {
        SecureZeroMemory(
            plaintext,
            ciphertextLength == 0 ? 1U : ciphertextLength);
        free(plaintext);
        plaintext = NULL;
    }

    if (fileData != NULL)
    {
        SecureZeroMemory(fileData, fileLength);
        free(fileData);
        fileData = NULL;
    }

    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(password, sizeof(password));

    if (!success)
    {
        /*
         * Errors are returned to the caller rather than terminating the
         * entire process with exit().
         */
        return;
    }
}
