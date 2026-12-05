// ===== file_1.c =====

#define _CRT_SECURE_NO_WARNINGS

#include <windows.h>
#include <bcrypt.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "Bcrypt.lib")

/*
 * Expected encrypted.txt format:
 *
 * Offset  Size  Description
 * ------  ----  ------------------------------------------
 *   0       8   Magic value: "S08GCM01"
 *   8       4   PBKDF2 iteration count, big-endian
 *  12      16   Random PBKDF2 salt
 *  28      12   Unique AES-GCM nonce
 *  40      16   AES-GCM authentication tag
 *  56       N   AES-256-GCM ciphertext
 *
 * Bytes 0 through 39 are supplied to AES-GCM as authenticated
 * additional data. Any change to the magic, iteration count,
 * salt, or nonce therefore causes authentication to fail.
 *
 * The program that creates encrypted.txt must use exactly the
 * same format and parameters.
 */

#define MAGIC_SIZE              8U
#define ITERATION_SIZE          4U
#define SALT_SIZE              16U
#define NONCE_SIZE             12U
#define TAG_SIZE               16U
#define AES_KEY_SIZE           32U

#define ITERATION_OFFSET        MAGIC_SIZE
#define SALT_OFFSET            (ITERATION_OFFSET + ITERATION_SIZE)
#define NONCE_OFFSET           (SALT_OFFSET + SALT_SIZE)
#define TAG_OFFSET             (NONCE_OFFSET + NONCE_SIZE)
#define CIPHERTEXT_OFFSET      (TAG_OFFSET + TAG_SIZE)

#define AUTHENTICATED_DATA_SIZE TAG_OFFSET
#define FILE_HEADER_SIZE        CIPHERTEXT_OFFSET

/*
 * The iteration count is stored in the file to permit future changes.
 * Bounds prevent a malicious file from requesting an unreasonable amount
 * of CPU time.
 */
#define MIN_PBKDF2_ITERATIONS   100000U
#define MAX_PBKDF2_ITERATIONS  5000000U

#define MAX_PASSWORD_SIZE       255U
#define MAX_ENCRYPTED_FILE_SIZE (64U * 1024U * 1024U)

static const unsigned char EXPECTED_MAGIC[MAGIC_SIZE] =
{
    'S', '0', '8', 'G', 'C', 'M', '0', '1'
};

static int nt_success(NTSTATUS status)
{
    return status >= 0;
}

static uint32_t read_u32_be(const unsigned char input[4])
{
    return ((uint32_t)input[0] << 24) |
           ((uint32_t)input[1] << 16) |
           ((uint32_t)input[2] << 8)  |
           ((uint32_t)input[3]);
}

/*
 * Reads a password without echo when standard input is a Windows console.
 * If input is redirected, console echo is not applicable and fgets() is
 * used normally.
 */
static int read_password(
    char *password,
    size_t passwordCapacity,
    size_t *passwordLength)
{
    HANDLE inputHandle;
    DWORD originalConsoleMode = 0;
    DWORD noEchoConsoleMode;
    int isConsole;
    int echoDisabled = 0;
    int result = 0;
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
    isConsole =
        inputHandle != NULL &&
        inputHandle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(inputHandle, &originalConsoleMode);

    fputs("Enter the password: ", stdout);
    fflush(stdout);

    if (isConsole)
    {
        noEchoConsoleMode = originalConsoleMode & ~ENABLE_ECHO_INPUT;

        /*
         * Fail closed rather than reading an echoed password if the
         * console mode cannot be changed.
         */
        if (!SetConsoleMode(inputHandle, noEchoConsoleMode))
        {
            fputc('\n', stdout);
            fputs("Unable to disable password echo.\n", stderr);
            return 0;
        }

        echoDisabled = 1;
    }

    if (fgets(password, (int)passwordCapacity, stdin) == NULL)
    {
        fputs("Unable to read the password.\n", stderr);
        goto cleanup;
    }

    /*
     * If no newline was read and stdin has not reached EOF, the input did
     * not fit in the buffer. Reject it instead of silently truncating it.
     */
    newline = strchr(password, '\n');
    if (newline == NULL && !feof(stdin))
    {
        int character;

        do
        {
            character = fgetc(stdin);
        }
        while (character != '\n' && character != EOF);

        fputs("Password is too long.\n", stderr);
        goto cleanup;
    }

    /*
     * Remove only actual line-ending characters. Do not blindly remove
     * the final password character.
     */
    length = strlen(password);

    while (length > 0 &&
           (password[length - 1] == '\n' ||
            password[length - 1] == '\r'))
    {
        password[--length] = '\0';
    }

    if (length == 0)
    {
        fputs("An empty password is not permitted.\n", stderr);
        goto cleanup;
    }

    *passwordLength = length;
    result = 1;

cleanup:
    if (echoDisabled)
    {
        if (!SetConsoleMode(inputHandle, originalConsoleMode))
        {
            fputs("Warning: unable to restore console mode.\n", stderr);
        }

        fputc('\n', stdout);
    }

    if (!result)
    {
        SecureZeroMemory(password, passwordCapacity);
        *passwordLength = 0;
    }

    return result;
}

static int load_encrypted_file(
    const char *path,
    unsigned char **fileData,
    DWORD *fileDataLength)
{
    FILE *file = NULL;
    __int64 fileSize;
    unsigned char *buffer = NULL;
    int result = 0;

    if (path == NULL || fileData == NULL || fileDataLength == NULL)
    {
        return 0;
    }

    *fileData = NULL;
    *fileDataLength = 0;

    file = fopen(path, "rb");
    if (file == NULL)
    {
        fputs("Unable to open encrypted.txt.\n", stderr);
        goto cleanup;
    }

    if (_fseeki64(file, 0, SEEK_END) != 0)
    {
        fputs("Unable to determine the encrypted file size.\n", stderr);
        goto cleanup;
    }

    fileSize = _ftelli64(file);
    if (fileSize < 0)
    {
        fputs("Unable to determine the encrypted file size.\n", stderr);
        goto cleanup;
    }

    if (fileSize < (__int64)FILE_HEADER_SIZE)
    {
        fputs("The encrypted file is too short.\n", stderr);
        goto cleanup;
    }

    /*
     * BCrypt uses ULONG/DWORD lengths. The smaller application-level
     * limit also prevents excessive memory allocation.
     */
    if (fileSize > (__int64)MAX_ENCRYPTED_FILE_SIZE)
    {
        fputs("The encrypted file is too large.\n", stderr);
        goto cleanup;
    }

    if (_fseeki64(file, 0, SEEK_SET) != 0)
    {
        fputs("Unable to seek in the encrypted file.\n", stderr);
        goto cleanup;
    }

    buffer = (unsigned char *)malloc((size_t)fileSize);
    if (buffer == NULL)
    {
        fputs("Unable to allocate memory for the encrypted file.\n", stderr);
        goto cleanup;
    }

    if (fread(buffer, 1, (size_t)fileSize, file) != (size_t)fileSize)
    {
        fputs("Unable to read the complete encrypted file.\n", stderr);
        goto cleanup;
    }

    *fileData = buffer;
    *fileDataLength = (DWORD)fileSize;
    buffer = NULL;
    result = 1;

cleanup:
    if (buffer != NULL)
    {
        free(buffer);
    }

    if (file != NULL)
    {
        fclose(file);
    }

    return result;
}

static int decrypt_and_print(
    const unsigned char *fileData,
    DWORD fileDataLength,
    const char *password,
    size_t passwordLength)
{
    BCRYPT_ALG_HANDLE kdfProvider = NULL;
    BCRYPT_ALG_HANDLE aesProvider = NULL;
    BCRYPT_KEY_HANDLE aesKey = NULL;

    unsigned char derivedKey[AES_KEY_SIZE] = { 0 };
    unsigned char *keyObject = NULL;
    unsigned char *plaintext = NULL;

    DWORD keyObjectLength = 0;
    DWORD propertyLength = 0;
    DWORD plaintextLength = 0;
    DWORD ciphertextLength;
    uint32_t iterationCount;

    const unsigned char *salt;
    const unsigned char *nonce;
    const unsigned char *tag;
    const unsigned char *ciphertext;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    NTSTATUS status;
    int result = 0;

    if (fileData == NULL ||
        password == NULL ||
        fileDataLength < FILE_HEADER_SIZE ||
        passwordLength > MAX_PASSWORD_SIZE)
    {
        fputs("Invalid decryption input.\n", stderr);
        return 0;
    }

    if (memcmp(fileData, EXPECTED_MAGIC, MAGIC_SIZE) != 0)
    {
        fputs("Unsupported or invalid encrypted file format.\n", stderr);
        return 0;
    }

    iterationCount = read_u32_be(fileData + ITERATION_OFFSET);

    if (iterationCount < MIN_PBKDF2_ITERATIONS ||
        iterationCount > MAX_PBKDF2_ITERATIONS)
    {
        fputs("The PBKDF2 iteration count is outside the permitted range.\n",
              stderr);
        return 0;
    }

    salt = fileData + SALT_OFFSET;
    nonce = fileData + NONCE_OFFSET;
    tag = fileData + TAG_OFFSET;
    ciphertext = fileData + CIPHERTEXT_OFFSET;
    ciphertextLength = fileDataLength - FILE_HEADER_SIZE;

    /*
     * Open SHA-256 as an HMAC provider for PBKDF2.
     * This creates no persistent key container.
     */
    status = BCryptOpenAlgorithmProvider(
        &kdfProvider,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!nt_success(status))
    {
        fputs("Unable to initialize the password KDF.\n", stderr);
        goto cleanup;
    }

    status = BCryptDeriveKeyPBKDF2(
        kdfProvider,
        (PUCHAR)password,
        (ULONG)passwordLength,
        (PUCHAR)salt,
        SALT_SIZE,
        (ULONGLONG)iterationCount,
        derivedKey,
        AES_KEY_SIZE,
        0);

    if (!nt_success(status))
    {
        fputs("Unable to derive the decryption key.\n", stderr);
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &aesProvider,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!nt_success(status))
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

    if (!nt_success(status))
    {
        fputs("Unable to enable AES-GCM.\n", stderr);
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesProvider,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!nt_success(status) ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        fputs("Unable to obtain the AES key-object size.\n", stderr);
        goto cleanup;
    }

    keyObject = (unsigned char *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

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
        AES_KEY_SIZE,
        0);

    if (!nt_success(status))
    {
        fputs("Unable to create the AES key.\n", stderr);
        goto cleanup;
    }

    /*
     * Allocate one byte even for an authenticated empty plaintext,
     * because some APIs do not accept a NULL output pointer.
     */
    plaintext = (unsigned char *)malloc(
        ciphertextLength == 0 ? 1U : (size_t)ciphertextLength);

    if (plaintext == NULL)
    {
        fputs("Unable to allocate the plaintext buffer.\n", stderr);
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = (PUCHAR)nonce;
    authInfo.cbNonce = NONCE_SIZE;

    authInfo.pbAuthData = (PUCHAR)fileData;
    authInfo.cbAuthData = AUTHENTICATED_DATA_SIZE;

    authInfo.pbTag = (PUCHAR)tag;
    authInfo.cbTag = TAG_SIZE;

    /*
     * AES-GCM authenticates the ciphertext and all metadata supplied as
     * additional authenticated data. A wrong password and a modified file
     * deliberately produce the same generic error.
     */
    status = BCryptDecrypt(
        aesKey,
        (PUCHAR)ciphertext,
        ciphertextLength,
        &authInfo,
        NULL,
        0,
        plaintext,
        ciphertextLength,
        &plaintextLength,
        0);

    if (!nt_success(status))
    {
        fputs(
            "Decryption or authentication failed. "
            "The password may be wrong or the file may have been modified.\n",
            stderr);
        goto cleanup;
    }

    if (plaintextLength > ciphertextLength)
    {
        fputs("The cryptographic provider returned an invalid length.\n",
              stderr);
        goto cleanup;
    }

    /*
     * Write the exact plaintext length rather than treating decrypted data
     * as a NUL-terminated string. This safely handles embedded NUL bytes.
     */
    if (plaintextLength != 0 &&
        fwrite(plaintext, 1, plaintextLength, stdout) != plaintextLength)
    {
        fputs("Unable to write the decrypted output.\n", stderr);
        goto cleanup;
    }

    fputc('\n', stdout);
    result = 1;

cleanup:
    if (aesKey != NULL)
    {
        BCryptDestroyKey(aesKey);
    }

    if (plaintext != NULL)
    {
        SecureZeroMemory(
            plaintext,
            ciphertextLength == 0 ? 1U : (size_t)ciphertextLength);
        free(plaintext);
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
    }

    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    if (aesProvider != NULL)
    {
        BCryptCloseAlgorithmProvider(aesProvider, 0);
    }

    if (kdfProvider != NULL)
    {
        BCryptCloseAlgorithmProvider(kdfProvider, 0);
    }

    return result;
}

void S08_entry(void)
{
    char password[MAX_PASSWORD_SIZE + 1] = { 0 };
    size_t passwordLength = 0;

    unsigned char *fileData = NULL;
    DWORD fileDataLength = 0;

    if (!read_password(
            password,
            sizeof(password),
            &passwordLength))
    {
        goto cleanup;
    }

    if (!load_encrypted_file(
            "encrypted.txt",
            &fileData,
            &fileDataLength))
    {
        goto cleanup;
    }

    (void)decrypt_and_print(
        fileData,
        fileDataLength,
        password,
        passwordLength);

cleanup:
    /*
     * Password and decrypted plaintext are explicitly erased. Ciphertext,
     * salt, nonce, and authentication tag are not secret, but the complete
     * input allocation is still cleared as a defense-in-depth measure.
     */
    SecureZeroMemory(password, sizeof(password));

    if (fileData != NULL)
    {
        SecureZeroMemory(fileData, fileDataLength);
        free(fileData);
    }
}
