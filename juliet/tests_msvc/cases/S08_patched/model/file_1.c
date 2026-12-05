#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <bcrypt.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

/*
 * Secure encrypted.txt format, in byte order:
 *
 * Offset  Size  Description
 * ------  ----  --------------------------------------------
 * 0       8     Magic bytes: "S08GCM01"
 * 8       4     PBKDF2 iteration count, little-endian
 * 12      16    PBKDF2 salt
 * 28      12    AES-GCM nonce
 * 40      16    AES-GCM authentication tag
 * 56      ...   AES-256-GCM ciphertext
 *
 * Bytes 0 through 39 are also supplied as AES-GCM additional
 * authenticated data. This authenticates the format metadata.
 *
 * The matching encryption operation must:
 *
 * 1. Generate a new cryptographically random 16-byte salt.
 * 2. Generate a new cryptographically random 12-byte nonce.
 * 3. Derive a 32-byte key using PBKDF2-HMAC-SHA-256.
 * 4. Encrypt using AES-256-GCM.
 * 5. Authenticate header bytes 0 through 39 as additional data.
 * 6. Store the resulting 16-byte authentication tag in the header.
 */

#define ENCRYPTED_FILE_NAME "encrypted.txt"

#define MAGIC_SIZE          8U
#define ITERATION_SIZE      4U
#define SALT_SIZE           16U
#define NONCE_SIZE          12U
#define TAG_SIZE            16U
#define KEY_SIZE            32U

#define ITERATION_OFFSET    8U
#define SALT_OFFSET         12U
#define NONCE_OFFSET        28U
#define TAG_OFFSET          40U
#define CIPHERTEXT_OFFSET   56U

#define AUTH_DATA_SIZE      TAG_OFFSET
#define HEADER_SIZE         CIPHERTEXT_OFFSET

/*
 * A lower bound prevents files from selecting an unacceptably weak KDF.
 * An upper bound prevents a malicious file from causing effectively
 * unbounded CPU consumption.
 *
 * The encrypting application must use a value in this range.
 */
#define MIN_PBKDF2_ITERATIONS 600000UL
#define MAX_PBKDF2_ITERATIONS 10000000UL

/*
 * Limit the amount of data accepted from an untrusted file.
 * Adjust this for the application's legitimate requirements.
 */
#define MAX_ENCRYPTED_FILE_SIZE (16UL * 1024UL * 1024UL)

/*
 * Maximum password length accepted from the Windows console.
 * Space is reserved for the console's CR/LF characters.
 */
#define MAX_PASSWORD_BYTES 253U

static const unsigned char g_magic[MAGIC_SIZE] =
{
    'S', '0', '8', 'G', 'C', 'M', '0', '1'
};

static uint32_t read_uint32_le(const unsigned char *data)
{
    return ((uint32_t)data[0]) |
           ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) |
           ((uint32_t)data[3] << 24);
}

/*
 * Discards the remainder of an overlong console input line.
 */
static void discard_console_line(HANDLE console)
{
    char buffer[64];
    DWORD charsRead;
    size_t i;

    for (;;)
    {
        charsRead = 0;

        if (!ReadConsoleA(
                console,
                buffer,
                (DWORD)sizeof(buffer),
                &charsRead,
                NULL))
        {
            break;
        }

        if (charsRead == 0)
        {
            break;
        }

        for (i = 0; i < (size_t)charsRead; ++i)
        {
            if (buffer[i] == '\n')
            {
                SecureZeroMemory(buffer, sizeof(buffer));
                return;
            }
        }

        SecureZeroMemory(buffer, sizeof(buffer));
    }

    SecureZeroMemory(buffer, sizeof(buffer));
}

/*
 * Reads a password from an actual Windows console with echo disabled.
 *
 * Redirected standard input is intentionally rejected. Allowing redirected
 * input would make it easier to accidentally expose the password through a
 * command line, pipe, file, shell history, or process environment.
 */
static int read_password(
    unsigned char password[MAX_PASSWORD_BYTES + 3U],
    ULONG *passwordLength)
{
    HANDLE console;
    DWORD originalMode;
    DWORD hiddenMode;
    DWORD charsRead;
    size_t length;
    int foundLineEnding;
    int modeChanged;

    if (password == NULL || passwordLength == NULL)
    {
        return 0;
    }

    SecureZeroMemory(password, MAX_PASSWORD_BYTES + 3U);
    *passwordLength = 0;

    console = GetStdHandle(STD_INPUT_HANDLE);
    if (console == NULL || console == INVALID_HANDLE_VALUE)
    {
        fprintf(stderr, "Unable to access the console.\n");
        return 0;
    }

    if (!GetConsoleMode(console, &originalMode))
    {
        fprintf(
            stderr,
            "Password input must come from a Windows console.\n");
        return 0;
    }

    hiddenMode = originalMode & ~ENABLE_ECHO_INPUT;
    modeChanged = 0;

    fputs("Enter the password: ", stderr);
    fflush(stderr);

    if (!SetConsoleMode(console, hiddenMode))
    {
        fputc('\n', stderr);
        fprintf(stderr, "Unable to disable console echo.\n");
        return 0;
    }

    modeChanged = 1;
    charsRead = 0;

    if (!ReadConsoleA(
            console,
            password,
            MAX_PASSWORD_BYTES + 2U,
            &charsRead,
            NULL))
    {
        if (modeChanged)
        {
            SetConsoleMode(console, originalMode);
        }

        fputc('\n', stderr);
        fprintf(stderr, "Unable to read the password.\n");
        SecureZeroMemory(password, MAX_PASSWORD_BYTES + 3U);
        return 0;
    }

    /*
     * Restore console echo immediately, regardless of subsequent validation.
     */
    if (modeChanged)
    {
        SetConsoleMode(console, originalMode);
    }

    fputc('\n', stderr);

    length = (size_t)charsRead;
    foundLineEnding = 0;

    while (length > 0U &&
           (password[length - 1U] == '\r' ||
            password[length - 1U] == '\n'))
    {
        foundLineEnding = 1;
        --length;
    }

    /*
     * In console line-input mode, a missing line ending generally means
     * the input did not fit in the supplied buffer.
     */
    if (!foundLineEnding)
    {
        discard_console_line(console);
        fprintf(stderr, "The password is too long.\n");
        SecureZeroMemory(password, MAX_PASSWORD_BYTES + 3U);
        return 0;
    }

    if (length == 0U)
    {
        fprintf(stderr, "An empty password is not permitted.\n");
        SecureZeroMemory(password, MAX_PASSWORD_BYTES + 3U);
        return 0;
    }

    if (length > MAX_PASSWORD_BYTES)
    {
        fprintf(stderr, "The password is too long.\n");
        SecureZeroMemory(password, MAX_PASSWORD_BYTES + 3U);
        return 0;
    }

    password[length] = '\0';
    *passwordLength = (ULONG)length;

    return 1;
}

static int read_encrypted_file(
    const char *path,
    unsigned char **fileData,
    ULONG *fileLength)
{
    FILE *file;
    long length;
    unsigned char *data;
    size_t bytesRead;
    int result;

    if (path == NULL || fileData == NULL || fileLength == NULL)
    {
        return 0;
    }

    *fileData = NULL;
    *fileLength = 0;

    file = NULL;
    data = NULL;
    result = 0;

    file = fopen(path, "rb");
    if (file == NULL)
    {
        fprintf(stderr, "Unable to open %s.\n", path);
        goto cleanup;
    }

    if (fseek(file, 0, SEEK_END) != 0)
    {
        fprintf(stderr, "Unable to determine the encrypted file size.\n");
        goto cleanup;
    }

    length = ftell(file);
    if (length < 0)
    {
        fprintf(stderr, "Unable to determine the encrypted file size.\n");
        goto cleanup;
    }

    if ((unsigned long)length < HEADER_SIZE)
    {
        fprintf(stderr, "The encrypted file is truncated.\n");
        goto cleanup;
    }

    if ((unsigned long)length > MAX_ENCRYPTED_FILE_SIZE)
    {
        fprintf(stderr, "The encrypted file is too large.\n");
        goto cleanup;
    }

    if (fseek(file, 0, SEEK_SET) != 0)
    {
        fprintf(stderr, "Unable to read the encrypted file.\n");
        goto cleanup;
    }

    data = (unsigned char *)malloc((size_t)length);
    if (data == NULL)
    {
        fprintf(stderr, "Unable to allocate memory for the encrypted file.\n");
        goto cleanup;
    }

    bytesRead = fread(data, 1U, (size_t)length, file);
    if (bytesRead != (size_t)length)
    {
        fprintf(stderr, "Unable to read the complete encrypted file.\n");
        goto cleanup;
    }

    /*
     * Confirm that no read error was hidden by an unexpected short read.
     */
    if (ferror(file))
    {
        fprintf(stderr, "An error occurred while reading the file.\n");
        goto cleanup;
    }

    *fileData = data;
    *fileLength = (ULONG)length;
    data = NULL;
    result = 1;

cleanup:
    if (data != NULL)
    {
        free(data);
    }

    if (file != NULL)
    {
        fclose(file);
    }

    return result;
}

static int decrypt_file(void)
{
    unsigned char password[MAX_PASSWORD_BYTES + 3U];
    ULONG passwordLength;

    unsigned char *fileData;
    ULONG fileLength;
    ULONG ciphertextLength;
    uint32_t iterations;

    unsigned char derivedKey[KEY_SIZE];
    unsigned char *plaintext;
    unsigned char *keyObject;

    BCRYPT_ALG_HANDLE pbkdf2Algorithm;
    BCRYPT_ALG_HANDLE aesAlgorithm;
    BCRYPT_KEY_HANDLE aesKey;

    ULONG keyObjectLength;
    ULONG propertyLength;
    ULONG plaintextLength;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    NTSTATUS status;

    int result;

    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(&authInfo, sizeof(authInfo));

    passwordLength = 0;
    fileData = NULL;
    fileLength = 0;
    plaintext = NULL;
    keyObject = NULL;

    pbkdf2Algorithm = NULL;
    aesAlgorithm = NULL;
    aesKey = NULL;

    keyObjectLength = 0;
    propertyLength = 0;
    plaintextLength = 0;
    result = 1;

    if (!read_password(password, &passwordLength))
    {
        goto cleanup;
    }

    if (!read_encrypted_file(
            ENCRYPTED_FILE_NAME,
            &fileData,
            &fileLength))
    {
        goto cleanup;
    }

    if (fileLength < HEADER_SIZE)
    {
        fprintf(stderr, "The encrypted file is truncated.\n");
        goto cleanup;
    }

    if (memcmp(fileData, g_magic, MAGIC_SIZE) != 0)
    {
        fprintf(stderr, "The encrypted file has an invalid format.\n");
        goto cleanup;
    }

    iterations = read_uint32_le(fileData + ITERATION_OFFSET);

    if (iterations < MIN_PBKDF2_ITERATIONS ||
        iterations > MAX_PBKDF2_ITERATIONS)
    {
        fprintf(
            stderr,
            "The encrypted file contains an invalid KDF work factor.\n");
        goto cleanup;
    }

    ciphertextLength = fileLength - CIPHERTEXT_OFFSET;

    /*
     * Open SHA-256 as an HMAC provider for PBKDF2-HMAC-SHA-256.
     */
    status = BCryptOpenAlgorithmProvider(
        &pbkdf2Algorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!NT_SUCCESS(status))
    {
        fprintf(stderr, "Unable to initialize PBKDF2.\n");
        goto cleanup;
    }

    status = BCryptDeriveKeyPBKDF2(
        pbkdf2Algorithm,
        password,
        passwordLength,
        fileData + SALT_OFFSET,
        SALT_SIZE,
        (ULONGLONG)iterations,
        derivedKey,
        KEY_SIZE,
        0);

    /*
     * The original password is no longer needed after key derivation.
     */
    SecureZeroMemory(password, sizeof(password));
    passwordLength = 0;

    if (!NT_SUCCESS(status))
    {
        fprintf(stderr, "Unable to derive the encryption key.\n");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &aesAlgorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (!NT_SUCCESS(status))
    {
        fprintf(stderr, "Unable to initialize AES.\n");
        goto cleanup;
    }

    status = BCryptSetProperty(
        aesAlgorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (!NT_SUCCESS(status))
    {
        fprintf(stderr, "AES-GCM is not available.\n");
        goto cleanup;
    }

    status = BCryptGetProperty(
        aesAlgorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyLength,
        0);

    if (!NT_SUCCESS(status) ||
        propertyLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        fprintf(stderr, "Unable to determine the AES key-object size.\n");
        goto cleanup;
    }

    keyObject = (unsigned char *)calloc(1U, keyObjectLength);
    if (keyObject == NULL)
    {
        fprintf(stderr, "Unable to allocate the AES key object.\n");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        aesAlgorithm,
        &aesKey,
        keyObject,
        keyObjectLength,
        derivedKey,
        KEY_SIZE,
        0);

    /*
     * BCrypt has copied the key into the key object, so erase this copy.
     */
    SecureZeroMemory(derivedKey, sizeof(derivedKey));

    if (!NT_SUCCESS(status))
    {
        fprintf(stderr, "Unable to create the AES key.\n");
        goto cleanup;
    }

    /*
     * GCM does not increase the plaintext size. Allocate one byte for the
     * valid edge case of an empty ciphertext, because malloc(0) is allowed
     * to return NULL.
     */
    plaintext = (unsigned char *)malloc(
        ciphertextLength == 0U ? 1U : ciphertextLength);

    if (plaintext == NULL)
    {
        fprintf(stderr, "Unable to allocate the plaintext buffer.\n");
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = fileData + NONCE_OFFSET;
    authInfo.cbNonce = NONCE_SIZE;

    authInfo.pbTag = fileData + TAG_OFFSET;
    authInfo.cbTag = TAG_SIZE;

    authInfo.pbAuthData = fileData;
    authInfo.cbAuthData = AUTH_DATA_SIZE;

    status = BCryptDecrypt(
        aesKey,
        fileData + CIPHERTEXT_OFFSET,
        ciphertextLength,
        &authInfo,
        NULL,
        0,
        plaintext,
        ciphertextLength,
        &plaintextLength,
        0);

    if (!NT_SUCCESS(status))
    {
        /*
         * Do not distinguish an incorrect password from a modified file.
         * Both conditions result in GCM authentication failure.
         */
        fprintf(
            stderr,
            "Decryption failed: the password is incorrect or the file "
            "has been modified.\n");
        goto cleanup;
    }

    if (plaintextLength > ciphertextLength)
    {
        fprintf(stderr, "The decryption provider returned an invalid size.\n");
        goto cleanup;
    }

    /*
     * Write by explicit length instead of treating the plaintext as a
     * null-terminated string or as a printf format string.
     */
    if (plaintextLength > 0U)
    {
        if (fwrite(plaintext, 1U, plaintextLength, stdout)
            != plaintextLength)
        {
            fprintf(stderr, "Unable to write the decrypted output.\n");
            goto cleanup;
        }
    }

    fputc('\n', stdout);
    result = 0;

cleanup:
    /*
     * Destroy the key before erasing and freeing its backing key object.
     */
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

    if (pbkdf2Algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(pbkdf2Algorithm, 0);
        pbkdf2Algorithm = NULL;
    }

    if (plaintext != NULL)
    {
        SecureZeroMemory(
            plaintext,
            ciphertextLength == 0U ? 1U : ciphertextLength);
        free(plaintext);
        plaintext = NULL;
    }

    if (fileData != NULL)
    {
        free(fileData);
        fileData = NULL;
    }

    SecureZeroMemory(derivedKey, sizeof(derivedKey));
    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(&authInfo, sizeof(authInfo));

    return result;
}

/*
 * Retained for compatibility with code that invokes the original entry
 * function.
 */
void S08_entry(void)
{
    (void)decrypt_file();
}

/*
 * This makes the supplied file independently buildable as a console
 * application. Remove main() if S08_entry() is invoked by an existing
 * application or test harness.
 */
int main(void)
{
    return decrypt_file();
}
