#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>

#pragma comment(lib, "Bcrypt.lib")

#define AES_256_KEY_SIZE 32
#define GCM_NONCE_SIZE   12
#define GCM_TAG_SIZE     16

static void printBytesLine(const BYTE *data, ULONG length)
{
    ULONG i;

    if (data == NULL)
    {
        return;
    }

    for (i = 0; i < length; ++i)
    {
        printf("%02X", (unsigned int)data[i]);
    }

    putchar('\n');
}

static void printStatusError(const char *operation, NTSTATUS status)
{
    fprintf(
        stderr,
        "%s failed: 0x%08lX\n",
        operation,
        (unsigned long)status);
}

static BOOL supportsTagLength(
    const BCRYPT_AUTH_TAG_LENGTHS_STRUCT *tagLengths,
    ULONG requestedLength)
{
    if (tagLengths == NULL)
    {
        return FALSE;
    }

    if (requestedLength < tagLengths->dwMinLength ||
        requestedLength > tagLengths->dwMaxLength)
    {
        return FALSE;
    }

    /*
     * A zero increment means that the provider does not advertise
     * intermediate sizes.
     */
    if (tagLengths->dwIncrement == 0)
    {
        return requestedLength == tagLengths->dwMinLength ||
               requestedLength == tagLengths->dwMaxLength;
    }

    return ((requestedLength - tagLengths->dwMinLength) %
            tagLengths->dwIncrement) == 0;
}

BOOL M10_bUse(const BYTE *cryptoKey, ULONG cryptoKeyLength)
{
    static const BYTE plaintext[] = "String to be encrypted";

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_AUTH_TAG_LENGTHS_STRUCT tagLengths;

    BYTE nonce[GCM_NONCE_SIZE];
    BYTE tag[GCM_TAG_SIZE];
    BYTE ciphertext[sizeof(plaintext) - 1];

    BYTE *keyObject = NULL;
    ULONG keyObjectLength = 0;
    ULONG propertyResultLength = 0;
    ULONG ciphertextLength = 0;

    NTSTATUS status;
    BOOL success = FALSE;

    SecureZeroMemory(&authInfo, sizeof(authInfo));
    SecureZeroMemory(&tagLengths, sizeof(tagLengths));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    if (cryptoKey == NULL || cryptoKeyLength != AES_256_KEY_SIZE)
    {
        fprintf(stderr, "Invalid AES-256 key\n");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(
        &algorithm,
        BCRYPT_AES_ALGORITHM,
        NULL,
        0);

    if (status < 0)
    {
        printStatusError("BCryptOpenAlgorithmProvider", status);
        goto cleanup;
    }

    /*
     * GCM provides both confidentiality and integrity, avoiding
     * unauthenticated CBC encryption.
     */
    status = BCryptSetProperty(
        algorithm,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM),
        0);

    if (status < 0)
    {
        printStatusError("BCryptSetProperty(BCRYPT_CHAINING_MODE)", status);
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithm,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&keyObjectLength,
        (ULONG)sizeof(keyObjectLength),
        &propertyResultLength,
        0);

    if (status < 0)
    {
        printStatusError("BCryptGetProperty(BCRYPT_OBJECT_LENGTH)", status);
        goto cleanup;
    }

    if (propertyResultLength != sizeof(keyObjectLength) ||
        keyObjectLength == 0)
    {
        fprintf(stderr, "Invalid key-object length returned by provider\n");
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithm,
        BCRYPT_AUTH_TAG_LENGTH,
        (PUCHAR)&tagLengths,
        (ULONG)sizeof(tagLengths),
        &propertyResultLength,
        0);

    if (status < 0)
    {
        printStatusError("BCryptGetProperty(BCRYPT_AUTH_TAG_LENGTH)", status);
        goto cleanup;
    }

    if (propertyResultLength != sizeof(tagLengths) ||
        !supportsTagLength(&tagLengths, GCM_TAG_SIZE))
    {
        fprintf(stderr, "The provider does not support a 16-byte GCM tag\n");
        goto cleanup;
    }

    keyObject = (BYTE *)HeapAlloc(
        GetProcessHeap(),
        HEAP_ZERO_MEMORY,
        keyObjectLength);

    if (keyObject == NULL)
    {
        fprintf(stderr, "Unable to allocate the CNG key object\n");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        algorithm,
        &key,
        keyObject,
        keyObjectLength,
        (PUCHAR)cryptoKey,
        cryptoKeyLength,
        0);

    if (status < 0)
    {
        printStatusError("BCryptGenerateSymmetricKey", status);
        goto cleanup;
    }

    /*
     * A new unpredictable nonce must be generated for every encryption
     * performed with a given GCM key. A 96-bit nonce is the recommended
     * size for GCM.
     */
    status = BCryptGenRandom(
        NULL,
        nonce,
        (ULONG)sizeof(nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status < 0)
    {
        printStatusError("BCryptGenRandom", status);
        goto cleanup;
    }

    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

    authInfo.pbNonce = nonce;
    authInfo.cbNonce = (ULONG)sizeof(nonce);

    /*
     * No additional authenticated data is used in this example.
     * Protocol metadata could be supplied through pbAuthData/cbAuthData.
     */
    authInfo.pbAuthData = NULL;
    authInfo.cbAuthData = 0;

    authInfo.pbTag = tag;
    authInfo.cbTag = (ULONG)sizeof(tag);

    status = BCryptEncrypt(
        key,
        (PUCHAR)plaintext,
        (ULONG)(sizeof(plaintext) - 1),
        &authInfo,
        NULL,
        0,
        ciphertext,
        (ULONG)sizeof(ciphertext),
        &ciphertextLength,
        0);

    if (status < 0)
    {
        printStatusError("BCryptEncrypt", status);
        goto cleanup;
    }

    if (ciphertextLength != sizeof(ciphertext))
    {
        fprintf(stderr, "Unexpected GCM ciphertext length\n");
        goto cleanup;
    }

    /*
     * All three values are required for decryption. The nonce and tag
     * are not secret, so they may be stored with the ciphertext.
     */
    printf("Nonce:      ");
    printBytesLine(nonce, (ULONG)sizeof(nonce));

    printf("Ciphertext: ");
    printBytesLine(ciphertext, ciphertextLength);

    printf("GCM tag:    ");
    printBytesLine(tag, (ULONG)sizeof(tag));

    success = TRUE;

cleanup:
    if (key != NULL)
    {
        BCryptDestroyKey(key);
        key = NULL;
    }

    if (keyObject != NULL)
    {
        SecureZeroMemory(keyObject, keyObjectLength);
        HeapFree(GetProcessHeap(), 0, keyObject);
        keyObject = NULL;
    }

    if (algorithm != NULL)
    {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        algorithm = NULL;
    }

    SecureZeroMemory(&authInfo, sizeof(authInfo));
    SecureZeroMemory(&tagLengths, sizeof(tagLengths));
    SecureZeroMemory(nonce, sizeof(nonce));
    SecureZeroMemory(tag, sizeof(tag));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));

    return success;
}
