#include "common.h"

#include <stdio.h>
#include <string.h>
#include <windows.h>

#define CRYPTO_KEY_BUFFER_SIZE 100
#define MIN_CRYPTO_KEY_LENGTH  12

void M05_bUse(char *cryptoKey);

/*
 * Reads one complete line.
 *
 * Returns:
 *   1 on success
 *   0 on EOF/read error or if the input is too long
 */
static int readCryptoKey(char *buffer, size_t bufferSize)
{
    size_t length;
    int nextCharacter;

    if (buffer == NULL || bufferSize < 2)
    {
        return 0;
    }

    buffer[0] = '\0';

    if (fgets(buffer, (int)bufferSize, stdin) == NULL)
    {
        printLine("Unable to read the encryption password");
        return 0;
    }

    length = strlen(buffer);

    /*
     * If fgets read a newline, remove it. Also remove a preceding
     * carriage return for streams where CRLF translation is disabled.
     */
    if (length > 0 && buffer[length - 1] == '\n')
    {
        buffer[--length] = '\0';

        if (length > 0 && buffer[length - 1] == '\r')
        {
            buffer[--length] = '\0';
        }

        return 1;
    }

    /*
     * No newline was stored. Check whether the line exactly filled the
     * buffer or is longer than the buffer. Reading one additional
     * character distinguishes these cases.
     */
    nextCharacter = fgetc(stdin);

    if (nextCharacter == '\n' || nextCharacter == EOF)
    {
        return 1;
    }

    /*
     * Discard the rest of an oversized line so it cannot affect a later
     * read.
     */
    while (nextCharacter != '\n' && nextCharacter != EOF)
    {
        nextCharacter = fgetc(stdin);
    }

    printLine("Encryption password is too long");
    buffer[0] = '\0';
    return 0;
}

void M05_entry(void)
{
    char cryptoKeyBuffer[CRYPTO_KEY_BUFFER_SIZE];
    size_t cryptoKeyLength;

    ZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));

    if (!readCryptoKey(cryptoKeyBuffer, sizeof(cryptoKeyBuffer)))
    {
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    cryptoKeyLength = strlen(cryptoKeyBuffer);

    /*
     * PBKDF2 protects password-derived keys, but very short passwords are
     * still easily guessed. Applications may impose a stronger policy.
     */
    if (cryptoKeyLength < MIN_CRYPTO_KEY_LENGTH)
    {
        printLine("Encryption password must contain at least 12 characters");
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    M05_bUse(cryptoKeyBuffer);

    /*
     * SecureZeroMemory is used instead of memset because it will not be
     * optimized away by the compiler.
     */
    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
}
