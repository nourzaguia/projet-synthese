#include "common.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define CRYPTO_KEY_BUFFER_SIZE 100
#define MINIMUM_PASSWORD_LENGTH 12

void M07_bUse(const char *cryptoKey);

/*
 * Reads one line without silently truncating it.
 *
 * Returns:
 *   1 on success
 *   0 on EOF/error or invalid input
 */
static int readCryptoKey(char *buffer, size_t bufferSize)
{
    size_t length = 0;
    int ch;
    int tooLong = 0;
    int containsNul = 0;

    if (buffer == NULL || bufferSize < 2)
    {
        return 0;
    }

    buffer[0] = '\0';

    while ((ch = fgetc(stdin)) != '\n' && ch != EOF)
    {
        /*
         * Reject embedded NUL characters. Otherwise later string operations
         * would use only the portion preceding the NUL.
         */
        if (ch == '\0')
        {
            containsNul = 1;
            continue;
        }

        if (length + 1 < bufferSize)
        {
            buffer[length++] = (char)ch;
        }
        else
        {
            /*
             * Continue reading through the end of the line so extra input is
             * not accidentally consumed by a later operation.
             */
            tooLong = 1;
        }
    }

    if (ferror(stdin))
    {
        return 0;
    }

    /*
     * A console in text mode normally converts CRLF to '\n'. Remove a
     * remaining carriage return for redirected input or other input modes.
     */
    if (length > 0 && buffer[length - 1] == '\r')
    {
        --length;
    }

    buffer[length] = '\0';

    if (tooLong)
    {
        printLine("Crypto key is too long");
        return 0;
    }

    if (containsNul)
    {
        printLine("Crypto key contains an invalid NUL character");
        return 0;
    }

    if (ch == EOF && length == 0)
    {
        printLine("No crypto key was supplied");
        return 0;
    }

    return 1;
}

void M07_entry(void)
{
    char cryptoKeyBuffer[CRYPTO_KEY_BUFFER_SIZE];

    ZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));

    if (!readCryptoKey(cryptoKeyBuffer, sizeof(cryptoKeyBuffer)))
    {
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    /*
     * PBKDF2 protects low-entropy passwords better than a single hash, but a
     * reasonable minimum password length is still useful.
     */
    if (strlen(cryptoKeyBuffer) < MINIMUM_PASSWORD_LENGTH)
    {
        printLine("Crypto key must contain at least 12 characters");
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    M07_bUse(cryptoKeyBuffer);

    /*
     * SecureZeroMemory is used instead of memset so the compiler will not
     * optimize away clearing the password.
     */
    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
}
