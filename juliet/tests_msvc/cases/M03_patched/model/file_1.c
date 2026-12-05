#include "common.h"

#include <windows.h>
#include <stdio.h>
#include <string.h>

#define CRYPTO_KEY_BUFFER_SIZE 100
#define MINIMUM_KEY_LENGTH 12

void M03_bUse(const char *cryptoKey);

/*
 * Reads one complete line.
 *
 * Returns 1 on success and 0 on failure. If stdin refers to an interactive
 * Windows console, input echo is temporarily disabled.
 */
static int readCryptoKey(char *buffer, size_t bufferSize)
{
    HANDLE inputHandle;
    DWORD originalConsoleMode = 0;
    int echoDisabled = 0;
    char *newline;
    size_t length;
    int nextCharacter;

    if (buffer == NULL || bufferSize < 2)
    {
        printLine("Invalid input buffer");
        return 0;
    }

    buffer[0] = '\0';

    inputHandle = GetStdHandle(STD_INPUT_HANDLE);

    if (inputHandle != NULL &&
        inputHandle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(inputHandle, &originalConsoleMode))
    {
        DWORD newMode = originalConsoleMode & ~ENABLE_ECHO_INPUT;

        if (SetConsoleMode(inputHandle, newMode))
        {
            echoDisabled = 1;
        }
    }

    if (fgets(buffer, (int)bufferSize, stdin) == NULL)
    {
        if (echoDisabled)
        {
            SetConsoleMode(inputHandle, originalConsoleMode);
            fputc('\n', stdout);
        }

        printLine("Unable to read the encryption passphrase");
        return 0;
    }

    if (echoDisabled)
    {
        SetConsoleMode(inputHandle, originalConsoleMode);
        fputc('\n', stdout);
    }

    /*
     * Remove a newline only if one was actually read. This avoids deleting a
     * real password character when input ends at EOF without a newline.
     */
    newline = strchr(buffer, '\n');

    if (newline != NULL)
    {
        *newline = '\0';

        /*
         * This is useful if input was opened in a mode where CRLF was not
         * automatically translated to LF.
         */
        length = strlen(buffer);
        if (length > 0 && buffer[length - 1] == '\r')
        {
            buffer[length - 1] = '\0';
        }
    }
    else
    {
        /*
         * The buffer can hold bufferSize - 1 characters. Read one additional
         * byte to distinguish a complete 99-character line from a line that
         * was truncated.
         */
        nextCharacter = fgetc(stdin);

        if (nextCharacter == '\r')
        {
            int followingCharacter = fgetc(stdin);

            if (followingCharacter != '\n' &&
                followingCharacter != EOF)
            {
                while (followingCharacter != '\n' &&
                       followingCharacter != EOF)
                {
                    followingCharacter = fgetc(stdin);
                }

                printLine("Encryption passphrase is too long");
                SecureZeroMemory(buffer, bufferSize);
                return 0;
            }
        }
        else if (nextCharacter != '\n' && nextCharacter != EOF)
        {
            do
            {
                nextCharacter = fgetc(stdin);
            }
            while (nextCharacter != '\n' && nextCharacter != EOF);

            printLine("Encryption passphrase is too long");
            SecureZeroMemory(buffer, bufferSize);
            return 0;
        }
    }

    return 1;
}

void M03_entry(void)
{
    char cryptoKeyBuffer[CRYPTO_KEY_BUFFER_SIZE];

    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));

    if (!readCryptoKey(cryptoKeyBuffer, sizeof(cryptoKeyBuffer)))
    {
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    if (strlen(cryptoKeyBuffer) < MINIMUM_KEY_LENGTH)
    {
        printLine(
            "Encryption passphrase must contain at least 12 characters");
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    M03_bUse(cryptoKeyBuffer);

    /*
     * SecureZeroMemory is used rather than ordinary memset because it will
     * not be optimized away by the compiler.
     */
    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
}
