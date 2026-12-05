#include "common.h"

#include <windows.h>
#include <stdio.h>
#include <string.h>

void M04_bUse(const char *cryptoKey);

/*
 * Reads one passphrase from stdin.
 *
 * Console echo is disabled when stdin is a Windows console. Redirected input
 * continues to work normally. Returns nonzero on success.
 */
static int readCryptoKey(char *buffer, size_t bufferSize)
{
    HANDLE stdinHandle;
    DWORD originalMode = 0;
    int consoleModeChanged = 0;
    char *newline;
    int ch;

    if (buffer == NULL || bufferSize < 2)
    {
        return 0;
    }

    buffer[0] = '\0';

    stdinHandle = GetStdHandle(STD_INPUT_HANDLE);

    if (stdinHandle != NULL &&
        stdinHandle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(stdinHandle, &originalMode))
    {
        DWORD newMode = originalMode & ~ENABLE_ECHO_INPUT;

        if (SetConsoleMode(stdinHandle, newMode))
        {
            consoleModeChanged = 1;
        }
    }

    fputs("Enter encryption passphrase: ", stdout);
    fflush(stdout);

    if (fgets(buffer, (int)bufferSize, stdin) == NULL)
    {
        if (consoleModeChanged)
        {
            SetConsoleMode(stdinHandle, originalMode);
            fputc('\n', stdout);
        }

        buffer[0] = '\0';
        printLine("Unable to read the encryption passphrase");
        return 0;
    }

    if (consoleModeChanged)
    {
        SetConsoleMode(stdinHandle, originalMode);
        fputc('\n', stdout);
    }

    /*
     * Remove line endings only when they are actually present. Do not
     * unconditionally remove the last passphrase character.
     */
    newline = strchr(buffer, '\n');

    if (newline != NULL)
    {
        *newline = '\0';

        if (newline > buffer && newline[-1] == '\r')
        {
            newline[-1] = '\0';
        }
    }
    else if (!feof(stdin))
    {
        /*
         * The input did not fit in the buffer. Drain the rest of the line and
         * reject it rather than silently deriving a key from truncated input.
         */
        do
        {
            ch = fgetc(stdin);
        }
        while (ch != '\n' && ch != EOF);

        SecureZeroMemory(buffer, bufferSize);
        printLine("The encryption passphrase is too long");
        return 0;
    }
    else
    {
        /*
         * Input ending at EOF without a newline is valid. Remove a possible
         * trailing carriage return, but preserve all other characters.
         */
        size_t length = strlen(buffer);

        if (length > 0 && buffer[length - 1] == '\r')
        {
            buffer[length - 1] = '\0';
        }
    }

    return 1;
}

void M04_entry(void)
{
    char cryptoKeyBuffer[100];

    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));

    if (!readCryptoKey(cryptoKeyBuffer, sizeof(cryptoKeyBuffer)))
    {
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    /*
     * This is a basic policy check, not a replacement for a strong randomly
     * generated passphrase. PBKDF2 in file_4.c provides password hardening.
     */
    if (strlen(cryptoKeyBuffer) < 12)
    {
        printLine("The encryption passphrase must contain at least 12 characters");
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    M04_bUse(cryptoKeyBuffer);

    /*
     * Remove the plaintext passphrase from the stack after it is no longer
     * needed. SecureZeroMemory is not optimized away by the compiler.
     */
    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
}
