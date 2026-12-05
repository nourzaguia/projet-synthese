#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include "common.h"

#include <windows.h>
#include <stdio.h>
#include <string.h>

#define CRYPTO_KEY_BUFFER_SIZE 100
#define MIN_PASSWORD_LENGTH    12

int M02_bUse(const char *cryptoKey);

/*
 * Reads a password from stdin.
 *
 * Console echo is disabled when stdin is a Windows console. Redirected input
 * is still supported. The function rejects input longer than the supplied
 * buffer instead of silently truncating it.
 */
static int readPassword(char *buffer, size_t bufferSize)
{
    HANDLE stdinHandle;
    DWORD originalConsoleMode = 0;
    int consoleModeChanged = 0;
    int inputWasTooLong = 0;
    int result = 0;
    size_t length;
    int ch;

    if (buffer == NULL || bufferSize < 2)
    {
        printLine("Invalid password buffer");
        return 0;
    }

    buffer[0] = '\0';

    stdinHandle = GetStdHandle(STD_INPUT_HANDLE);

    /*
     * GetConsoleMode fails for redirected input, which is expected. If stdin
     * is a console, disable echo before reading the password.
     */
    if (stdinHandle != NULL &&
        stdinHandle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(stdinHandle, &originalConsoleMode))
    {
        if (!SetConsoleMode(stdinHandle,
                            originalConsoleMode & ~ENABLE_ECHO_INPUT))
        {
            printLine("Unable to disable console echo");
            goto cleanup;
        }

        consoleModeChanged = 1;
    }

    if (fgets(buffer, (int)bufferSize, stdin) == NULL)
    {
        printLine("Unable to read the encryption password");
        goto cleanup;
    }

    length = strlen(buffer);

    if (length > 0 && buffer[length - 1] == '\n')
    {
        buffer[--length] = '\0';

        /* Also handle a CR if the stream did not translate CRLF. */
        if (length > 0 && buffer[length - 1] == '\r')
        {
            buffer[--length] = '\0';
        }
    }
    else
    {
        /*
         * No newline was stored. Determine whether the input ended normally
         * at EOF or was longer than the buffer.
         */
        ch = fgetc(stdin);

        if (ch != '\n' && ch != EOF)
        {
            inputWasTooLong = 1;

            /* Discard the remainder of the input line. */
            do
            {
                ch = fgetc(stdin);
            }
            while (ch != '\n' && ch != EOF);
        }

        length = strlen(buffer);

        if (length > 0 && buffer[length - 1] == '\r')
        {
            buffer[--length] = '\0';
        }
    }

    if (inputWasTooLong)
    {
        printLine("Encryption password is too long");
        goto cleanup;
    }

    if (length < MIN_PASSWORD_LENGTH)
    {
        printLine("Encryption password must contain at least 12 characters");
        goto cleanup;
    }

    result = 1;

cleanup:
    if (consoleModeChanged)
    {
        SetConsoleMode(stdinHandle, originalConsoleMode);

        /*
         * Echo was disabled, so move output to the next line without exposing
         * the password.
         */
        fputc('\n', stdout);
        fflush(stdout);
    }

    if (!result)
    {
        SecureZeroMemory(buffer, bufferSize);
    }

    return result;
}

void M02_entry(void)
{
    char cryptoKeyBuffer[CRYPTO_KEY_BUFFER_SIZE];

    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));

    if (!readPassword(cryptoKeyBuffer, sizeof(cryptoKeyBuffer)))
    {
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    if (!M02_bUse(cryptoKeyBuffer))
    {
        printLine("Encryption failed");
    }

    /*
     * Ensure that the password does not remain in the caller's stack buffer.
     * SecureZeroMemory is used so that the compiler does not optimize the
     * clearing operation away.
     */
    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
}
