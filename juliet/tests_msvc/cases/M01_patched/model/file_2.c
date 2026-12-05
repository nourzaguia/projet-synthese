#include "common.h"

#include <windows.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

/*
 * Reads a password into cryptoKey.
 *
 * Returns 1 on success and 0 on failure. If stdin is an interactive Windows
 * console, echo is temporarily disabled. Oversized input is rejected rather
 * than silently truncated.
 */
int M01_xLoad(char *cryptoKey, size_t cryptoKeySize)
{
    HANDLE inputHandle;
    DWORD originalConsoleMode = 0;
    DWORD hiddenConsoleMode;
    int consoleModeChanged = 0;
    char *newline;
    int character;
    int success = 0;

    if (cryptoKey == NULL || cryptoKeySize < 2)
    {
        printLine("Invalid password buffer");
        return 0;
    }

    cryptoKey[0] = '\0';

    inputHandle = GetStdHandle(STD_INPUT_HANDLE);

    /*
     * GetConsoleMode fails when stdin is redirected from a file or pipe.
     * In that case, continue with ordinary fgets() input.
     */
    if (inputHandle != NULL &&
        inputHandle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(inputHandle, &originalConsoleMode))
    {
        hiddenConsoleMode = originalConsoleMode & ~ENABLE_ECHO_INPUT;

        if (SetConsoleMode(inputHandle, hiddenConsoleMode))
        {
            consoleModeChanged = 1;
        }
        else
        {
            printLine("Unable to disable console echo");
            goto cleanup;
        }
    }

    if (fgets(cryptoKey, (int)cryptoKeySize, stdin) == NULL)
    {
        printLine("Unable to read the password");
        goto cleanup;
    }

    newline = strchr(cryptoKey, '\n');

    if (newline != NULL)
    {
        *newline = '\0';

        /*
         * Remove CR as well when input uses a CRLF line ending.
         */
        if (newline > cryptoKey && newline[-1] == '\r')
        {
            newline[-1] = '\0';
        }
    }
    else
    {
        /*
         * No newline means either EOF followed the entered text or the input
         * exceeded the available buffer. Read one more character to
         * distinguish those cases.
         */
        character = fgetc(stdin);

        if (character != EOF)
        {
            /*
             * Consume the rest of the oversized line so it cannot affect
             * subsequent reads.
             */
            while (character != '\n' && character != EOF)
            {
                character = fgetc(stdin);
            }

            printLine("Password input is too long");
            goto cleanup;
        }

        if (ferror(stdin))
        {
            printLine("An error occurred while reading the password");
            clearerr(stdin);
            goto cleanup;
        }

        /*
         * Handle a final CR when the stream ends without a newline.
         */
        {
            size_t length = strlen(cryptoKey);

            if (length > 0 && cryptoKey[length - 1] == '\r')
            {
                cryptoKey[length - 1] = '\0';
            }
        }
    }

    if (cryptoKey[0] == '\0')
    {
        printLine("The password must not be empty");
        goto cleanup;
    }

    success = 1;

cleanup:
    if (consoleModeChanged)
    {
        SetConsoleMode(inputHandle, originalConsoleMode);

        /*
         * Echo was disabled, so move subsequent output to a new line.
         */
        fputc('\n', stdout);
        fflush(stdout);
    }

    if (!success)
    {
        SecureZeroMemory(cryptoKey, cryptoKeySize);
    }

    return success;
}
