#define _CRT_SECURE_NO_WARNINGS

#include "common.h"

#include <stdio.h>
#include <string.h>

void printLine(const char *text)
{
    if (text != NULL)
    {
        fputs(text, stdout);
    }

    fputc('\n', stdout);
}

void clearSensitiveMemory(void *buffer, size_t size)
{
    if (buffer != NULL && size != 0)
    {
        SecureZeroMemory(buffer, size);
    }
}

BOOL readPassword(
    const char *prompt,
    char *buffer,
    size_t bufferSize,
    size_t *passwordLength)
{
    HANDLE stdinHandle;
    DWORD originalMode = 0;
    BOOL isConsole;
    BOOL modeChanged = FALSE;
    BOOL result = FALSE;
    size_t length;
    int ch;

    if (buffer == NULL || bufferSize < 2 || passwordLength == NULL)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    buffer[0] = '\0';
    *passwordLength = 0;

    if (prompt != NULL)
    {
        fputs(prompt, stdout);
        fflush(stdout);
    }

    stdinHandle = GetStdHandle(STD_INPUT_HANDLE);
    isConsole =
        stdinHandle != NULL &&
        stdinHandle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(stdinHandle, &originalMode);

    if (isConsole)
    {
        DWORD newMode = originalMode & ~ENABLE_ECHO_INPUT;

        if (!SetConsoleMode(stdinHandle, newMode))
        {
            goto cleanup;
        }

        modeChanged = TRUE;
    }

    if (fgets(buffer, (int)bufferSize, stdin) == NULL)
    {
        goto cleanup;
    }

    length = strlen(buffer);

    if (length > 0 && buffer[length - 1] == '\n')
    {
        buffer[--length] = '\0';

        if (length > 0 && buffer[length - 1] == '\r')
        {
            buffer[--length] = '\0';
        }
    }
    else if (!feof(stdin))
    {
        /*
         * The input filled the buffer. Check whether the next character is
         * merely the line terminator or whether the password was truncated.
         */
        ch = fgetc(stdin);

        if (ch == '\r')
        {
            ch = fgetc(stdin);
            if (ch != '\n' && ch != EOF)
            {
                while (ch != '\n' && ch != EOF)
                {
                    ch = fgetc(stdin);
                }

                SetLastError(ERROR_INSUFFICIENT_BUFFER);
                goto cleanup;
            }
        }
        else if (ch != '\n' && ch != EOF)
        {
            while (ch != '\n' && ch != EOF)
            {
                ch = fgetc(stdin);
            }

            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            goto cleanup;
        }
    }
    else if (length > 0 && buffer[length - 1] == '\r')
    {
        buffer[--length] = '\0';
    }

    *passwordLength = length;
    result = TRUE;

cleanup:
    if (modeChanged)
    {
        SetConsoleMode(stdinHandle, originalMode);
        fputc('\n', stdout);
        fflush(stdout);
    }

    if (!result)
    {
        clearSensitiveMemory(buffer, bufferSize);
    }

    return result;
}
