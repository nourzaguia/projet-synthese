#include "common.h"

#include <windows.h>
#include <stdio.h>
#include <string.h>

#define MINIMUM_PASSWORD_LENGTH 12

/*
 * Reads one line without silently truncating it.
 *
 * If stdin is a Windows console, input echo is disabled while the password is
 * read. Redirected input remains supported. The caller supplies the complete
 * buffer size, including space for the terminating null byte.
 */
BOOL M06_bLoad(char *cryptoKey, size_t cryptoKeyBufferSize)
{
    HANDLE inputHandle;
    DWORD originalConsoleMode = 0;
    DWORD noEchoConsoleMode = 0;

    BOOL isConsole = FALSE;
    BOOL consoleModeChanged = FALSE;
    BOOL validInput = TRUE;
    BOOL sawAnyInput = FALSE;

    size_t cryptoKeyLength = 0;
    int character;

    if (cryptoKey == NULL || cryptoKeyBufferSize < 2)
    {
        printLine("Invalid password buffer");
        return FALSE;
    }

    cryptoKey[0] = '\0';

    inputHandle = GetStdHandle(STD_INPUT_HANDLE);

    if (inputHandle != NULL &&
        inputHandle != INVALID_HANDLE_VALUE &&
        GetConsoleMode(inputHandle, &originalConsoleMode))
    {
        isConsole = TRUE;
        noEchoConsoleMode = originalConsoleMode & ~ENABLE_ECHO_INPUT;

        if (!SetConsoleMode(inputHandle, noEchoConsoleMode))
        {
            /*
             * Refuse to read an interactively entered password if echo cannot
             * be disabled. This avoids exposing the secret on screen.
             */
            printLine("Unable to disable console echo");
            return FALSE;
        }

        consoleModeChanged = TRUE;
    }

    /*
     * Read character by character so an overlong line can be detected and
     * fully discarded rather than silently used in truncated form.
     */
    while ((character = fgetc(stdin)) != EOF)
    {
        sawAnyInput = TRUE;

        if (character == '\n')
        {
            break;
        }

        /*
         * Embedded null bytes would cause strlen-based processing to use only
         * a prefix of the supplied password.
         */
        if (character == '\0')
        {
            validInput = FALSE;
            continue;
        }

        if (cryptoKeyLength + 1 < cryptoKeyBufferSize)
        {
            cryptoKey[cryptoKeyLength++] = (char)character;
        }
        else
        {
            /*
             * Continue reading through the end of the line, but reject it.
             */
            validInput = FALSE;
        }
    }

    if (consoleModeChanged)
    {
        SetConsoleMode(inputHandle, originalConsoleMode);

        /*
         * Echo was disabled, so move subsequent output to a fresh line.
         */
        fputc('\n', stdout);
        fflush(stdout);
    }

    if (ferror(stdin))
    {
        printLine("Failed while reading the password");
        SecureZeroMemory(cryptoKey, cryptoKeyBufferSize);
        return FALSE;
    }

    /*
     * This supports CRLF input even if stdin was placed into a mode where the
     * C runtime did not translate CRLF to LF.
     */
    if (cryptoKeyLength > 0 &&
        cryptoKey[cryptoKeyLength - 1] == '\r')
    {
        --cryptoKeyLength;
    }

    cryptoKey[cryptoKeyLength] = '\0';

    if (!sawAnyInput && character == EOF)
    {
        printLine("No password was supplied");
        SecureZeroMemory(cryptoKey, cryptoKeyBufferSize);
        return FALSE;
    }

    if (!validInput)
    {
        printLine("The password is too long or contains an invalid null byte");
        SecureZeroMemory(cryptoKey, cryptoKeyBufferSize);
        return FALSE;
    }

    if (cryptoKeyLength < MINIMUM_PASSWORD_LENGTH)
    {
        printLine("The password must contain at least 12 characters");
        SecureZeroMemory(cryptoKey, cryptoKeyBufferSize);
        return FALSE;
    }

    return TRUE;
}
