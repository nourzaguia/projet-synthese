#include "m11_crypto.h"

#include <stdio.h>
#include <string.h>
#include <windows.h>

#define PASSWORD_BUFFER_SIZE 256
#define MINIMUM_PASSWORD_LENGTH 12

static void discardRemainingInputLine(void)
{
    int character;

    do
    {
        character = fgetc(stdin);
    }
    while (character != '\n' && character != EOF);
}

void M11_entry(void)
{
    M11_67_structType myStruct;
    char cryptoKeyBuffer[PASSWORD_BUFFER_SIZE];
    size_t cryptoKeyLength;
    char *newline;
    int nextCharacter;

    ZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));

    if (fgets(cryptoKeyBuffer, sizeof(cryptoKeyBuffer), stdin) == NULL)
    {
        fputs("Unable to read the encryption password.\n", stderr);
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    /*
     * Remove a newline only if one was actually read.
     */
    newline = strchr(cryptoKeyBuffer, '\n');
    if (newline != NULL)
    {
        *newline = '\0';
    }
    else
    {
        /*
         * fgets() filled the buffer or reached EOF. Read one more character
         * to distinguish an exact-length input from an overlong input.
         */
        nextCharacter = fgetc(stdin);

        if (nextCharacter != '\n' && nextCharacter != EOF)
        {
            discardRemainingInputLine();
            fputs("The encryption password is too long.\n", stderr);
            SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
            return;
        }
    }

    /*
     * Also handle a trailing carriage return, for example if input is read
     * in a mode that does not translate CRLF to LF.
     */
    cryptoKeyLength = strlen(cryptoKeyBuffer);
    if (cryptoKeyLength > 0 &&
        cryptoKeyBuffer[cryptoKeyLength - 1] == '\r')
    {
        cryptoKeyBuffer[cryptoKeyLength - 1] = '\0';
        --cryptoKeyLength;
    }

    /*
     * This is a basic policy check. PBKDF2 still protects the key derivation,
     * but users should choose a long, unpredictable passphrase.
     */
    if (cryptoKeyLength < MINIMUM_PASSWORD_LENGTH)
    {
        fprintf(
            stderr,
            "The encryption password must be at least %d characters long.\n",
            MINIMUM_PASSWORD_LENGTH);

        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    myStruct.structFirst = cryptoKeyBuffer;
    myStruct.structFirstLength = cryptoKeyLength;

    if (!M11_bUse(myStruct))
    {
        fputs("Encryption failed.\n", stderr);
    }

    /*
     * Remove the password from the stack as soon as it is no longer needed.
     */
    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
}
