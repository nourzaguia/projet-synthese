#include <stdio.h>
#include <string.h>
#include <windows.h>

void M09_bUse(const char *cryptoKey, size_t cryptoKeyLen);

#define CRYPTO_KEY_BUFFER_SIZE 100
#define MIN_PASSWORD_LENGTH    12

void M09_entry(void)
{
    char cryptoKeyBuffer[CRYPTO_KEY_BUFFER_SIZE];
    char *newline;
    size_t cryptoKeyLen;
    int ch;

    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));

    if (fgets(cryptoKeyBuffer, sizeof(cryptoKeyBuffer), stdin) == NULL)
    {
        fprintf(stderr, "Unable to read the encryption password.\n");
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    /*
     * Remove the newline only if one was actually read.
     * Also handle CRLF input when stdin is not operating in text mode.
     */
    newline = strchr(cryptoKeyBuffer, '\n');
    if (newline != NULL)
    {
        *newline = '\0';

        if (newline > cryptoKeyBuffer && newline[-1] == '\r')
        {
            newline[-1] = '\0';
        }
    }
    else if (!feof(stdin))
    {
        /*
         * The buffer filled before a complete line was read. Drain the
         * remainder so it cannot affect later input, then reject the key
         * rather than silently truncating it.
         */
        do
        {
            ch = getchar();
        }
        while (ch != '\n' && ch != EOF);

        fprintf(stderr, "Encryption password is too long.\n");
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    cryptoKeyLen = strlen(cryptoKeyBuffer);

    /*
     * This is a basic policy check, not a replacement for the expensive
     * salted password derivation performed by M09_bUse().
     */
    if (cryptoKeyLen < MIN_PASSWORD_LENGTH)
    {
        fprintf(
            stderr,
            "Encryption password must contain at least %d characters.\n",
            MIN_PASSWORD_LENGTH);
        SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
        return;
    }

    M09_bUse(cryptoKeyBuffer, cryptoKeyLen);

    /*
     * SecureZeroMemory is used instead of memset so that the compiler does
     * not optimize away the clearing of password material.
     */
    SecureZeroMemory(cryptoKeyBuffer, sizeof(cryptoKeyBuffer));
}
