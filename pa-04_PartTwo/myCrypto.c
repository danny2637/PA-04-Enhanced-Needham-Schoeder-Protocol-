/*----------------------------------------------------------------------------
My Cryptographic Library

FILE:   myCrypto.c     SKELETON

Written By:
     1- Samuel George
	 2- Danny Ramos
Submitted on:
     December 1, 2026

----------------------------------------------------------------------------*/

#include "myCrypto.h"
#include <arpa/inet.h>

void handleErrors(char *msg)
{
    fprintf(stderr, "\n%s\n", msg);
    ERR_print_errors_fp(stderr);
    exit(-1);
}

//------------------------------------------------------------------------
// Encrypt the plain text stored at 'pPlainText' into the
// caller-allocated memory at 'pCipherText'
// Caller must allocate sufficient memory for the cipher text
// Returns size of the cipher text in bytes

unsigned encrypt(uint8_t *pPlainText, unsigned plainText_len,
                 const uint8_t *key, const uint8_t *iv, uint8_t *pCipherText)
{
    int status;
    unsigned len = 0, encryptedLen = 0;

    /* Create and initialise the context */
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        handleErrors("encrypt: failed to create CTX");

    // Initialise the encryption operation.
    status = EVP_EncryptInit_ex(ctx, ALGORITHM(), NULL, key, iv);
    if (status != 1)
        handleErrors("encrypt: failed to EncryptInit_ex");

    // Call EncryptUpdate as many times as needed (e.g. inside a loop)
    // to perform regular encryption
    status = EVP_EncryptUpdate(ctx, pCipherText, &len, pPlainText, plainText_len);
    if (status != 1)
        handleErrors("encrypt: failed to EncryptUpdate");
    encryptedLen += len;

    // If additional ciphertext may still be generated,
    // the pCipherText pointer must be first advanced forward
    pCipherText += len;

    // Finalize the encryption.
    status = EVP_EncryptFinal_ex(ctx, pCipherText, &len);
    if (status != 1)
        handleErrors("encrypt: failed to EncryptFinal_ex");
    encryptedLen += len; // len could be 0 if no additional cipher text was generated

    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    return encryptedLen;
}

//------------------------------------------------------------------------
// Decrypt the cipher text stored at 'pCipherText' into the
// caller-allocated memory at 'pDecryptedText'
// Caller must allocate sufficient memory for the decrypted text
// Returns size of the decrypted text in bytes

unsigned decrypt(uint8_t *pCipherText, unsigned cipherText_len,
                 const uint8_t *key, const uint8_t *iv, uint8_t *pDecryptedText)
{
    int status;
    unsigned len = 0, decryptedLen = 0;

    /* Create and initialise the context */
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        handleErrors("decrypt: failed to create CTX");

    // Initialise the decryption operation.
    status = EVP_DecryptInit_ex(ctx, ALGORITHM(), NULL, key, iv);
    if (status != 1)
        handleErrors("decrypt: failed to DecryptInit_ex");

    // Call DecryptUpdate as many times as needed (e.g. inside a loop)
    // to perform regular decryption
    status = EVP_DecryptUpdate(ctx, pDecryptedText, &len, pCipherText, cipherText_len);
    if (status != 1)
        handleErrors("decrypt: failed to DecryptUpdate");
    decryptedLen += len;

    // If additional decrypted text may still be generated,
    // the pDecryptedText pointer must be first advanced forward
    pDecryptedText += len;

    // Finalize the decryption.
    status = EVP_DecryptFinal_ex(ctx, pDecryptedText, &len);
    if (status != 1)
        handleErrors("decrypt: failed to DecryptFinal_ex");
    decryptedLen += len;

    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    return decryptedLen;
}

//***********************************************************************
// PA-01
//***********************************************************************

static unsigned char plaintext[PLAINTEXT_LEN_MAX],
    ciphertext[CIPHER_LEN_MAX],
    decryptext[DECRYPTED_LEN_MAX];

// above arrays being static to resolve runtime stack size issue.
// However, that makes the code non-reentrant for multithreaded application
//-----------------------------------------------------------------------------

int encryptFile(int fd_in, int fd_out, const uint8_t *key, const uint8_t *iv)
{

    int n, len, status = 0, total = 0;

    /* Create and initialise the context */
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        handleErrors("encryptFile: failed to create CTX");

    /* Initialise the encryption operation */
    status = EVP_EncryptInit_ex(ctx, ALGORITHM(), NULL, key, iv);
    if (status != 1)
        handleErrors("encryptFile: failed to EncryptInit_ex");

    /* Loop through the file until we reach the end */
    while ((n = read(fd_in, plaintext, PLAINTEXT_LEN_MAX)) > 0)
    {
        /*
            Call EncryptUpdate as many times as needed (e.g. inside a loop)
            to perform regular encryption
        */
        status = EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, n);
        if (status != 1)
            handleErrors("encryptFile: failed to EncryptUpdate");

        /*
            Write the ciphertext to the file descriptor out fd_out
        */
        if (write(fd_out, ciphertext, len) != len)
        {
            handleErrors("encryptFile: failed to write ciphertext");
        }
        total += len;
    }

    if (n < 0)
    {
        handleErrors("encryptFile: failed to read plaintext");
    }

    /* Finalize the Encryption */
    status = EVP_EncryptFinal_ex(ctx, ciphertext, &len);
    if (status != 1)
        handleErrors("encryptFile: failed to EncryptFinal_ex");

    /* Write the final ciphertext to fd_out */
    if (write(fd_out, ciphertext, len) != len)
        handleErrors("encryptFile: failed to write final ciphertext");
    total += len;

    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    return total;
}

//-----------------------------------------------------------------------------
int decryptFile(int fd_in, int fd_out, const uint8_t *key, const uint8_t *iv)
{

    int n, len, status = 0, total = 0;

    /* Create and initialise the context */
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        handleErrors("decryptFile: failed to create CTX");

    /* Initialise the decryption operation */
    status = EVP_DecryptInit_ex(ctx, ALGORITHM(), NULL, key, iv);
    if (status != 1)
        handleErrors("decryptFile: failed to DecryptInit_ex");

    /* Loop through the file until we reach the end */
    while ((n = read(fd_in, ciphertext, CIPHER_LEN_MAX)) > 0)
    {
        /*
            Call DecryptUpdate as many times as needed (e.g. inside a loop)
            to perform regular decryption
        */
        status = EVP_DecryptUpdate(ctx, decryptext, &len, ciphertext, n);
        if (status != 1)
            handleErrors("decryptFile: failed to DecryptUpdate");

        /*
            Write the decrypted text to the file descriptor out fd_out
        */
        if (write(fd_out, decryptext, len) != len)
        {
            handleErrors("decryptFile: failed to write plaintext");
        }
        total += len;
    }
    if (n < 0)
        handleErrors("decryptFile: failed to read ciphertext");

    /* Finalize the Decryption */
    status = EVP_DecryptFinal_ex(ctx, decryptext, &len);
    if (status != 1)
        handleErrors("decryptFile: failed to DecryptFinal_ex");

    /* Write the final plaintext to fd_out */
    if (write(fd_out, decryptext, len) != len)
        handleErrors("decryptFile: failed to write final plaintext");
    total += len;

    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    return total;
}

//***********************************************************************
// pLAB-02
//***********************************************************************

EVP_PKEY *getRSAfromFile(char *filename, int public)
{
    FILE *fp = fopen(filename, "rb");
    if (fp == NULL)
    {
        fprintf(stderr, "getRSAfromFile: Unable to open RSA key file %s \n", filename);
        return NULL;
    }

    EVP_PKEY *key = EVP_PKEY_new();
    if (public)
        key = PEM_read_PUBKEY(fp, &key, NULL, NULL);
    else
        key = PEM_read_PrivateKey(fp, &key, NULL, NULL);

    fclose(fp);

    return key;
}

//***********************************************************************
// PA-02
//***********************************************************************
// Sign the 'inData' array into the 'sig' array using the private 'privKey'
// 'inLen' is the size of the input array in bytes.
// the '*sig' pointer will be allocated memory large enough to store the signature
// report the actual length in bytes of the result in 'sigLen'
//
// Returns:
//    1 on success, or 0 on ANY REASON OF FAILURE

int privKeySign(uint8_t **sig, size_t *sigLen, EVP_PKEY *privKey,
                uint8_t *inData, size_t inLen)
{
    // Guard against incoming NULL pointers
    if (!sig || !sigLen || !privKey || !inData || !inLen)
        return 0;

    // Create and Initialize a context for RSA private-key signing
    EVP_PKEY_CTX *ctx;
    ctx = EVP_PKEY_CTX_new(privKey, NULL);
    if (!ctx)
        return 0;

    // EVP_PKEY_sign_init( )
    if (EVP_PKEY_sign_init(ctx) <= 0)
    {
        printf("privKeySign: PKEY init failed\n");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    // EVP_PKEY_CTX_set_rsa_padding( use RSA_PKCS1_PADDING )
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0)
    {
        printf("privKeySign: rsa padding failed\n");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    // Determine how big the size of the signature could be
    size_t cipherLen;
    if (EVP_PKEY_sign(ctx, NULL, &cipherLen, inData, inLen) <= 0)
    {
        printf("privKeySign: sign for size failed\n");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    // Next allocate memory for the signature
    *sig = malloc(cipherLen);
    if (!*sig)
    {
        printf("privKeySign: *sig malloc failed\n");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    // Now, actually sign the inData using EVP_PKEY_sign( )
    if (EVP_PKEY_sign(ctx, *sig, &cipherLen, inData, inLen) <= 0)
    {
        printf("privKeySign: sign for actual sign failed\n");
        free(*sig);
        *sig = NULL;
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    *sigLen = cipherLen;

    // All is good
    EVP_PKEY_CTX_free(ctx); // remember to do this if any failure is encountered above

    return 1;
}

//-----------------------------------------------------------------------------
// Verify that the provided signature in 'sig' when decrypted using 'pubKey'
// matches the data in 'data'
// Returns 1 if they match, 0 otherwise

int pubKeyVerify(uint8_t *sig, size_t sigLen, EVP_PKEY *pubKey, uint8_t *data, size_t dataLen)
{
    int status = 0;

    // Guard against incoming NULL pointers
    if (!sig || !pubKey || !data)
    {
        printf("\n******* pkeySign received some NULL pointers\n");
        return 0;
    }

    // Create and Initialize a context for RSA public-key signature verification
    EVP_PKEY_CTX *ctx;
    ctx = EVP_PKEY_CTX_new(pubKey, NULL);
    if (!ctx)
    {
        printf("pubKeyVerify: failed to create EVP_PKEY_CTX\n");
        return 0;
    }

    // EVP_PKEY_verify_init( )
    status = EVP_PKEY_verify_init(ctx);
    if (status != 1)
    {
        printf("pubKeyVerify: failed to EVP_PKEY_verify_init\n");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    // EVP_PKEY_CTX_set_rsa_padding( use RSA_PKCS1_PADDING )
    status = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING);
    if (status != 1)
    {
        printf("pubKeyVerify: failed to EVP_PKEY_CTX_set_rsa_padding\n");
        EVP_PKEY_CTX_free(ctx);
        return 0;
    }

    // Verify the signature vs the incoming data using this context
    int decision = EVP_PKEY_verify(ctx, sig, sigLen, data, dataLen);

    //  free any dynamically-allocated objects
    EVP_PKEY_CTX_free(ctx);

    return decision == 1;
}

//-----------------------------------------------------------------------------

size_t fileDigest(int fd_in, int fd_out, uint8_t *digest)
// Read all the incoming data stream from the 'fd_in' file descriptor
// Apply the HASH_ALGORITHM() to compute the hash value of this incoming data into the array 'digest'
// If the file descriptor 'fd_out' is > 0, also write a copy of the incoming data stream file to 'fd_out'
// Returns actual size in bytes of the computed digest

// ** Follows similar structure to encryptFile **
{
    EVP_MD_CTX *mdCtx;
    ssize_t nBytes;
    unsigned int mdLen;
    int status = 0;

    // Use EVP_MD_CTX_new() to create new hashing context
    mdCtx = EVP_MD_CTX_new();
    if (!mdCtx)
        handleErrors("fileDigest: failed to create mdCTX");

    // Initialize the context using EVP_DigestInit() so that it deploys
    // the HASH_ALGORITHM() hashing function
    status = EVP_DigestInit(mdCtx, HASH_ALGORITHM());
    if (status != 1)
        handleErrors("fileDigest: failed to EVP_DigestInit");

    while ((nBytes = read(fd_in, plaintext, PLAINTEXT_LEN_MAX)) > 0) // Loop until end-of input file
    {
        // Read a chunk of input from fd_in. Exit the loop when End-of-File is reached
        status = EVP_DigestUpdate(mdCtx, plaintext, nBytes);
        if (status != 1)
            handleErrors("fileDigest: failed to EVP_DigestUpdate");

        // if ( fd_out > 0 ) send the above chunk of data to fd_out
        if (fd_out > 0)
        {
            if (write(fd_out, plaintext, nBytes) != nBytes)
                handleErrors("fileDigest: failed to write to fd_out");
        }
    }

    if (nBytes < 0)
    {
        handleErrors("fileDigest: failed to read plaintext");
    }

    status = EVP_DigestFinal(mdCtx, digest, &mdLen);
    if (status != 1)
        handleErrors("fileDigest: failed to EVP_DigestFinal");

    EVP_MD_CTX_destroy(mdCtx);
    return mdLen;
}

//***********************************************************************
// PA-04  Part  One
//***********************************************************************

void exitError(char *errText)
{
    fprintf(stderr, "%s\n", errText);
    exit(-1);
}

//-----------------------------------------------------------------------------
// Utility to read Key/IV from a file
// Return:  1 on success, or 0 on failure

int getKeyFromFile(char *keyF, myKey_t *x)
{
    int fd_key;

    fd_key = open(keyF, O_RDONLY);
    if (fd_key == -1)
    {
        fprintf(stderr, "\nCould not open key file '%s'\n", keyF);
        return 0;
    }

    // first, read the symmetric encryption key
    if (SYMMETRIC_KEY_LEN != read(fd_key, x->key, SYMMETRIC_KEY_LEN))
    {
        fprintf(stderr, "\nCould not read key from file '%s'\n", keyF);
        return 0;
    }

    // Next, read the Initialialzation Vector
    if (INITVECTOR_LEN != read(fd_key, x->iv, INITVECTOR_LEN))
    {
        fprintf(stderr, "\nCould not read the IV from file '%s'\n", keyF);
        return 0;
    }

    close(fd_key);

    return 1; //  success
}

//-----------------------------------------------------------------------------
// Allocate & Build a new Message #1 from Amal to the KDC
// Where Msg1 is:  Len(A)  ||  A  ||  Len(B)  ||  B  ||  Na
// All Len(*) fields are size_t integers
// Set *msg1 to point at the newly built message
// Msg1 is not encrypted
// Returns the size (in bytes) of Message #1

size_t MSG1_new(FILE *log, uint8_t **msg1, const char *IDa, const char *IDb, const Nonce_t Na)
{

    //  Check against any NULL pointers in the arguments
    if (!log || !msg1 || !IDa || !IDb || !Na)
        exitError("MSG1_new() received a NULL pointer");

    size_t LenA = strlen(IDa) + 1;                               //  number of bytes in IDa
    size_t LenB = strlen(IDb) + 1;                               //  number of bytes in IDb
    size_t LenMsg1 = LENSIZE + LenA + LENSIZE + LenB + NONCELEN; //  number of bytes in the completed MSG1
    size_t *lenPtr;
    uint8_t *p;

    // Allocate memory for msg1. MUST always check malloc() did not fail

    *msg1 = malloc(LenMsg1);
    if (*msg1 == NULL)
    {
        fprintf(log, "Out of Memory allocating %lu bytes for MSG1 in MSG1_new() "
                     "... EXITING\n",
                LenMsg1);
        fflush(log);
        fclose(log);
        exitError("Memory Allocation for msg1 failed");
    }

    // Fill in Msg1:  Len( IDa )  ||  IDa   ||  Len( IDb )  ||  IDb   ||  Na
    p = *msg1;

    // use the pointer p to traverse through msg1 and fill the successive parts of the msg

    // Len( IDa )
    lenPtr = (size_t *)p;
    *lenPtr = LenA;
    p += LENSIZE;

    // IDa
    memcpy(p, IDa, LenA);
    p += LenA;

    // Len( IDb )
    lenPtr = (size_t *)p;
    *lenPtr = LenB;
    p += LENSIZE;

    // IDb
    memcpy(p, IDb, LenB);
    p += LenB;

    // Na
    memcpy(p, Na, NONCELEN);

    fprintf(log, "The following new MSG1 ( %lu bytes ) has been created by MSG1_new ():\n", LenMsg1);
    // BIO_dumpt the completed MSG1 indented 4 spaces to the right
    BIO_dump_indent_fp(log, *msg1, LenMsg1, 4);
    fprintf(log, "\n");

    return LenMsg1;
}

//-----------------------------------------------------------------------------
// Receive Message #1 by the KDC from Amal via the pipe's file descriptor 'fd'
// Parse the incoming msg1 into the values IDa, IDb, and Na

void MSG1_receive(FILE *log, int fd, char **IDa, char **IDb, Nonce_t Na)
{

    //  Check against any NULL pointers in the arguments
    if (!log || fd < 0 || !IDa || !IDb || !Na)
        exitError("MSG1_receive() received a NULL pointer");

    size_t LenMsg1 = 0, LenA, LenB;
    // Throughout this function, don't forget to update LenMsg1 as you receive its components

    // Read in the components of Msg1:  Len(IDa)  ||  IDa  ||  Len(IDb)  ||  IDb  ||  Na

    // 1) Read Len(ID_A)  from the pipe ... But on failure to read Len(IDa):
    if (read(fd, &LenA, LENSIZE) != LENSIZE)
    {
        fprintf(log, "Unable to receive all %lu bytes of Len(IDA) "
                     "in MSG1_receive() ... EXITING\n",
                LENSIZE);
        fflush(log);
        fclose(log);
        exitError("Unable to receive all bytes LenA in MSG1_receive()");
    }
    LenMsg1 += LENSIZE;

    // 2) Allocate memory for ID_A ... But on failure to allocate memory:
    *IDa = malloc(LenA);
    if (*IDa == NULL)
    {
        fprintf(log, "Out of Memory allocating %lu bytes for IDA in MSG1_receive() "
                     "... EXITING\n",
                LenA);
        fflush(log);
        fclose(log);
        exitError("Out of Memory allocating IDA in MSG1_receive()");
    }

    // On failure to read ID_A from the pipe
    if (read(fd, *IDa, LenA) != LenA)
    {
        fprintf(log, "Unable to receive all %lu bytes of IDA in MSG1_receive() "
                     "... EXITING\n",
                LenA);
        fflush(log);
        fclose(log);
        exitError("Unable to receive all bytes of IDA in MSG1_receive()");
    }
    LenMsg1 += LenA;

    // 3) Read Len( ID_B )  from the pipe    But on failure to read Len( ID_B ):
    if (read(fd, &LenB, LENSIZE) != LENSIZE)
    {
        fprintf(log, "Unable to receive all %lu bytes of Len(IDB) "
                     "in MSG1_receive() ... EXITING\n",
                LENSIZE);

        fflush(log);
        fclose(log);
        exitError("Unable to receive all bytes of LenB in MSG1_receive()");
    }
    LenMsg1 += LENSIZE;

    // 4) Allocate memory for ID_B    But on failure to allocate memory:
    *IDb = malloc(LenB);
    if (*IDb == NULL)
    {
        fprintf(log, "Out of Memory allocating %lu bytes for IDB in MSG1_receive() "
                     "... EXITING\n",
                LenB);
        fflush(log);
        fclose(log);
        exitError("Out of Memory allocating IDB in MSG1_receive()");
    }

    // Now, read IDb ... But on failure to read ID_B from the pipe
    if (read(fd, *IDb, LenB) != LenB)
    {
        fprintf(log, "Unable to receive all %lu bytes of IDB in MSG1_receive() "
                     "... EXITING\n",
                LenB);
        fflush(log);
        fclose(log);
        exitError("Unable to receive all bytes of IDB in MSG1_receive()");
    }
    LenMsg1 += LenB;

    // 5) Read Na   But on failure to read Na from the pipe
    if (read(fd, Na, NONCELEN) != NONCELEN)
    {
        fprintf(log, "Unable to receive all %lu bytes of Na "
                     "in MSG1_receive() ... EXITING\n",
                NONCELEN);

        fflush(log);
        fclose(log);
        exitError("Unable to receive all bytes of Na in MSG1_receive()");
    }
    LenMsg1 += NONCELEN;

    fprintf(log, "MSG1 ( %lu bytes ) has been received"
                 " on FD %d by MSG1_receive():\n",
            LenMsg1, fd);
    fflush(log);

    return;
}
//
//  ALL YOUR  CODE FORM  PREVIOUS PAs  and pLABs IS ABOVE THIS LINE


//***********************************************************************
// PA-04   Part  TWO
//***********************************************************************
/*  Use these static arrays from PA-01 earlier

static unsigned char   plaintext [ PLAINTEXT_LEN_MAX ] , // Temporarily store plaintext
                       ciphertext[ CIPHER_LEN_MAX    ] , // Temporarily store outcome of encryption
                       decryptext[ DECRYPTED_LEN_MAX ] ; // Temporarily store decrypted text

// above arrays being static to resolve runtime stack size issue.
// However, that makes the code non-reentrant for multithreaded application

*/

// Also, use this new one for your convenience
static unsigned char   ciphertext2[ CIPHER_LEN_MAX    ] ; // Temporarily store outcome of encryption

//-----------------------------------------------------------------------------
// Build a new Message #2 from the KDC to Amal
// Where Msg2 before encryption:  Ks || L(IDb) || IDb  || Na || L(TktCipher) || TktCipher
// All L() fields are size_t integers
// Set *msg2 to point at the newly built message
// Log milestone steps to the 'log' file for debugging purposes
// Returns the size (in bytes) of the encrypted (using Ka) Message #2

size_t MSG2_new( FILE *log , uint8_t **msg2, const myKey_t *Ka , const myKey_t *Kb ,
                   const myKey_t *Ks , const char *IDa , const char *IDb  , Nonce_t *Na )
{

    size_t LenMsg2  ;

    //  Check against any NULL pointers in the arguments
    if (!log || !msg2 || !Ka || !Kb || !Ks || !IDa || !IDb || !Na)
        exitError("MSG2_new() received a NULL pointer");

    size_t LenA = strlen( IDa ) + 1;    //  number of bytes in IDa
    size_t LenB = strlen( IDb ) + 1;    //  number of bytes in IDb
    uint8_t *p;

    fprintf( log, "KDC: created this session key Ks { Key , IV } (%lu Bytes ) is:\n", KEYSIZE);
    BIO_dump_indent_fp( log, Ks, KEYSIZE, 4);
    fprintf( log, "\n");

    //---------------------------------------------------------------------------------------
    // Construct TktPlain = { Ks  || L(IDa)  || IDa }
    // in the global scratch buffer plaintext[]

    p = plaintext;

    memcpy( p, Ks, KEYSIZE);
    p += KEYSIZE;
    memcpy( p, &LenA, LENSIZE);
    p += LENSIZE;
    memcpy( p, IDa, LenA);
    p += LenA;

    size_t lenTicketPlaintext = p - plaintext;

    fprintf( log, "Plaintext Ticket (%lu Bytes) is\n", lenTicketPlaintext);
    BIO_dump_indent_fp( log, plaintext, lenTicketPlaintext, 4);
    fprintf( log, "\n");


    // Use that global array as a scratch buffer for building the plaintext of the ticket
    // Compute its encrypted version in the global scratch buffer ciphertext[]

    // Now, set TktCipher = encrypt( Kb , plaintext );
    // Store the result in the global scratch buffer ciphertext[]

    size_t lenTicketCipher = encrypt( plaintext, lenTicketPlaintext, Kb->key, Kb->iv, ciphertext);

    //---------------------------------------------------------------------------------------
    // Construct the rest of Message 2 then encrypt it using Ka
    // MSG2 plain = {  Ks || L(IDb) || IDb  ||  Na || L(TktCipher) || TktCipher }

    // Fill in Msg2 Plaintext:  Ks || L(IDb) || IDb  ||  Na || lenTktCipher) || TktCipher
    // Reuse that global array plaintext[] as a scratch buffer for building the plaintext of the MSG2

    p = plaintext;

    memcpy( p, Ks, KEYSIZE);
    p += KEYSIZE;
    memcpy( p, &LenB, LENSIZE);
    p += LENSIZE;
    memcpy( p, IDb, LenB);
    p += LenB;
    memcpy( p, Na, NONCELEN);
    p += NONCELEN;
    memcpy( p, &lenTicketCipher, LENSIZE);
    p += LENSIZE;
    memcpy( p, ciphertext, lenTicketCipher);
    p += lenTicketCipher;

    size_t LenMsg2Plain = p - plaintext;

    // Now, encrypt Message 2 using Ka.
    // Use the global scratch buffer ciphertext2[] to collect the results

    LenMsg2 = encrypt( plaintext, LenMsg2Plain, Ka->key, Ka->iv, ciphertext2);

    // allocate memory on behalf of the caller for a copy of MSG2 ciphertext

    *msg2 = malloc( LenMsg2 );
    if (*msg2 == NULL)
    {
        fprintf( log, "Out of Memory allocating %lu bytes for MSG2 in MSG2_new() "
                      "... EXITING\n", LenMsg2);
        fflush( log );
        fclose( log );
        exitError("Memory Allocation for msg2 failed");
    }

    // Copy the encrypted ciphertext to Caller's msg2 buffer.

    memcpy( *msg2, ciphertext2, LenMsg2);

    fprintf( log , "The following Encrypted MSG2 ( %lu bytes ) has been"
                   " created by MSG2_new():  \n" ,  LenMsg2  ) ;
    BIO_dump_indent_fp( log , *msg2 ,  LenMsg2  , 4 ) ;    fprintf( log , "\n" ) ;

    fprintf( log ,"This is the content of MSG2 ( %lu Bytes ) before Encryption:\n" ,  LenMsg2Plain );
    fprintf( log ,"    Ks { key + IV } (%lu Bytes) is:\n" , KEYSIZE );
    BIO_dump_indent_fp ( log ,  Ks  ,  KEYSIZE  , 4 ) ;  fprintf( log , "\n") ;

    fprintf( log ,"    IDb (%lu Bytes) is:\n" , LenB);
    BIO_dump_indent_fp ( log ,  IDb  ,  LenB  , 4 ) ;  fprintf( log , "\n") ;

    fprintf( log ,"    Na (%lu Bytes) is:\n" , NONCELEN);
    BIO_dump_indent_fp ( log ,  Na  ,  NONCELEN  , 4 ) ;  fprintf( log , "\n") ;

    fprintf( log ,"    Encrypted Ticket (%lu Bytes) is\n" ,  lenTicketCipher );
    BIO_dump_indent_fp ( log ,  ciphertext  ,  lenTicketCipher  , 4 ) ;  fprintf( log , "\n") ;

    fflush( log ) ;

    return LenMsg2 ;

}

//-----------------------------------------------------------------------------
// Receive Message #2 by Amal from by the KDC
// Parse the incoming msg2 into the component fields
// *Ks, *IDb, *Na and TktCipher = Encr{ L(Ks) || Ks  || L(IDa)  || IDa }

void MSG2_receive( FILE *log , int fd , const myKey_t *Ka , myKey_t *Ks, char **IDb ,
                       Nonce_t *Na , size_t *lenTktCipher , uint8_t **tktCipher )
{

    //  Check against any NULL pointers in the arguments
    if (!log || fd < 0 || !Ka || !Ks || !IDb || !Na || !lenTktCipher || !tktCipher)
        exitError("MSG2_receive() received a NULL pointer");

    size_t LenMsg2 = 0, LenB;
    uint8_t *p;

    // 1) Read Len( MSG2 ) from the pipe ... But on failure to read Len( MSG2 ):
    if (read( fd, &LenMsg2, LENSIZE) != LENSIZE )
    {
        fprintf( log, "Unable to receive all %lu bytes of Len(MSG2) "
                      "in MSG2_receive() ... EXITING\n", LENSIZE);
        fflush( log );
        fclose( log );
        exitError("Unable to receive all bytes of Len(MSG2) in MSG2_receive()");
    }

    // 2) Make sure the encrypted MSG2 fits in the global scratch buffer ciphertext[]
    if (LenMsg2 > CIPHER_LEN_MAX)
    {
        fprintf( log, "Encrypted MSG2 ( %lu bytes ) is too large for the ciphertext buffer "
                      "in MSG2_receive() ... EXITING\n", LenMsg2);
        fflush( log );
        fclose( log );
        exitError("Encrypted MSG2 is too large in MSG2_receive()");
    }

    // 3) Read the encrypted MSG2 ... But on failure to read it from the pipe:
    if (read( fd, ciphertext, LenMsg2) != LenMsg2 )
    {
        fprintf( log, "Unable to receive all %lu bytes of the encrypted MSG2 "
                      "in MSG2_receive() ... EXITING\n", LenMsg2);
        fflush( log );
        fclose( log );
        exitError("Unable to receive all bytes of the encrypted MSG2 in MSG2_receive()");
    }

    fprintf( log ,"MSG2_receive() got the following Encrypted MSG2 ( %lu bytes ) Successfully\n"
                 , LenMsg2 );
    BIO_dump_indent_fp( log, ciphertext, LenMsg2, 4);
    fprintf( log, "\n");

    // Decrypt MSG2 using Amal's master key Ka
    decrypt( ciphertext, LenMsg2, Ka->key, Ka->iv, decryptext);

    // Parse MSG2:  Ks || L(IDb) || IDb  ||  Na || L(TktCipher) || TktCipher
    p = decryptext;

    memcpy( Ks, p, KEYSIZE);
    p += KEYSIZE;
    memcpy( &LenB, p, LENSIZE);
    p += LENSIZE;

    *IDb = malloc( LenB );
    if (*IDb == NULL)
    {
        fprintf( log, "Out of Memory allocating %lu bytes for IDB in MSG2_receive() "
                      "... EXITING\n", LenB);
        fflush( log );
        fclose( log );
        exitError("Out of Memory allocating IDB in MSG2_receive()");
    }

    memcpy( *IDb, p, LenB);
    p += LenB;
    memcpy( Na, p, NONCELEN);
    p += NONCELEN;
    memcpy( lenTktCipher, p, LENSIZE);
    p += LENSIZE;

    *tktCipher = malloc( *lenTktCipher );
    if (*tktCipher == NULL)
    {
        fprintf( log, "Out of Memory allocating %lu bytes for TktCipher in MSG2_receive() "
                      "... EXITING\n", *lenTktCipher);
        fflush( log );
        fclose( log );
        exitError("Out of Memory allocating TktCipher in MSG2_receive()");
    }

    memcpy( *tktCipher, p, *lenTktCipher);

}

//-----------------------------------------------------------------------------
// Build a new Message #3 from Amal to Basim
// MSG3 = {  L(TktCipher)  || TktCipher  ||  Na2  }
// No further encryption is done on MSG3
// Returns the size of Message #3  in bytes

size_t MSG3_new( FILE *log , uint8_t **msg3 , const size_t lenTktCipher , const uint8_t *tktCipher,
                   const Nonce_t *Na2 )
{

    size_t    LenMsg3 ;

    //  Check against any NULL pointers in the arguments
    if (!log || !msg3 || !lenTktCipher || !tktCipher || !Na2)
        exitError("MSG3_new() received a NULL pointer");

    LenMsg3 = LENSIZE + lenTktCipher + NONCELEN;
    uint8_t *p;

    // Allocate memory for msg3. MUST always check malloc() did not fail
    *msg3 = malloc( LenMsg3 );
    if (*msg3 == NULL)
    {
        fprintf( log, "Out of Memory allocating %lu bytes for MSG3 in MSG3_new() "
                      "... EXITING\n", LenMsg3);
        fflush( log );
        fclose( log );
        exitError("Memory Allocation for msg3 failed");
    }

    // Fill in Msg3:  L(TktCipher)  ||  TktCipher  ||  Na2
    p = *msg3;

    memcpy( p, &lenTktCipher, LENSIZE);
    p += LENSIZE;
    memcpy( p, tktCipher, lenTktCipher);
    p += lenTktCipher;
    memcpy( p, Na2, NONCELEN);

    fprintf( log , "The following MSG3 ( %lu bytes ) has been created by "
                   "MSG3_new ():\n" , LenMsg3 ) ;
    BIO_dump_indent_fp( log , *msg3 , LenMsg3 , 4 ) ;    fprintf( log , "\n" ) ;
    fflush( log ) ;

    return( LenMsg3 ) ;

}

//-----------------------------------------------------------------------------
// Receive Message #3 by Basim from Amal
// Parse the incoming msg3 into its components Ks , IDa , and Na2
// The buffers for Kb, Ks, and Na2 are pre-created by the caller
// The value of Kb is set by the caller
// The buffer for IDA is to be allocated here into *IDa

void MSG3_receive( FILE *log , int fd , const myKey_t *Kb , myKey_t *Ks , char **IDa , Nonce_t *Na2 )
{

    //  Check against any NULL pointers in the arguments
    if (!log || fd < 0 || !Kb || !Ks || !IDa || !Na2)
        exitError("MSG3_receive() received a NULL pointer");

    size_t lenTktCipher = 0, lenTktPlain, LenA;
    uint8_t *p;

    // Read in the components of Msg3:  L(TktCipher)  ||  TktCipher  ||  Na2

    // 1) Read L(TktCipher) from the pipe ... But on failure to read L(TktCipher):
    if (read( fd, &lenTktCipher, LENSIZE) != LENSIZE )
    {
        fprintf( log, "Unable to receive all %lu bytes of L(TktCipher) "
                      "in MSG3_receive() ... EXITING\n", LENSIZE);
        fflush( log );
        fclose( log );
        exitError("Unable to receive all bytes of L(TktCipher) in MSG3_receive()");
    }

    // 2) Make sure the ticket fits in the global scratch buffer ciphertext[]
    if (lenTktCipher > CIPHER_LEN_MAX)
    {
        fprintf( log, "TktCipher ( %lu bytes ) is too large for the ciphertext buffer "
                      "in MSG3_receive() ... EXITING\n", lenTktCipher);
        fflush( log );
        fclose( log );
        exitError("TktCipher is too large in MSG3_receive()");
    }

    // 3) Read TktCipher ... But on failure to read TktCipher from the pipe:
    if (read( fd, ciphertext, lenTktCipher) != lenTktCipher )
    {
        fprintf( log, "Unable to receive all %lu bytes of TktCipher "
                      "in MSG3_receive() ... EXITING\n", lenTktCipher);
        fflush( log );
        fclose( log );
        exitError("Unable to receive all bytes of TktCipher in MSG3_receive()");
    }

    // 4) Read Na2 ... But on failure to read Na2 from the pipe:
    if (read( fd, Na2, NONCELEN) != NONCELEN )
    {
        fprintf( log, "Unable to receive all %lu bytes of Na2 "
                      "in MSG3_receive() ... EXITING\n", NONCELEN);
        fflush( log );
        fclose( log );
        exitError("Unable to receive all bytes of Na2 in MSG3_receive()");
    }

    fprintf( log ,"The following Encrypted TktCipher ( %lu bytes ) was received by MSG3_receive()\n"
                 , lenTktCipher  );
    BIO_dump_indent_fp( log , ciphertext , lenTktCipher , 4 ) ;   fprintf( log , "\n");
    fflush( log ) ;

    // Decrypt the ticket using Basim's master key Kb
    lenTktPlain = decrypt( ciphertext, lenTktCipher, Kb->key, Kb->iv, decryptext);

    fprintf( log ,"Here is the Decrypted Ticket ( %lu bytes ) in MSG3_receive():\n" , lenTktPlain ) ;
    BIO_dump_indent_fp( log , decryptext , lenTktPlain , 4 ) ;   fprintf( log , "\n");
    fflush( log ) ;

    // Parse the decrypted ticket:  TktPlain = { Ks  || L(IDa)  || IDa }
    p = decryptext;

    memcpy( Ks, p, KEYSIZE);
    p += KEYSIZE;
    memcpy( &LenA, p, LENSIZE);
    p += LENSIZE;

    *IDa = malloc( LenA );
    if (*IDa == NULL)
    {
        fprintf( log, "Out of Memory allocating %lu bytes for IDA in MSG3_receive() "
                      "... EXITING\n", LenA);
        fflush( log );
        fclose( log );
        exitError("Out of Memory allocating IDA in MSG3_receive()");
    }

    memcpy( *IDa, p, LenA);

}

//-----------------------------------------------------------------------------
// Build a new Message #4 from Basim to Amal
// MSG4 = Encrypt( Ks ,  { fNa2 ||  Nb }   )
// A new buffer for *msg4 is allocated here
// All other arguments have been initialized by caller

// Returns the size of Message #4 after being encrypted by Ks in bytes

size_t  MSG4_new( FILE *log , uint8_t **msg4, const myKey_t *Ks , Nonce_t *fNa2 , Nonce_t *Nb )
{

    size_t LenMsg4 ;

    //  Check against any NULL pointers in the arguments
    if (!log || !msg4 || !Ks || !fNa2 || !Nb)
        exitError("MSG4_new() received a NULL pointer");

    // Construct MSG4 Plaintext = { f(Na2)  ||  Nb }
    // Use the global scratch buffer plaintext[] for MSG4 plaintext and fill it in with component values
    uint8_t *p = plaintext;

    memcpy( p, fNa2, NONCELEN);
    p += NONCELEN;
    memcpy( p, Nb, NONCELEN);
    p += NONCELEN;

    size_t LenMsg4Plain = p - plaintext;

    // Now, encrypt MSG4 plaintext using the session key Ks;
    // Use the global scratch buffer ciphertext[] to collect the result. Make sure it fits.
    LenMsg4 = encrypt( plaintext, LenMsg4Plain, Ks->key, Ks->iv, ciphertext);

    // Now allocate a buffer for the caller, and copy the encrypted MSG4 to it
    *msg4 = malloc( LenMsg4 ) ;
    if (*msg4 == NULL)
    {
        fprintf( log, "Out of Memory allocating %lu bytes for MSG4 in MSG4_new() "
                      "... EXITING\n", LenMsg4);
        fflush( log );
        fclose( log );
        exitError("Memory Allocation for msg4 failed");
    }

    memcpy( *msg4, ciphertext, LenMsg4);

    fprintf( log , "The following Encrypted MSG4 ( %lu bytes ) has been"
                   " created by MSG4_new ():  \n" , LenMsg4 ) ;
    BIO_dump_indent_fp( log , *msg4 , LenMsg4 , 4 ) ;
    fprintf( log, "\n");
    fflush( log );

    return LenMsg4 ;

}

//-----------------------------------------------------------------------------
// Receive Message #4 by Amal from Basim
// Parse the incoming encrypted msg4 into the values rcvd_fNa2 and Nb

void  MSG4_receive( FILE *log , int fd , const myKey_t *Ks , Nonce_t *rcvd_fNa2 , Nonce_t *Nb )
{

    //  Check against any NULL pointers in the arguments
    if (!log || fd < 0 || !Ks || !rcvd_fNa2 || !Nb)
        exitError("MSG4_receive() received a NULL pointer");

    size_t LenMsg4;
    uint8_t *p;

    // 1) Read Len( MSG4 ) from the pipe ... But on failure to read Len( MSG4 ):
    if (read( fd, &LenMsg4, LENSIZE) != LENSIZE )
    {
        fprintf( log, "Unable to receive all %lu bytes of Len(MSG4) "
                      "in MSG4_receive() ... EXITING\n", LENSIZE);
        fflush( log );
        fclose( log );
        exitError("Unable to receive all bytes of Len(MSG4) in MSG4_receive()");
    }

    // 2) Make sure the encrypted MSG4 fits in the global scratch buffer ciphertext[]
    if (LenMsg4 > CIPHER_LEN_MAX)
    {
        fprintf( log, "Encrypted MSG4 ( %lu bytes ) is too large for the ciphertext buffer "
                      "in MSG4_receive() ... EXITING\n", LenMsg4);
        fflush( log );
        fclose( log );
        exitError("Encrypted MSG4 is too large in MSG4_receive()");
    }

    // 3) Read the encrypted MSG4 ... But on failure to read it from the pipe:
    if (read( fd, ciphertext, LenMsg4) != LenMsg4 )
    {
        fprintf( log, "Unable to receive all %lu bytes of the encrypted MSG4 "
                      "in MSG4_receive() ... EXITING\n", LenMsg4);
        fflush( log );
        fclose( log );
        exitError("Unable to receive all bytes of the encrypted MSG4 in MSG4_receive()");
    }

    fprintf( log, "The following Encrypted MSG4 ( %lu bytes ) was received:\n", LenMsg4);
    BIO_dump_indent_fp( log, ciphertext, LenMsg4, 4);
    fprintf( log, "\n\n");
    fflush( log );

    // Decrypt MSG4 using the session key Ks
    decrypt( ciphertext, LenMsg4, Ks->key, Ks->iv, decryptext);

    // Parse MSG4:  f(Na2)  ||  Nb
    p = decryptext;

    memcpy( rcvd_fNa2, p, NONCELEN);
    p += NONCELEN;
    memcpy( Nb, p, NONCELEN);

}

//-----------------------------------------------------------------------------
// Build a new Message #5 from Amal to Basim
// A new buffer for *msg5 is allocated here
// MSG5 = Encr( Ks  ,  { fNb }  )
// All other arguments have been initialized by caller
// Returns the size of Message #5  in bytes

size_t  MSG5_new( FILE *log , uint8_t **msg5, const myKey_t *Ks ,  Nonce_t *fNb )
{
    size_t  LenMSG5cipher  ;

    //  Check against any NULL pointers in the arguments
    if (!log || !msg5 || !Ks || !fNb)
        exitError("MSG5_new() received a NULL pointer");

    // Construct MSG5 Plaintext  = {  f(Nb)  }
    // Use the global scratch buffer plaintext[] for MSG5 plaintext. Make sure it fits

    uint8_t *p = plaintext;

    memcpy( p, fNb, NONCELEN);

    // Now, encrypt( Ks , {plaintext} );
    // Use the global scratch buffer ciphertext[] to collect result. Make sure it fits.

    LenMSG5cipher = encrypt( plaintext, NONCELEN, Ks->key, Ks->iv, ciphertext);

    // Now allocate a buffer for the caller, and copy the encrypted MSG5 to it
    *msg5 = malloc( LenMSG5cipher ) ;
    if (*msg5 == NULL)
    {
        fprintf( log, "Out of Memory allocating %lu bytes for MSG5 in MSG5_new() "
                      "... EXITING\n", LenMSG5cipher);
        fflush( log );
        fclose( log );
        exitError("Memory Allocation for msg5 failed");
    }

    memcpy( *msg5, ciphertext, LenMSG5cipher);

    fprintf( log , "The following Encrypted MSG5 ( %lu bytes ) has been"
                   " created by MSG5_new ():  \n" , LenMSG5cipher ) ;
    BIO_dump_indent_fp( log , *msg5 , LenMSG5cipher , 4 ) ;    fprintf( log , "\n" ) ;
    fflush( log ) ;

    return LenMSG5cipher ;

}

//-----------------------------------------------------------------------------
// Receive Message 5 by Basim from Amal
// Parse the incoming msg5 into the value fNb

void  MSG5_receive( FILE *log , int fd , const myKey_t *Ks , Nonce_t *fNb )
{

    size_t    LenMSG5cipher ;

    //  Check against any NULL pointers in the arguments
    if (!log || fd < 0 || !Ks || !fNb)
        exitError("MSG5_receive() received a NULL pointer");

    // Read Len( Msg5 ) followed by reading Msg5 itself
    // Always make sure read() and write() succeed
    // Use the global scratch buffer ciphertext[] to receive encrypted MSG5.
    // Make sure it fits.

    // 1) Read Len( MSG5 ) from the pipe ... But on failure to read Len( MSG5 ):
    if (read( fd, &LenMSG5cipher, LENSIZE) != LENSIZE )
    {
        fprintf( log, "Unable to receive all %lu bytes of Len(MSG5) "
                      "in MSG5_receive() ... EXITING\n", LENSIZE);
        fflush( log );
        fclose( log );
        exitError("Unable to receive all bytes of Len(MSG5) in MSG5_receive()");
    }

    // 2) Make sure the encrypted MSG5 fits in the global scratch buffer ciphertext[]
    if (LenMSG5cipher > CIPHER_LEN_MAX)
    {
        fprintf( log, "Encrypted MSG5 ( %lu bytes ) is too large for the ciphertext buffer "
                      "in MSG5_receive() ... EXITING\n", LenMSG5cipher);
        fflush( log );
        fclose( log );
        exitError("Encrypted MSG5 is too large in MSG5_receive()");
    }

    // 3) Read the encrypted MSG5 ... But on failure to read it from the pipe:
    if (read( fd, ciphertext, LenMSG5cipher) != LenMSG5cipher )
    {
        fprintf( log, "Unable to receive all %lu bytes of the encrypted MSG5 "
                      "in MSG5_receive() ... EXITING\n", LenMSG5cipher);
        fflush( log );
        fclose( log );
        exitError("Unable to receive all bytes of the encrypted MSG5 in MSG5_receive()");
    }

    fprintf( log ,"The following Encrypted MSG5 ( %lu bytes ) has been received:\n" , LenMSG5cipher );
    BIO_dump_indent_fp( log, ciphertext, LenMSG5cipher, 4);
    fprintf( log, "\n");
    fflush( log );

    // Now, Decrypt MSG5 using Ks
    // Use the global scratch buffer decryptext[] to collect the results of decryption
    // Make sure it fits

    decrypt( ciphertext, LenMSG5cipher, Ks->key, Ks->iv, decryptext);

    // Parse MSG5 into its components f( Nb )

    uint8_t *p = decryptext;

    memcpy( fNb, p, NONCELEN);

}

//-----------------------------------------------------------------------------
// Utility to compute r = F( n ) for Nonce_t objects
// For our purposes, F( n ) = ( n + 1 ) mod  2^b
// where b = number of bits in a Nonce_t object
// The value of the nonces are interpretted as BIG-Endian unsigned integers
void     fNonce( Nonce_t r , Nonce_t n )
{
    r[0] = htonl( ntohl( n[0] ) + 1);
    // Note that the nonces are store in Big-Endian byte order
    // This affects how you do arithmetice on the noces, e.g. when you add 1
}
