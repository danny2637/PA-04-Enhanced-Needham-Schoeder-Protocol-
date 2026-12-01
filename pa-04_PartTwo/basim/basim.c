/*----------------------------------------------------------------------------
pa-04_PartTwo:  Intro to Enhanced Needham-Schroeder Key-Exchange with TWO-way Authentication

FILE:   basim.c     SKELETON

Written By:
     1- Samuel George
	 2- Danny Ramos
Submitted on:
     December 1, 2026
----------------------------------------------------------------------------*/

#include <linux/random.h>
#include <time.h>
#include <stdlib.h>

#include "../myCrypto.h"

// Generate random nonces for Basim
void  getNonce4Basim( int which , Nonce_t  value )
{
	// Normally we generate random nonces using
	// RAND_bytes( (unsigned char *) value , NONCELEN  );
	// However, for grading purpose, we will use fixed values

	switch ( which )
	{
		case 1:		// the first and Only nonce
			value[0] = 0x66778899 ;
			break ;

		default:	// Invalid agrument. Must be either 1 or 2
			fprintf( stderr , "\n\nBasim trying to create an Invalid nonce\n exiting\n\n");
			exit(-1);
	}
}

//*************************************
// The Main Loop
//*************************************
int main ( int argc , char * argv[] )
{
        int       fd_A2B , fd_B2A   ;
    FILE     *log ;

    char *developerName = "Code by George & Ramos" ;

    fprintf( stdout , "Starting Basim's     %s\n" , developerName ) ;

    if( argc < 3 )
    {
        printf("\nMissing command-line file descriptors: %s <getFr. Amal> "
               "<sendTo Amal>\n\n", argv[0]) ;
        exit(-1) ;
    }

    fd_A2B    = atoi( argv[1] ) ;  // Read from Amal   File Descriptor
    fd_B2A    = atoi( argv[2] ) ;  // Send to   Amal   File Descriptor

    log = fopen("basim/logBasim.txt" , "w" );
    if( ! log )
    {
        fprintf( stderr , "Basim's %s. Could not create log file\n" , developerName ) ;
        exit(-1) ;
    }

    BANNER( log ) ;
    fprintf( log , "Starting Basim\n"  ) ;
    BANNER( log ) ;

    fprintf( log , "\n<readFr. Amal> FD=%d , <sendTo Amal> FD=%d\n\n" , fd_A2B , fd_B2A );

    // Get Basim's master keys with the KDC
    myKey_t   Kb ;    // Basim's master key with the KDC

    // Use  getKeyFromFile( "basim/basimKey.bin" , .... ) )
    if (! getKeyFromFile( "basim/basimKey.bin", &Kb))
    {
        fprintf( stderr, "\nCould not get Basim's Master Key & IV.\n");
        fprintf( log, "\nCould not get Basim's Master Key & IV.\n");
        fclose( log ) ;
        exit(-1);
    }
	// On failure, print "\nCould not get Basim's Masker key & IV.\n" to both  stderr and the Log file
	// and exit(-1)
    fprintf(log, "Basim has this Master Kb { key , IV }\n");
	// On success, print "Basim has this Master Kb { key , IV }\n" to the Log file
    BIO_dump_indent_fp( log, Kb.key, SYMMETRIC_KEY_LEN, 4);
	// BIO_dump the Key IV indented 4 spaces to the righ
    fprintf( log , "\n" );
	// BIO_dump the IV indented 4 spaces to the righ
    BIO_dump_indent_fp( log, Kb.iv, INITVECTOR_LEN, 4);
    fprintf( log, "\n" );


    // Get Basim's pre-created Nonces: Nb
	Nonce_t   Nb;

	// Use getNonce4Basim () to get Basim's 1st and only nonce into Nb
    getNonce4Basim( 1, Nb);
    fprintf( log , "Basim will use this Nonce:  Nb\n"  ) ;
    BIO_dump_indent_fp( log, Nb, NONCELEN, 4);

	// BIO_dump Nb indented 4 spaces to the righ
    fprintf( log , "\n" );

    fflush( log ) ;



    // Your code from pa-04_PartOne IS ABOVE THIS



    //*************************************
    // Receive  & Process   Message 3
    //*************************************
    // PA-04 Part Two
    BANNER( log ) ;
    fprintf( log , "         MSG3 Receive\n");
    BANNER( log ) ;

    myKey_t  Ks;
    char    *IDa;
    Nonce_t  Na2;

    MSG3_receive( log , fd_A2B , &Kb , &Ks , &IDa , &Na2 );

    fprintf( log , "Basim received Message 3 from Amal with the following content:\n" );
    fprintf( log , "    Ks { Key , IV } (%lu Bytes ) is:\n" , KEYSIZE );
    BIO_dump_indent_fp( log , &Ks , KEYSIZE , 4 );
    fprintf( log , "\n" );

    fprintf( log , "    IDa = '%s'\n" , IDa );
    fprintf( log , "    Na2 ( %lu Bytes ) is:\n" , NONCELEN );
    BIO_dump_indent_fp( log , Na2 , NONCELEN , 4 );
    fprintf( log , "\n" );
    fflush( log );


    //*************************************
    // Construct & Send    Message 4
    //*************************************
    // PA-04 Part Two
    BANNER( log ) ;
    fprintf( log , "         MSG4 New\n");
    BANNER( log ) ;

    Nonce_t  fNa2;
    fNonce( fNa2, Na2 );

    fprintf( log, "Basim is sending this f( Na2 ) in MSG4:\n" );
    BIO_dump_indent_fp( log , fNa2 , NONCELEN , 4 );
    fprintf( log , "\n" );

    fprintf( log, "Basim is sending this nonce Nb in MSG4:\n" );
    BIO_dump_indent_fp( log , Nb , NONCELEN , 4 );
    fprintf( log , "\n" );

    uint8_t *msg4;
    size_t   LenMsg4 = MSG4_new( log , &msg4 , &Ks , &fNa2 , &Nb );

    if ( write( fd_B2A, &LenMsg4, LENSIZE ) != LENSIZE  || write( fd_B2A, msg4, LenMsg4 ) != LenMsg4 )
    {
        fprintf( log , "Unable to send MSG4 to Amal ... EXITING\n" );
        fclose( log ) ;   exitError( "Unable to send MSG4 to Amal" );
    }
    fprintf( log , "Basim Sent the above MSG4 to Amal\n\n" );
    fflush( log );
    free( msg4 );

    //*************************************
    // Receive   & Process Message 5
    //*************************************
    // PA-04 Part Two
    BANNER( log ) ;
    fprintf( log , "         MSG5 Receive\n");
    BANNER( log ) ;

    // Basim computes f( Nb ) himself and compares it to what Amal sends back
    Nonce_t  expected_fNb , rcvd_fNb;
    fNonce( expected_fNb , Nb );

    fprintf( log , "Basim is expecting back this f( Nb ) in MSG5:\n" );
    BIO_dump_indent_fp( log , expected_fNb , NONCELEN , 4 );
    fprintf( log , "\n" );

    MSG5_receive( log , fd_A2B , &Ks , &rcvd_fNb );

    fprintf( log , "Basim received Message 5 from Amal with this f( Nb ): >>>> %s\n" ,
             memcmp( expected_fNb , rcvd_fNb , NONCELEN ) == 0 ? "VALID" : "INVALID" );
    BIO_dump_indent_fp( log , rcvd_fNb , NONCELEN , 4 );
    fprintf( log , "\n" );
    fflush( log );

    //*************************************
    // Final Clean-Up
    //*************************************
end_:
    fprintf( log , "\nBasim has terminated normally. Goodbye\n" ) ;
    fclose( log ) ;

    return 0 ;
}
