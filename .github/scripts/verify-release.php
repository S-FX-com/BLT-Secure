<?php
/**
 * Verify a release zip against its .sig using the public key EMBEDDED IN
 * THE ZIP (CI gate; also handy for a manual check of a downloaded release).
 *
 * Usage: php .github/scripts/verify-release.php build/blt-secure-1.2.3.zip [build/blt-secure-1.2.3.zip.sig]
 *
 * Reads blt-secure/includes/class-release-signature.php out of the zip,
 * extracts Blt_Secure_Release_Signature::PUBLIC_KEY, and verifies the
 * detached signature with it. This proves three things at once: the zip is
 * signed, the signing secret matches the key clients will trust, and the
 * embedded key is not the placeholder. Exits 1 on any failure.
 *
 * @package Blt_Secure
 */

if ( PHP_SAPI !== 'cli' ) {
	exit( 1 );
}

define( 'ABSPATH', __DIR__ . '/' ); // So the class file loads outside WordPress.
require_once dirname( __DIR__, 2 ) . '/includes/class-release-signature.php';

if ( ! class_exists( 'WP_Error' ) ) {
	/**
	 * Minimal WP_Error stand-in for the CLI.
	 */
	class WP_Error { // phpcs:ignore Generic.Files.OneObjectStructurePerFile.MultipleFound
		/**
		 * Message.
		 *
		 * @var string
		 */
		public $message;

		/**
		 * Constructor.
		 *
		 * @param string $code    Code.
		 * @param string $message Message.
		 */
		public function __construct( $code = '', $message = '' ) {
			$this->message = $code . ': ' . $message;
		}

		/**
		 * Message.
		 *
		 * @return string
		 */
		public function get_error_message() {
			return $this->message;
		}
	}
}
if ( ! function_exists( '__' ) ) {
	/**
	 * i18n stand-in.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	function __( $text ) { // phpcs:ignore
		return $text;
	}
}

$blt_zip = isset( $argv[1] ) ? $argv[1] : '';
$blt_sig = isset( $argv[2] ) ? $argv[2] : $blt_zip . '.sig';

if ( '' === $blt_zip || ! is_file( $blt_zip ) || ! is_file( $blt_sig ) ) {
	fwrite( STDERR, "Usage: verify-release.php <zip> [sig]\n" );
	exit( 1 );
}

$blt_archive = new ZipArchive();
if ( true !== $blt_archive->open( $blt_zip ) ) {
	fwrite( STDERR, "Cannot open {$blt_zip}.\n" );
	exit( 1 );
}
$blt_class = $blt_archive->getFromName( 'blt-secure/includes/class-release-signature.php' );
$blt_archive->close();
if ( ! is_string( $blt_class ) || 1 !== preg_match( "/const PUBLIC_KEY = '([^']*)';/", $blt_class, $blt_m ) ) {
	fwrite( STDERR, "The zip does not embed Blt_Secure_Release_Signature::PUBLIC_KEY.\n" );
	exit( 1 );
}
$blt_public = $blt_m[1];

if ( null === Blt_Secure_Release_Signature::decode_public_key( $blt_public ) ) {
	fwrite( STDERR, "The embedded public key is the placeholder (or malformed). Run the key ceremony and embed the real key before releasing.\n" );
	exit( 1 );
}

$blt_signature = Blt_Secure_Release_Signature::decode_signature( (string) file_get_contents( $blt_sig ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
$blt_result    = Blt_Secure_Release_Signature::verify_file( $blt_zip, $blt_signature, $blt_public );
if ( true !== $blt_result ) {
	fwrite( STDERR, 'Signature check failed: ' . $blt_result->get_error_message() . "\n" );
	exit( 1 );
}

echo "OK: {$blt_zip} is signed by the embedded release key.\n";
