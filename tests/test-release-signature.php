<?php
/**
 * Release-signature verification and the signed-update download guard.
 *
 * @package Blt_Secure
 */

use PHPUnit\Framework\TestCase;

/**
 * Blt_Secure_Release_Signature against a throwaway key pair.
 */
class Test_Release_Signature extends TestCase {

	/**
	 * Base64 public key.
	 *
	 * @var string
	 */
	private static $public;

	/**
	 * Raw secret key.
	 *
	 * @var string
	 */
	private static $secret;

	public static function setUpBeforeClass(): void {
		if ( ! function_exists( 'sodium_crypto_sign_keypair' ) ) {
			self::markTestSkipped( 'sodium unavailable' );
		}
		$pair         = sodium_crypto_sign_keypair();
		self::$public = base64_encode( sodium_crypto_sign_publickey( $pair ) );
		self::$secret = sodium_crypto_sign_secretkey( $pair );
	}

	private function sign( $bytes ) {
		return sodium_crypto_sign_detached( $bytes, self::$secret );
	}

	public function test_embedded_key_is_a_real_key_after_the_ceremony() {
		// The ceremony ran on 2026-12-28: the literal is a 32-byte Ed25519 key.
		$this->assertNotSame( 'REPLACE-WITH-RELEASE-PUBLIC-KEY', Blt_Secure_Release_Signature::PUBLIC_KEY );
		$this->assertFalse( Blt_Secure_Release_Signature::key_is_placeholder() );
		$this->assertSame( 32, strlen( Blt_Secure_Release_Signature::decode_public_key() ) );
	}

	public function test_decode_public_key_rejects_wrong_length_zeros_and_garbage() {
		$this->assertNull( Blt_Secure_Release_Signature::decode_public_key( base64_encode( str_repeat( 'a', 31 ) ) ) );
		$this->assertNull( Blt_Secure_Release_Signature::decode_public_key( base64_encode( str_repeat( "\0", 32 ) ) ) );
		$this->assertNull( Blt_Secure_Release_Signature::decode_public_key( 'not base64!!' ) );
		$this->assertNull( Blt_Secure_Release_Signature::decode_public_key( '' ) );
		$this->assertSame( 32, strlen( Blt_Secure_Release_Signature::decode_public_key( self::$public ) ) );
		$this->assertSame( 32, strlen( Blt_Secure_Release_Signature::decode_public_key( "  " . self::$public . "\n" ) ) );
	}

	public function test_decode_signature_accepts_base64_of_64_bytes_only() {
		$sig = $this->sign( 'x' );
		$this->assertSame( $sig, Blt_Secure_Release_Signature::decode_signature( base64_encode( $sig ) . "\n" ) );
		$this->assertNull( Blt_Secure_Release_Signature::decode_signature( base64_encode( substr( $sig, 1 ) ) ) );
		$this->assertNull( Blt_Secure_Release_Signature::decode_signature( '' ) );
		$this->assertNull( Blt_Secure_Release_Signature::decode_signature( '<html>404</html>' ) );
		$this->assertNull( Blt_Secure_Release_Signature::decode_signature( str_repeat( 'A', 400 ) ) );
	}

	public function test_valid_signature_is_accepted() {
		$zip = random_bytes( 4096 );
		$this->assertTrue( Blt_Secure_Release_Signature::verify_bytes( $zip, $this->sign( $zip ), self::$public ) );
	}

	public function test_flipped_byte_is_rejected() {
		$zip      = random_bytes( 4096 );
		$sig      = $this->sign( $zip );
		$tampered = $zip;
		$tampered[100] = chr( ord( $tampered[100] ) ^ 0x01 );
		$result        = Blt_Secure_Release_Signature::verify_bytes( $tampered, $sig, self::$public );
		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'blt_secure_sig_invalid', $result->get_error_code() );
	}

	public function test_signature_from_another_key_is_rejected() {
		$zip   = random_bytes( 512 );
		$other = sodium_crypto_sign_keypair();
		$sig   = sodium_crypto_sign_detached( $zip, sodium_crypto_sign_secretkey( $other ) );
		$this->assertSame( 'blt_secure_sig_invalid', Blt_Secure_Release_Signature::verify_bytes( $zip, $sig, self::$public )->get_error_code() );
	}

	public function test_missing_or_malformed_signature_is_rejected() {
		$zip = random_bytes( 512 );
		$this->assertSame( 'blt_secure_sig_missing', Blt_Secure_Release_Signature::verify_bytes( $zip, null, self::$public )->get_error_code() );
		$this->assertSame( 'blt_secure_sig_missing', Blt_Secure_Release_Signature::verify_bytes( $zip, 'short', self::$public )->get_error_code() );
	}

	public function test_placeholder_key_fails_closed_even_with_a_valid_signature() {
		$zip = random_bytes( 512 );
		$sig = $this->sign( $zip );
		// Against the real embedded key a throwaway-key signature is simply invalid.
		$this->assertSame( 'blt_secure_sig_invalid', Blt_Secure_Release_Signature::verify_bytes( $zip, $sig )->get_error_code() );
		$this->assertSame( 'blt_secure_sig_placeholder_key', Blt_Secure_Release_Signature::verify_bytes( $zip, $sig, 'REPLACE-WITH-RELEASE-PUBLIC-KEY' )->get_error_code() );
		$this->assertSame( 'blt_secure_sig_placeholder_key', Blt_Secure_Release_Signature::verify_bytes( $zip, $sig, base64_encode( str_repeat( "\0", 32 ) ) )->get_error_code() );
	}

	public function test_no_sodium_fails_closed_before_anything_else() {
		$zip = random_bytes( 512 );
		$sig = $this->sign( $zip );
		$this->assertSame( 'blt_secure_sig_no_sodium', Blt_Secure_Release_Signature::verify_bytes( $zip, $sig, self::$public, false )->get_error_code() );
	}

	public function test_verify_file_reads_from_disk_and_rejects_unreadable() {
		$path = tempnam( sys_get_temp_dir(), 'bltsig' );
		$zip  = random_bytes( 2048 );
		file_put_contents( $path, $zip );
		$this->assertTrue( Blt_Secure_Release_Signature::verify_file( $path, $this->sign( $zip ), self::$public ) );
		file_put_contents( $path, $zip . 'x' );
		$this->assertSame( 'blt_secure_sig_invalid', Blt_Secure_Release_Signature::verify_file( $path, $this->sign( $zip ), self::$public )->get_error_code() );
		unlink( $path );
		$this->assertSame( 'blt_secure_sig_unreadable', Blt_Secure_Release_Signature::verify_file( $path, $this->sign( $zip ), self::$public )->get_error_code() );
	}

	public function test_sign_release_script_output_round_trips_through_the_verifier() {
		// The CI signer writes base64 + newline; the plugin's decoder must read it.
		$zip  = random_bytes( 1024 );
		$text = base64_encode( $this->sign( $zip ) ) . "\n";
		$this->assertTrue( Blt_Secure_Release_Signature::verify_bytes( $zip, Blt_Secure_Release_Signature::decode_signature( $text ), self::$public ) );
	}
}

/**
 * Blt_Secure_Updater::guard_package with the verification steps shimmed.
 */
class Test_Updater_Signed_Download extends TestCase {

	const ZIP_URL = 'https://github.com/S-FX-com/BLT-Secure/releases/download/v9.9.9/blt-secure-9.9.9.zip';
	const API_URL = 'https://api.github.com/repos/S-FX-com/BLT-Secure/releases/assets/111';

	/**
	 * Base64 public key.
	 *
	 * @var string
	 */
	private $public;

	/**
	 * Raw secret key.
	 *
	 * @var string
	 */
	private $secret;

	/**
	 * Temp files to remove.
	 *
	 * @var string[]
	 */
	private $files = array();

	protected function setUp(): void {
		if ( ! function_exists( 'sodium_crypto_sign_keypair' ) ) {
			$this->markTestSkipped( 'sodium unavailable' );
		}
		$pair         = sodium_crypto_sign_keypair();
		$this->public = base64_encode( sodium_crypto_sign_publickey( $pair ) );
		$this->secret = sodium_crypto_sign_secretkey( $pair );

		$GLOBALS['blt_test_http']            = array();
		$GLOBALS['blt_test_requests']        = array();
		$GLOBALS['blt_test_download']        = null;
		$GLOBALS['blt_test_deleted_files']   = array();
		$GLOBALS['blt_test_site_transients'] = array();
		$GLOBALS['blt_test_transients']      = array();
	}

	protected function tearDown(): void {
		foreach ( $this->files as $f ) {
			if ( is_file( $f ) ) {
				unlink( $f );
			}
		}
	}

	private function zip_file( $bytes ) {
		$path = tempnam( sys_get_temp_dir(), 'bltzip' );
		file_put_contents( $path, $bytes );
		$this->files[] = $path;
		return $path;
	}

	private function release_json( $with_sig = true ) {
		$assets = array(
			array(
				'name'                 => 'blt-secure-9.9.9.zip',
				'url'                  => self::API_URL,
				'browser_download_url' => self::ZIP_URL,
			),
		);
		if ( $with_sig ) {
			$assets[] = array(
				'name'                 => 'blt-secure-9.9.9.zip.sig',
				'url'                  => 'https://api.github.com/repos/S-FX-com/BLT-Secure/releases/assets/112',
				'browser_download_url' => self::ZIP_URL . '.sig',
			);
		}
		return array(
			'tag_name' => 'v9.9.9',
			'assets'   => $assets,
		);
	}

	private function queue( $code, $body ) {
		$GLOBALS['blt_test_http'][] = static function () use ( $code, $body ) {
			return array(
				'response' => array( 'code' => $code ),
				'body'     => $body,
				'headers'  => array(),
			);
		};
	}

	/**
	 * Run the guard with a real key: the embedded placeholder must be bypassed
	 * for the positive path, so the signature check is exercised through the
	 * verifier with the test key via a wrapper.
	 */
	private function guard_with_key( $package, $zip_bytes, $sig_text, $release = null, $hook_extra = array() ) {
		$this->queue( 200, wp_json_encode( null === $release ? $this->release_json() : $release ) );
		if ( null !== $sig_text ) {
			$this->queue( 200, $sig_text );
		}
		$GLOBALS['blt_test_download'] = $this->zip_file( $zip_bytes );
		return Blt_Secure_Updater::guard_package( false, $package, null, $hook_extra );
	}

	public function test_release_tag_comes_from_the_browser_url_or_the_transient() {
		$this->assertSame( 'v9.9.9', Blt_Secure_Updater::release_tag_for( self::ZIP_URL ) );
		$this->assertSame( 'v9.9.9', Blt_Secure_Updater::release_tag_for( self::ZIP_URL, '1.0.0' ), 'URL wins' );
		$this->assertSame( 'v1.2.3', Blt_Secure_Updater::release_tag_for( self::API_URL, '1.2.3' ) );
		$this->assertNull( Blt_Secure_Updater::release_tag_for( self::API_URL ) );
		$this->assertNull( Blt_Secure_Updater::release_tag_for( self::API_URL, 'main' ) );
	}

	public function test_new_version_is_read_from_the_update_transient() {
		$this->assertNull( Blt_Secure_Updater::new_version_from_transient( 'blt-secure/blt-secure.php' ) );
		$GLOBALS['blt_test_site_transients']['update_plugins'] = (object) array(
			'response' => array( 'blt-secure/blt-secure.php' => (object) array( 'new_version' => '1.2.3' ) ),
		);
		$this->assertSame( '1.2.3', Blt_Secure_Updater::new_version_from_transient( 'blt-secure/blt-secure.php' ) );
		$this->assertNull( Blt_Secure_Updater::new_version_from_transient( '' ) );
	}

	public function test_signature_asset_is_tied_to_the_exact_package_asset() {
		$asset = Blt_Secure_Updater::signature_asset( $this->release_json(), self::ZIP_URL );
		$this->assertSame( self::ZIP_URL . '.sig', $asset['browser'] );
		$this->assertStringEndsWith( '/assets/112', $asset['api'] );
		// Token path: the package is the API asset URL.
		$this->assertSame( $asset, Blt_Secure_Updater::signature_asset( $this->release_json(), self::API_URL ) );
		// Package not in this release, or no .sig asset: null.
		$this->assertNull( Blt_Secure_Updater::signature_asset( $this->release_json(), 'https://github.com/S-FX-com/BLT-Secure/releases/download/v9.9.9/other.zip' ) );
		$this->assertNull( Blt_Secure_Updater::signature_asset( $this->release_json( false ), self::ZIP_URL ) );
		$this->assertNull( Blt_Secure_Updater::signature_asset( array(), self::ZIP_URL ) );
		$this->assertNull( Blt_Secure_Updater::signature_asset( 'garbage', self::ZIP_URL ) );
	}

	public function test_other_plugins_packages_pass_through_untouched() {
		$this->assertFalse( Blt_Secure_Updater::guard_package( false, 'https://downloads.wordpress.org/plugin/akismet.zip' ) );
		$this->assertSame( 'kept', Blt_Secure_Updater::guard_package( 'kept', 'https://downloads.wordpress.org/plugin/akismet.zip' ) );
		$this->assertSame( array(), $GLOBALS['blt_test_requests'] );
	}

	public function test_source_archive_is_refused_and_noted() {
		$result = Blt_Secure_Updater::guard_package( false, 'https://api.github.com/repos/S-FX-com/BLT-Secure/zipball/v9.9.9' );
		$this->assertSame( 'blt_secure_source_archive', $result->get_error_code() );
		$this->assertSame( $result->get_error_message(), get_transient( Blt_Secure_Updater::REFUSED_TRANSIENT ) );
	}

	public function test_release_asset_signed_by_another_key_is_refused_after_download_and_file_deleted() {
		$zip    = random_bytes( 2048 );
		$sig    = base64_encode( sodium_crypto_sign_detached( $zip, $this->secret ) ) . "\n";
		$result = $this->guard_with_key( self::ZIP_URL, $zip, $sig );
		$this->assertInstanceOf( WP_Error::class, $result );
		$this->assertSame( 'blt_secure_sig_invalid', $result->get_error_code(), 'signed by a key other than the embedded release key: fail closed' );
		$this->assertCount( 1, $GLOBALS['blt_test_deleted_files'], 'the unverified package is removed' );
		$this->assertFileDoesNotExist( $GLOBALS['blt_test_deleted_files'][0] );
		$this->assertNotEmpty( get_transient( Blt_Secure_Updater::REFUSED_TRANSIENT ) );
	}

	public function test_release_without_a_sig_asset_is_refused_before_any_download() {
		$result = $this->guard_with_key( self::ZIP_URL, 'zipbytes', null, $this->release_json( false ) );
		$this->assertSame( 'blt_secure_sig_missing', $result->get_error_code() );
		$methods = array_column( $GLOBALS['blt_test_requests'], 'method' );
		$this->assertNotContains( 'DOWNLOAD', $methods, 'no package download without a signature to check it against' );
	}

	public function test_release_lookup_failure_is_refused() {
		$this->queue( 404, '{"message":"Not Found"}' );
		$result = Blt_Secure_Updater::guard_package( false, self::ZIP_URL );
		$this->assertSame( 'blt_secure_sig_release_lookup', $result->get_error_code() );
	}

	public function test_api_asset_url_without_a_known_version_is_refused() {
		$result = Blt_Secure_Updater::guard_package( false, self::API_URL, null, array( 'plugin' => 'blt-secure/blt-secure.php' ) );
		$this->assertSame( 'blt_secure_sig_no_release', $result->get_error_code() );
		$this->assertSame( array(), $GLOBALS['blt_test_requests'] );
	}

	public function test_api_asset_url_uses_the_transient_version_for_the_lookup() {
		$GLOBALS['blt_test_site_transients']['update_plugins'] = (object) array(
			'response' => array( 'blt-secure/blt-secure.php' => (object) array( 'new_version' => '9.9.9' ) ),
		);
		$this->guard_with_key( self::API_URL, 'zip', "AAAA\n", null, array( 'plugin' => 'blt-secure/blt-secure.php' ) );
		$this->assertStringEndsWith( '/releases/tags/v9.9.9', $GLOBALS['blt_test_requests'][0]['url'] );
		$this->assertSame( 'application/vnd.github+json', $GLOBALS['blt_test_requests'][0]['args']['headers']['Accept'] );
	}

	public function test_anonymous_signature_fetch_uses_the_browser_url_with_octet_stream() {
		$this->guard_with_key( self::ZIP_URL, 'zip', "AAAA\n" );
		$sig_request = $GLOBALS['blt_test_requests'][1];
		$this->assertSame( self::ZIP_URL . '.sig', $sig_request['url'] );
		$this->assertSame( 'application/octet-stream', $sig_request['args']['headers']['Accept'] );
		$this->assertArrayNotHasKey( 'Authorization', $sig_request['args']['headers'] );
		$this->assertSame( Blt_Secure_Release_Signature::MAX_SIGNATURE_TEXT, $sig_request['args']['limit_response_size'] );
	}

	public function test_fetch_signature_text_with_a_token_uses_the_api_url_and_bearer_auth() {
		$this->queue( 200, "sig\n" );
		$asset = Blt_Secure_Updater::signature_asset( $this->release_json(), self::ZIP_URL );
		$this->assertSame( "sig\n", Blt_Secure_Updater::fetch_signature_text( $asset, 'tok' ) );
		$request = $GLOBALS['blt_test_requests'][0];
		$this->assertSame( $asset['api'], $request['url'] );
		$this->assertSame( 'Bearer tok', $request['args']['headers']['Authorization'] );
		$this->queue( 500, '' );
		$this->assertSame( 'blt_secure_sig_download', Blt_Secure_Updater::fetch_signature_text( $asset, null )->get_error_code() );
	}

	public function test_download_failure_is_refused() {
		$this->queue( 200, wp_json_encode( $this->release_json() ) );
		$this->queue( 200, "AAAA\n" );
		$GLOBALS['blt_test_download'] = new WP_Error( 'http_request_failed', 'timeout' );
		$this->assertSame( 'http_request_failed', Blt_Secure_Updater::guard_package( false, self::ZIP_URL )->get_error_code() );
	}
}

/**
 * Bump level parsing (word boundaries, head commit only).
 */
class Test_Bump_Level extends TestCase {

	public static function setUpBeforeClass(): void {
		require_once BLT_SECURE_DIR . '.github/scripts/bump-version.php';
	}

	public function test_whole_word_markers_only() {
		$this->assertSame( 'patch', blt_secure_bump_level_from_message( 'fix: a thing' ) );
		$this->assertSame( 'patch', blt_secure_bump_level_from_message( 'fix: the #minority report' ) );
		$this->assertSame( 'patch', blt_secure_bump_level_from_message( 'see issue refs#minor' ) );
		$this->assertSame( 'patch', blt_secure_bump_level_from_message( '#majors' ) );
		$this->assertSame( 'minor', blt_secure_bump_level_from_message( 'feat: x #minor' ) );
		$this->assertSame( 'minor', blt_secure_bump_level_from_message( '#minor feat' ) );
		$this->assertSame( 'minor', blt_secure_bump_level_from_message( "feat (#12)\n\n#minor\n" ) );
		$this->assertSame( 'major', blt_secure_bump_level_from_message( "feat #minor\n\nBREAKING #major" ) );
		$this->assertSame( 'patch', blt_secure_bump_level_from_message( '' ) );
	}
}
