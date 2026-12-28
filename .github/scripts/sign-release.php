<?php
/**
 * Sign a release zip with the Ed25519 release key (CI only).
 *
 * Usage: BLT_SECURE_RELEASE_SIGNING_KEY=<base64 secret> \
 *        php .github/scripts/sign-release.php build/blt-secure-1.2.3.zip
 *
 * Writes <zip>.sig (base64 of the 64-byte detached signature, one line).
 * Fails closed: no key, a malformed key, or an unreadable zip exits 1 so a
 * release can never be published unsigned.
 *
 * @package Blt_Secure
 */

if ( PHP_SAPI !== 'cli' ) {
	exit( 1 );
}

$blt_zip = isset( $argv[1] ) ? $argv[1] : '';
$blt_key = getenv( 'BLT_SECURE_RELEASE_SIGNING_KEY' );

if ( '' === $blt_zip || ! is_file( $blt_zip ) ) {
	fwrite( STDERR, "Usage: sign-release.php <zip>\n" );
	exit( 1 );
}
if ( ! function_exists( 'sodium_crypto_sign_detached' ) ) {
	fwrite( STDERR, "libsodium is required to sign the release.\n" );
	exit( 1 );
}
if ( ! is_string( $blt_key ) || '' === trim( $blt_key ) ) {
	fwrite( STDERR, "BLT_SECURE_RELEASE_SIGNING_KEY is not set. Run the key ceremony (tasks/lessons.md) and add the secret; releases are never published unsigned.\n" );
	exit( 1 );
}

$blt_secret = base64_decode( trim( $blt_key ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
if ( ! is_string( $blt_secret ) || SODIUM_CRYPTO_SIGN_SECRETKEYBYTES !== strlen( $blt_secret ) ) {
	fwrite( STDERR, "BLT_SECURE_RELEASE_SIGNING_KEY is not a base64 Ed25519 secret key.\n" );
	exit( 1 );
}

$blt_bytes = file_get_contents( $blt_zip ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
if ( ! is_string( $blt_bytes ) || '' === $blt_bytes ) {
	fwrite( STDERR, "Could not read {$blt_zip}.\n" );
	exit( 1 );
}

$blt_sig    = sodium_crypto_sign_detached( $blt_bytes, $blt_secret );
$blt_public = base64_encode( sodium_crypto_sign_publickey_from_secretkey( $blt_secret ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
sodium_memzero( $blt_secret );

file_put_contents( $blt_zip . '.sig', base64_encode( $blt_sig ) . "\n" ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
echo "Signed {$blt_zip} -> {$blt_zip}.sig (public key {$blt_public})\n";
