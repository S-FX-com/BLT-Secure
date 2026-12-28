<?php
/**
 * Ed25519 release-signature verification (spec 01, step 4).
 *
 * @package Blt_Secure
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Verifies that a release zip was signed by the BLT Secure release key.
 *
 * CI signs every `blt-secure-<v>.zip` with an Ed25519 secret key held only
 * as a GitHub Actions secret and publishes the detached signature as
 * `blt-secure-<v>.zip.sig` (base64 text, 64 bytes decoded). The public half
 * is embedded below. The updater verifies the signature in
 * `upgrader_pre_download`, before any byte of the package is installed.
 *
 * Fail closed, always: no sodium, a placeholder key, a missing or malformed
 * signature, or a byte out of place all refuse the update.
 *
 * Pure PHP apart from WP_Error and __(); unit-tested with a throwaway key.
 */
class Blt_Secure_Release_Signature {

	/**
	 * Base64 of the 32-byte Ed25519 public key that signs releases.
	 *
	 * The literal below is a placeholder that fails closed. After the key
	 * ceremony (tasks/lessons.md, "Release signing key ceremony") paste the
	 * public half here. CI refuses to publish a release whose embedded key
	 * is still the placeholder or does not match the signing secret.
	 */
	const PUBLIC_KEY = 's6627eu+FVQmiHWSXC/Mp0g+/Sg+96NoVWIz0F0dpYw=';

	/**
	 * Length of an Ed25519 public key in bytes.
	 */
	const PUBLIC_KEY_BYTES = 32;

	/**
	 * Length of an Ed25519 detached signature in bytes.
	 */
	const SIGNATURE_BYTES = 64;

	/**
	 * Largest `.sig` payload accepted from the network (base64 of 64 bytes is
	 * 88 characters; leave room for a trailing newline).
	 */
	const MAX_SIGNATURE_TEXT = 256;

	/**
	 * Whether the sodium signing primitives are present.
	 *
	 * @return bool
	 */
	public static function sodium_available() {
		return function_exists( 'sodium_crypto_sign_verify_detached' );
	}

	/**
	 * Decode a base64 public key, or null when it is not exactly 32 bytes.
	 *
	 * The placeholder literal is not valid base64 of 32 bytes and an all-zero
	 * key is refused explicitly, so both fail closed.
	 *
	 * @param string|null $base64 Base64 public key; null means the embedded one.
	 * @return string|null Raw key bytes, or null when unusable.
	 */
	public static function decode_public_key( $base64 = null ) {
		if ( null === $base64 ) {
			$base64 = self::PUBLIC_KEY;
		}
		$base64 = trim( (string) $base64 );
		if ( '' === $base64 || 1 !== preg_match( '#^[A-Za-z0-9+/]+={0,2}$#', $base64 ) ) {
			return null;
		}
		$raw = base64_decode( $base64, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		if ( ! is_string( $raw ) || self::PUBLIC_KEY_BYTES !== strlen( $raw ) ) {
			return null;
		}
		if ( str_repeat( "\0", self::PUBLIC_KEY_BYTES ) === $raw ) {
			return null;
		}
		return $raw;
	}

	/**
	 * Whether the embedded public key is still the placeholder (or otherwise
	 * unusable). Shown on the Advanced tab so an operator sees it before the
	 * first refused update.
	 *
	 * @return bool
	 */
	public static function key_is_placeholder() {
		return null === self::decode_public_key();
	}

	/**
	 * Decode the text of a `.sig` asset, or null when it is not a well-formed
	 * base64 64-byte signature.
	 *
	 * @param string $text Contents of the `.sig` file.
	 * @return string|null Raw signature bytes.
	 */
	public static function decode_signature( $text ) {
		$text = trim( (string) $text );
		if ( '' === $text || strlen( $text ) > self::MAX_SIGNATURE_TEXT || 1 !== preg_match( '#^[A-Za-z0-9+/]+={0,2}$#', $text ) ) {
			return null;
		}
		$raw = base64_decode( $text, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		if ( ! is_string( $raw ) || self::SIGNATURE_BYTES !== strlen( $raw ) ) {
			return null;
		}
		return $raw;
	}

	/**
	 * Verify a detached signature over an in-memory message.
	 *
	 * @param string      $message     The signed bytes (the whole zip).
	 * @param string|null $signature   Raw 64-byte signature (null = missing).
	 * @param string|null $public_key  Base64 public key; null means the embedded one.
	 * @param bool|null   $has_sodium  Override for tests; null = detect.
	 * @return true|WP_Error
	 */
	public static function verify_bytes( $message, $signature, $public_key = null, $has_sodium = null ) {
		if ( null === $has_sodium ) {
			$has_sodium = self::sodium_available();
		}
		if ( ! $has_sodium ) {
			return new WP_Error(
				'blt_secure_sig_no_sodium',
				__( 'This server has no libsodium, so the release signature cannot be verified. Update was not installed.', 'blt-secure' )
			);
		}

		$key = self::decode_public_key( $public_key );
		if ( null === $key ) {
			return new WP_Error(
				'blt_secure_sig_placeholder_key',
				__( 'The release signing key embedded in this build is a placeholder, so no release can be verified. Update was not installed.', 'blt-secure' )
			);
		}

		if ( ! is_string( $signature ) || self::SIGNATURE_BYTES !== strlen( $signature ) ) {
			return new WP_Error(
				'blt_secure_sig_missing',
				__( 'The release has no valid signature file. Update was not installed.', 'blt-secure' )
			);
		}

		try {
			$ok = sodium_crypto_sign_verify_detached( $signature, (string) $message, $key );
		} catch ( SodiumException $e ) {
			$ok = false;
		}

		if ( true !== $ok ) {
			return new WP_Error(
				'blt_secure_sig_invalid',
				__( 'The release package does not match its signature. It may have been tampered with. Update was not installed.', 'blt-secure' )
			);
		}

		return true;
	}

	/**
	 * Verify a detached signature over a file on disk.
	 *
	 * @param string      $path        Path to the downloaded zip.
	 * @param string|null $signature   Raw 64-byte signature (null = missing).
	 * @param string|null $public_key  Base64 public key; null means the embedded one.
	 * @param bool|null   $has_sodium  Override for tests; null = detect.
	 * @return true|WP_Error
	 */
	public static function verify_file( $path, $signature, $public_key = null, $has_sodium = null ) {
		$path = (string) $path;
		if ( '' === $path || ! is_file( $path ) || ! is_readable( $path ) ) {
			return new WP_Error(
				'blt_secure_sig_unreadable',
				__( 'The downloaded release package could not be read for verification. Update was not installed.', 'blt-secure' )
			);
		}
		$bytes = file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( ! is_string( $bytes ) ) {
			return new WP_Error(
				'blt_secure_sig_unreadable',
				__( 'The downloaded release package could not be read for verification. Update was not installed.', 'blt-secure' )
			);
		}
		return self::verify_bytes( $bytes, $signature, $public_key, $has_sodium );
	}
}
