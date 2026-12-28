<?php
/**
 * Release signing key ceremony helper.
 *
 * Usage (offline, on a trusted machine):
 *   php .github/scripts/release-keygen.php
 *
 * Prints a fresh Ed25519 key pair, base64-encoded:
 *   - PUBLIC  → paste into Blt_Secure_Release_Signature::PUBLIC_KEY
 *               (includes/class-release-signature.php) and commit.
 *   - SECRET  → store ONLY as the GitHub Actions secret
 *               BLT_SECURE_RELEASE_SIGNING_KEY. Never commit it, never
 *               paste it anywhere else, then clear your terminal.
 *
 * The ceremony is documented in tasks/lessons.md ("Release signing key
 * ceremony"). Mirrors Buoy's scheme (DECISIONS D-2026-08-27-02).
 *
 * @package Blt_Secure
 */

if ( PHP_SAPI !== 'cli' ) {
	exit( 1 );
}
if ( ! function_exists( 'sodium_crypto_sign_keypair' ) ) {
	fwrite( STDERR, "libsodium is required to generate the release key.\n" );
	exit( 1 );
}

$blt_keypair = sodium_crypto_sign_keypair();
$blt_public  = base64_encode( sodium_crypto_sign_publickey( $blt_keypair ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
$blt_secret  = base64_encode( sodium_crypto_sign_secretkey( $blt_keypair ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode

echo "PUBLIC (embed in Blt_Secure_Release_Signature::PUBLIC_KEY):\n{$blt_public}\n\n";
echo "SECRET (GitHub Actions secret BLT_SECURE_RELEASE_SIGNING_KEY — store it once, nowhere else):\n{$blt_secret}\n";

sodium_memzero( $blt_keypair );
sodium_memzero( $blt_secret );
