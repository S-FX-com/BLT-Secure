<?php
/**
 * Decide the bump level from ONE commit message (CI).
 *
 * Usage: php .github/scripts/bump-level.php "<commit message>"
 *
 * Prints major, minor or patch. Only the squash-merge title / head commit is
 * consulted, and only a whole-word "#major" / "#minor" counts: "#minority"
 * or "refs#minor" do not. The pure function lives in bump-version.php so the
 * unit suite can test it.
 *
 * @package Blt_Secure
 */

if ( PHP_SAPI !== 'cli' ) {
	exit( 1 );
}

require_once __DIR__ . '/bump-version.php';

echo blt_secure_bump_level_from_message( isset( $argv[1] ) ? $argv[1] : '' ) . "\n";
