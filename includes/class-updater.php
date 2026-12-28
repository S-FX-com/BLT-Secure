<?php
/**
 * Self-hosted plugin updates via plugin-update-checker + GitHub releases.
 *
 * @package Blt_Secure
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Wires the bundled plugin-update-checker (v5) to the GitHub release feed.
 *
 * Updates are served from GitHub release assets (the CI-built zip with a
 * stable blt-secure/ top-level folder) — never from source zipballs, whose
 * folder name includes the commit hash and would break the install path.
 *
 * The repository is public, so update checks work with no credentials at
 * all. A GitHub token is therefore optional; when present it is used only to
 * raise the GitHub API rate limit (60→5000 req/hr) and to keep working if
 * the repo is ever made private again.
 *
 * Token precedence: the BLT_SECURE_GITHUB_TOKEN wp-config constant wins
 * (fleet automation), else the encrypted credential store ('github_token',
 * managed on the Advanced tab), else the shared BLT family store (opt-in,
 * off by default).
 */
class Blt_Secure_Updater {

	const REPO_URL    = 'https://github.com/S-FX-com/BLT-Secure/';
	const TOKEN_KEY   = 'github_token';
	const ASSET_REGEX = '/^blt-secure(-[\d.]+)?\.zip$/i';

	/**
	 * Mirrors plugin-update-checker's Api::REQUIRE_RELEASE_ASSETS (the library
	 * default, PREFER_RELEASE_ASSETS, falls back to the auto-generated source
	 * zip, which ships dev files and a commit-hash folder name).
	 */
	const REQUIRE_RELEASE_ASSETS = 2;

	/**
	 * GitHub API endpoint for one release by tag (the tag is appended).
	 */
	const RELEASE_BY_TAG_URL = 'https://api.github.com/repos/S-FX-com/BLT-Secure/releases/tags/';

	/**
	 * Transient (options-table backed, `blt_sec_` prefix so uninstall purges
	 * it) that carries the reason the last update was refused to the admin
	 * notice on the Plugins screen.
	 */
	const REFUSED_TRANSIENT = 'blt_sec_update_refused';

	/**
	 * Largest release-metadata body accepted from the GitHub API.
	 */
	const MAX_RELEASE_JSON = 262144;

	/**
	 * The token in force for this request, kept for the static
	 * upgrader_pre_download guard (which WordPress calls with no instance).
	 *
	 * @var string|null
	 */
	private static $request_token = null;

	/**
	 * Credential store.
	 *
	 * @var Blt_Secure_Credential_Store
	 */
	private $store;

	/**
	 * The plugin-update-checker instance, once boot() has built it.
	 *
	 * @var object|null
	 */
	private $checker = null;

	/**
	 * Constructor.
	 *
	 * @param Blt_Secure_Credential_Store $store Credential store.
	 */
	public function __construct( Blt_Secure_Credential_Store $store ) {
		$this->store = $store;
	}

	/**
	 * Whether the update checker should load for this request. Front-end
	 * requests never need it: checks run from wp-admin, WP-Cron (PUC's
	 * 12-hour event — the path that matters on WP-Cron-only hosts), or
	 * WP-CLI, and previously injected update data persists in the
	 * update_plugins transient regardless.
	 *
	 * @return bool
	 */
	public static function should_load() {
		return is_admin()
			|| wp_doing_cron()
			|| ( defined( 'WP_CLI' ) && WP_CLI );
	}

	/**
	 * Build and configure the update checker.
	 *
	 * @return void
	 */
	public function boot() {
		require_once BLT_SECURE_DIR . 'includes/lib/plugin-update-checker/plugin-update-checker.php';

		$checker = \YahnisElsts\PluginUpdateChecker\v5\PucFactory::buildUpdateChecker(
			self::REPO_URL,
			BLT_SECURE_FILE,
			'blt-secure',
			24
		);

		$checker->setBranch( 'main' );

		$token               = $this->token();
		self::$request_token = $token;
		if ( null !== $token ) {
			$checker->setAuthentication( $token );
		}

		// Only accept the CI-built zip asset; ignore checksums/source archives.
		$checker->getVcsApi()->enableReleaseAssets( self::ASSET_REGEX, self::REQUIRE_RELEASE_ASSETS );

		// REQUIRE alone is not enough: with no matching asset the library falls
		// through to its latest-tag / branch strategies, whose download is the
		// source archive. Drop any update that is not a CI-built release asset
		// and refuse to download one even if it slips through.
		$checker->addFilter(
			'request_info_result',
			static function ( $info ) {
				if ( is_object( $info ) && ! empty( $info->download_url ) && ! Blt_Secure_Updater::is_release_asset_url( $info->download_url ) ) {
					return null;
				}
				return $info;
			},
			10,
			2
		);
		add_filter( 'upgrader_pre_download', array( __CLASS__, 'guard_package' ), 10, 4 );

		/*
		 * Family update policy: at most one automatic check a day, anchored to
		 * 00:00 site time, with manual checks ("Check for Updates") always
		 * allowed. The 24-hour $checkPeriod above is required — a checker built
		 * with 0 registers no scheduler hooks at all and cannot be revived
		 * afterwards.
		 */
		BLT_Family_Updates::apply(
			$checker,
			array(
				'basename'  => plugin_basename( BLT_SECURE_FILE ),
				'icons_url' => BLT_SECURE_URL . 'assets/img/',
			)
		);

		$this->checker = $checker;
	}

	/**
	 * Whether a package URL is a CI-built release asset of this repository
	 * (never a source zipball/tarball/branch archive).
	 *
	 * Pure function (unit-tested).
	 *
	 * @param string $url Package URL.
	 * @return bool
	 */
	public static function is_release_asset_url( $url ) {
		$parts = wp_parse_url( (string) $url );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || empty( $parts['path'] ) || 'https' !== strtolower( isset( $parts['scheme'] ) ? $parts['scheme'] : '' ) ) {
			return false;
		}
		$host = strtolower( $parts['host'] );
		$path = $parts['path'];
		if ( 'api.github.com' === $host ) {
			return 1 === preg_match( '#^/repos/S-FX-com/BLT-Secure/releases/assets/\d+$#i', $path );
		}
		if ( 'github.com' === $host ) {
			return 1 === preg_match( '#^/S-FX-com/BLT-Secure/releases/download/[^/]+/blt-secure(-[\d.]+)?\.zip$#i', $path );
		}
		return false;
	}

	/**
	 * upgrader_pre_download: refuse a source archive of this repository, and
	 * for a release asset download it ourselves and verify its Ed25519
	 * signature before WordPress sees a single byte of it.
	 *
	 * Returning a local path short-circuits WP_Upgrader::download_package();
	 * the upgrader installs that file and deletes it afterwards. Any failure
	 * returns a WP_Error (the upgrader aborts) and leaves a reason for the
	 * admin notice.
	 *
	 * @param mixed  $reply      Short-circuit value (false = proceed).
	 * @param string $package    Package URL.
	 * @param object $upgrader   WP_Upgrader instance (unused).
	 * @param array  $hook_extra Extra hook data; 'plugin' is the basename.
	 * @return mixed False to proceed, a local path, or WP_Error.
	 */
	public static function guard_package( $reply, $package, $upgrader = null, $hook_extra = array() ) {
		unset( $upgrader );
		$package = (string) $package;

		if ( false === stripos( $package, 'S-FX-com/BLT-Secure' ) ) {
			return $reply; // Another plugin's package: not ours to judge.
		}

		if ( ! self::is_release_asset_url( $package ) ) {
			return self::refuse(
				new WP_Error(
					'blt_secure_source_archive',
					__( 'BLT Secure only installs the CI-built release package, not a source archive. Update was not installed.', 'blt-secure' )
				)
			);
		}

		if ( false !== $reply ) {
			return $reply; // Someone earlier already supplied the file or an error.
		}

		$basename = is_array( $hook_extra ) && isset( $hook_extra['plugin'] ) ? (string) $hook_extra['plugin'] : '';
		$tag      = self::release_tag_for( $package, self::new_version_from_transient( $basename ) );
		if ( null === $tag ) {
			return self::refuse(
				new WP_Error(
					'blt_secure_sig_no_release',
					__( 'Could not determine which release this package belongs to, so its signature cannot be checked. Update was not installed.', 'blt-secure' )
				)
			);
		}

		$release = self::fetch_release( $tag, self::$request_token );
		if ( is_wp_error( $release ) ) {
			return self::refuse( $release );
		}

		$asset = self::signature_asset( $release, $package );
		if ( null === $asset ) {
			return self::refuse(
				new WP_Error(
					'blt_secure_sig_missing',
					__( 'The release has no signature file next to its package. Update was not installed.', 'blt-secure' )
				)
			);
		}

		$text = self::fetch_signature_text( $asset, self::$request_token );
		if ( is_wp_error( $text ) ) {
			return self::refuse( $text );
		}
		$signature = Blt_Secure_Release_Signature::decode_signature( $text );

		$file = download_url( $package );
		if ( is_wp_error( $file ) ) {
			return self::refuse( $file );
		}

		$verified = Blt_Secure_Release_Signature::verify_file( $file, $signature );
		if ( is_wp_error( $verified ) ) {
			wp_delete_file( $file );
			return self::refuse( $verified );
		}

		delete_transient( self::REFUSED_TRANSIENT );
		return $file;
	}

	/**
	 * Record why an update was refused (for the admin notice) and pass the
	 * error through.
	 *
	 * @param WP_Error $error The refusal.
	 * @return WP_Error
	 */
	private static function refuse( WP_Error $error ) {
		set_transient( self::REFUSED_TRANSIENT, $error->get_error_message(), DAY_IN_SECONDS );
		return $error;
	}

	/**
	 * The git tag a package belongs to: from a browser download URL directly,
	 * otherwise from the version the update transient announced.
	 *
	 * Pure function (unit-tested).
	 *
	 * @param string      $package     Package URL.
	 * @param string|null $new_version Version from the update transient, if known.
	 * @return string|null Tag such as "v1.2.3".
	 */
	public static function release_tag_for( $package, $new_version = null ) {
		$parts = wp_parse_url( (string) $package );
		if ( is_array( $parts ) && ! empty( $parts['path'] ) && 1 === preg_match( '#/releases/download/(v\d+\.\d+\.\d+)/#', $parts['path'], $m ) ) {
			return $m[1];
		}
		if ( is_string( $new_version ) && 1 === preg_match( '/^\d+\.\d+\.\d+$/', $new_version ) ) {
			return 'v' . $new_version;
		}
		return null;
	}

	/**
	 * The version WordPress is about to install for this plugin, from the
	 * update_plugins site transient, or null.
	 *
	 * @param string $basename Plugin basename.
	 * @return string|null
	 */
	public static function new_version_from_transient( $basename ) {
		if ( '' === $basename ) {
			return null;
		}
		$updates = get_site_transient( 'update_plugins' );
		if ( is_object( $updates ) && isset( $updates->response[ $basename ] ) && is_object( $updates->response[ $basename ] ) && ! empty( $updates->response[ $basename ]->new_version ) ) {
			return (string) $updates->response[ $basename ]->new_version;
		}
		return null;
	}

	/**
	 * Locate the `.sig` asset that belongs to exactly the package being
	 * installed: the package must be one of the release's assets (by browser
	 * or API URL) and the signature is the asset named `<package>.sig`.
	 *
	 * Pure function (unit-tested).
	 *
	 * @param array  $release Decoded release JSON (needs 'assets').
	 * @param string $package Package URL.
	 * @return array{api: string, browser: string}|null
	 */
	public static function signature_asset( $release, $package ) {
		if ( ! is_array( $release ) || empty( $release['assets'] ) || ! is_array( $release['assets'] ) ) {
			return null;
		}
		$zip_name = null;
		foreach ( $release['assets'] as $asset ) {
			if ( ! is_array( $asset ) || empty( $asset['name'] ) ) {
				continue;
			}
			$urls = array(
				isset( $asset['browser_download_url'] ) ? (string) $asset['browser_download_url'] : '',
				isset( $asset['url'] ) ? (string) $asset['url'] : '',
			);
			if ( in_array( $package, $urls, true ) && 1 === preg_match( self::ASSET_REGEX, (string) $asset['name'] ) ) {
				$zip_name = (string) $asset['name'];
				break;
			}
		}
		if ( null === $zip_name ) {
			return null;
		}
		foreach ( $release['assets'] as $asset ) {
			if ( is_array( $asset ) && isset( $asset['name'] ) && $zip_name . '.sig' === $asset['name'] ) {
				$api     = isset( $asset['url'] ) ? (string) $asset['url'] : '';
				$browser = isset( $asset['browser_download_url'] ) ? (string) $asset['browser_download_url'] : '';
				if ( '' === $api && '' === $browser ) {
					return null;
				}
				return array(
					'api'     => $api,
					'browser' => $browser,
				);
			}
		}
		return null;
	}

	/**
	 * Fetch one release's metadata by tag.
	 *
	 * @param string      $tag   Tag such as "v1.2.3".
	 * @param string|null $token GitHub token, if any.
	 * @return array|WP_Error Decoded JSON.
	 */
	public static function fetch_release( $tag, $token = null ) {
		$response = wp_safe_remote_get(
			self::RELEASE_BY_TAG_URL . rawurlencode( (string) $tag ),
			array(
				'timeout'             => 15,
				'limit_response_size' => self::MAX_RELEASE_JSON,
				'headers'             => self::api_headers( $token, 'application/vnd.github+json' ),
			)
		);
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( 200 !== $code || ! is_array( $body ) ) {
			return new WP_Error(
				'blt_secure_sig_release_lookup',
				sprintf(
					/* translators: %d: HTTP status code */
					__( 'Could not read the release metadata from GitHub (HTTP %d), so the package signature cannot be checked. Update was not installed.', 'blt-secure' ),
					$code
				)
			);
		}
		return $body;
	}

	/**
	 * Download the text of a `.sig` asset. With a token the API URL is used
	 * (works on a private repository); otherwise the public browser URL.
	 *
	 * @param array       $asset Result of signature_asset().
	 * @param string|null $token GitHub token, if any.
	 * @return string|WP_Error
	 */
	public static function fetch_signature_text( $asset, $token = null ) {
		$use_api = null !== $token && '' !== $asset['api'];
		$url     = $use_api ? $asset['api'] : ( '' !== $asset['browser'] ? $asset['browser'] : $asset['api'] );

		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 15,
				'limit_response_size' => Blt_Secure_Release_Signature::MAX_SIGNATURE_TEXT,
				'headers'             => self::api_headers( $use_api ? $token : null, 'application/octet-stream' ),
			)
		);
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return new WP_Error(
				'blt_secure_sig_download',
				__( 'The release signature file could not be downloaded. Update was not installed.', 'blt-secure' )
			);
		}
		return (string) wp_remote_retrieve_body( $response );
	}

	/**
	 * Request headers for the GitHub API.
	 *
	 * @param string|null $token  Token, or null for anonymous.
	 * @param string      $accept Accept header.
	 * @return array
	 */
	private static function api_headers( $token, $accept ) {
		$headers = array( 'Accept' => $accept );
		if ( is_string( $token ) && '' !== $token ) {
			$headers['Authorization'] = 'Bearer ' . $token;
		}
		return $headers;
	}

	/**
	 * The configured update checker, or null before boot() ran.
	 *
	 * Exposed so the settings screen can offer the same manual check the
	 * Plugins row does, and report when the last check ran.
	 *
	 * @return object|null
	 */
	public function checker() {
		return $this->checker;
	}

	/**
	 * Whether the plugin repository is publicly readable. When true, update
	 * checks succeed with no token and the "missing token" admin notice is
	 * suppressed. Filterable so a private fork can flip it back to false and
	 * restore the token-required behavior (and its notice).
	 *
	 * @return bool
	 */
	public static function repo_public() {
		/**
		 * Filter whether the update source repository is public.
		 *
		 * @param bool $public Default true (the canonical repo is public).
		 */
		return (bool) apply_filters( 'blt_secure_updates_repo_public', true );
	}

	/**
	 * The effective GitHub token for this site, or null when unconfigured.
	 *
	 * @return string|null
	 */
	public function token() {
		// Last rung only: the shared row is consulted after this plugin's own
		// resolution has failed, and BLT_Family::get() itself returns nothing
		// unless the site owner opted this plugin into the 'github' group.
		$shared = class_exists( 'BLT_Family' ) ? BLT_Family::get( 'blt-secure', 'github', 'token' ) : '';

		return self::pick_token(
			defined( 'BLT_SECURE_GITHUB_TOKEN' ) ? BLT_SECURE_GITHUB_TOKEN : null,
			$this->store->get( self::TOKEN_KEY ),
			$shared
		);
	}

	/**
	 * Token precedence — pure function (unit-tested): constant beats the
	 * stored token, which beats the shared BLT family store; empty/non-string
	 * values fall through.
	 *
	 * @param mixed $constant Value of the wp-config constant, if defined.
	 * @param mixed $stored Value from the credential store.
	 * @param mixed $shared Value from the shared BLT family store. Lowest
	 *                      precedence, and optional so existing two-argument
	 *                      callers keep their behavior.
	 * @return string|null
	 */
	public static function pick_token( $constant, $stored, $shared = null ) {
		if ( is_string( $constant ) && '' !== $constant ) {
			return $constant;
		}
		if ( is_string( $stored ) && '' !== $stored ) {
			return $stored;
		}
		if ( is_string( $shared ) && '' !== $shared ) {
			return $shared;
		}
		return null;
	}
}
