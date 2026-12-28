<?php
/**
 * Admin UI: settings page + Cloudflare AJAX actions.
 *
 * @package Blt_Secure
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once BLT_SECURE_DIR . 'includes/cloudflare/class-cloudflare-api.php';
require_once BLT_SECURE_DIR . 'includes/cloudflare/class-cloudflare-state.php';
require_once BLT_SECURE_DIR . 'includes/cloudflare/rule-definitions.php';
require_once BLT_SECURE_DIR . 'includes/cloudflare/class-cloudflare-deployer.php';
require_once BLT_SECURE_DIR . 'admin/views/partials.php';

/**
 * One settings page, four tabs. Hardening/Login/Advanced post through the
 * Settings API (section-merging sanitizer — saving one tab never wipes
 * another); the Cloudflare tab drives multi-step deploys over AJAX with a
 * nonce and capability check per action.
 */
class Blt_Secure_Admin {

	/**
	 * Plugin core.
	 *
	 * @var Blt_Secure
	 */
	private $plugin;

	/**
	 * CF state store.
	 *
	 * @var Blt_Secure_Cloudflare_State
	 */
	private $cf_state;

	/**
	 * Hook suffixes of our registered admin pages (top-level + submenus).
	 *
	 * @var string[]
	 */
	private $page_hooks = array();

	/**
	 * Constructor.
	 *
	 * @param Blt_Secure $plugin Plugin core.
	 */
	public function __construct( Blt_Secure $plugin ) {
		$this->plugin   = $plugin;
		$this->cf_state = new Blt_Secure_Cloudflare_State();

		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_head', array( $this, 'print_menu_icon_style' ) );
		add_action( 'admin_init', array( $this, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_notices', array( $this, 'salt_rotation_notice' ) );

		add_action( 'wp_ajax_blt_secure_cf_save_token', array( $this, 'ajax_save_token' ) );
		add_action( 'wp_ajax_blt_secure_cf_delete_token', array( $this, 'ajax_delete_token' ) );
		add_action( 'wp_ajax_blt_secure_cf_deploy', array( $this, 'ajax_deploy' ) );
		add_action( 'wp_ajax_blt_secure_cf_remove', array( $this, 'ajax_remove' ) );
		add_action( 'wp_ajax_blt_secure_cf_bot_fight', array( $this, 'ajax_bot_fight' ) );
		add_action( 'wp_ajax_blt_secure_gh_save_token', array( $this, 'ajax_gh_save_token' ) );
		add_action( 'wp_ajax_blt_secure_gh_delete_token', array( $this, 'ajax_gh_delete_token' ) );
		add_action( 'wp_ajax_blt_secure_slack_save', array( $this, 'ajax_slack_save' ) );
		add_action( 'wp_ajax_blt_secure_slack_delete', array( $this, 'ajax_slack_delete' ) );
		add_action( 'wp_ajax_blt_secure_fleet_save', array( $this, 'ajax_fleet_save' ) );
		add_action( 'wp_ajax_blt_secure_fleet_delete', array( $this, 'ajax_fleet_delete' ) );
		add_action( 'wp_ajax_blt_secure_fleet_report', array( $this, 'ajax_fleet_report' ) );
		add_action( 'wp_ajax_blt_secure_whitelist_add', array( $this, 'ajax_whitelist_add' ) );
		add_action( 'wp_ajax_blt_secure_whitelist_remove', array( $this, 'ajax_whitelist_remove' ) );
		add_action( 'admin_notices', array( $this, 'update_token_notice' ) );
		add_action( 'admin_notices', array( $this, 'update_refused_notice' ) );
	}

	/**
	 * The tabs, in display order. Shared by the left submenu, the on-page tab
	 * bar, and render_page() validation.
	 *
	 * @return array<string,string> slug => label.
	 */
	public function tabs() {
		return array(
			'health'     => __( 'Health Check', 'blt-secure' ),
			'scanner'    => __( 'Scanner', 'blt-secure' ),
			'hardening'  => __( 'Hardening', 'blt-secure' ),
			'login'      => __( 'Login', 'blt-secure' ),
			'timeline'   => __( 'Timeline', 'blt-secure' ),
			'cloudflare' => __( 'Cloudflare', 'blt-secure' ),
			'advanced'   => __( 'Advanced', 'blt-secure' ),
		);
	}

	/**
	 * Admin URL for a tab. The default tab lives on the plain plugin slug so
	 * old bookmarks keep working; every other tab is its own submenu page so
	 * the left menu highlights it.
	 *
	 * @param string $tab Tab slug.
	 * @return string
	 */
	public static function tab_url( $tab ) {
		$page = 'health' === $tab ? 'blt-secure' : 'blt-secure-' . $tab;
		return admin_url( 'admin.php?page=' . $page );
	}

	/**
	 * Menu entries: the top-level page plus one submenu item per tab.
	 *
	 * @return void
	 */
	public function register_menu() {
		$this->page_hooks[] = add_menu_page(
			__( 'BLT Secure', 'blt-secure' ),
			__( 'BLT Secure', 'blt-secure' ),
			'manage_options',
			'blt-secure',
			array( $this, 'render_page' ),
			BLT_Family_Brand::menu_icon( BLT_SECURE_DIR, 'dashicons-shield-alt' ),
			81
		);

		foreach ( $this->tabs() as $blt_slug => $blt_label ) {
			$page               = 'health' === $blt_slug ? 'blt-secure' : 'blt-secure-' . $blt_slug;
			$this->page_hooks[] = add_submenu_page(
				'blt-secure',
				$blt_label,
				$blt_label,
				'manage_options',
				$page,
				array( $this, 'render_page' )
			);
		}
	}

	/**
	 * Light the BLT mark up on hover the way a core dashicon does.
	 *
	 * WordPress paints an SVG icon_url as a background image and never
	 * recolours it, so the shared helper restores the lit state with CSS.
	 *
	 * @return void
	 */
	public function print_menu_icon_style() {
		BLT_Family_Brand::print_menu_icon_style( 'blt-secure' );
	}

	/**
	 * Settings API registration with the section-merging sanitizer.
	 *
	 * @return void
	 */
	public function register_settings() {
		register_setting(
			'blt_secure',
			Blt_Secure_Options::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( $this, 'sanitize_settings' ),
			)
		);
	}

	/**
	 * Merge the posted sections into the saved array, dispatching each
	 * section to its module's sanitizer.
	 *
	 * @param mixed $input Posted value.
	 * @return array
	 */
	public function sanitize_settings( $input ) {
		$saved = get_option( Blt_Secure_Options::OPTION, array() );
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		if ( ! is_array( $input ) ) {
			return $saved;
		}

		$defaults = $this->plugin->options->get_defaults();

		foreach ( $input as $section => $values ) {
			$section = sanitize_key( $section );
			if ( ! is_array( $values ) ) {
				continue;
			}

			$current = isset( $saved[ $section ] ) && is_array( $saved[ $section ] ) ? $saved[ $section ] : array();

			if ( isset( $this->plugin->modules[ $section ] ) ) {
				$saved[ $section ] = $this->plugin->modules[ $section ]->sanitize( $values, $current );
			} elseif ( 'advanced' === $section ) {
				$saved[ $section ] = $this->sanitize_advanced( $values );
			} elseif ( isset( $defaults[ $section ] ) ) {
				// Unknown-but-registered section: keep only known keys, as strings.
				$saved[ $section ] = array_intersect_key( array_map( 'sanitize_text_field', $values ), $defaults[ $section ] );
			}
		}

		$saved['schema_version'] = 1;
		return $saved;
	}

	/**
	 * Advanced tab sanitizer (no module class).
	 *
	 * @param array $input Raw values.
	 * @return array
	 */
	private function sanitize_advanced( array $input ) {
		$mode = isset( $input['trust_cf_header'] ) ? sanitize_key( $input['trust_cf_header'] ) : 'auto';

		return array(
			'trust_cf_header'          => in_array( $mode, array( 'auto', 'always', 'never' ), true ) ? $mode : 'auto',
			'remove_cf_on_uninstall'   => ! empty( $input['remove_cf_on_uninstall'] ),
			'delete_data_on_uninstall' => ! empty( $input['delete_data_on_uninstall'] ),
		);
	}

	/**
	 * Page assets, only on our screen.
	 *
	 * @param string $hook Current admin page.
	 * @return void
	 */
	public function enqueue_assets( $hook ) {
		if ( ! in_array( $hook, $this->page_hooks, true ) ) {
			return;
		}

		// Shared BLT design system first: admin.css layers this screen's own
		// layout on top of it, and only on our own pages.
		wp_enqueue_style( 'blt-secure-design-system', BLT_SECURE_URL . 'assets/css/blt-design-system.css', array(), BLT_SECURE_VERSION );
		wp_enqueue_style( 'blt-secure-admin', BLT_SECURE_URL . 'admin/css/admin.css', array( 'blt-secure-design-system' ), BLT_SECURE_VERSION );
		wp_enqueue_script( 'blt-secure-admin', BLT_SECURE_URL . 'admin/js/admin.js', array(), BLT_SECURE_VERSION, true );
		wp_localize_script(
			'blt-secure-admin',
			'bltSecure',
			array(
				'ajaxUrl' => admin_url( 'admin-ajax.php' ),
				'nonce'   => wp_create_nonce( 'blt_secure_cf' ),
				'i18n'    => array(
					'working'       => __( 'Working…', 'blt-secure' ),
					'deployed'      => __( 'Deployed', 'blt-secure' ),
					'removed'       => __( 'Not deployed', 'blt-secure' ),
					'error'         => __( 'Error', 'blt-secure' ),
					'scanning'      => __( 'Running checks…', 'blt-secure' ),
					'scanError'     => __( 'The scan could not be completed.', 'blt-secure' ),
					'coreScan'      => __( 'Scanning core files…', 'blt-secure' ),
					'malScan'       => __( 'Scanning wp-content for malware…', 'blt-secure' ),
					'iocSync'       => __( 'Syncing threat-intel feeds…', 'blt-secure' ),
					'polling'       => __( 'Polling Cloudflare…', 'blt-secure' ),
					'baseScan'      => __( 'Checking plugin/theme integrity…', 'blt-secure' ),
					'reporting'     => __( 'Reporting to dashboard…', 'blt-secure' ),
					/* translators: %s: file path */
					'confirmDelete' => __( 'Permanently delete "%s" from the server? This cannot be undone.', 'blt-secure' ),
					/* translators: 1: current card number, 2: total cards */
					'deployAllStep' => __( 'Deploying %1$s of %2$s…', 'blt-secure' ),
					'deployAllDone' => __( 'All protections deployed.', 'blt-secure' ),
					'botOn'         => __( 'On', 'blt-secure' ),
					'botOff'        => __( 'Off', 'blt-secure' ),
					/* translators: %s: number of failed cards */
					'deployAllFail' => __( '%s card(s) failed — see the message on each card.', 'blt-secure' ),
					/* translators: %s: number of skipped cards */
					'deployAllSkip' => __( 'Deployed what fits your plan; %s card(s) were skipped — see the reason on each card.', 'blt-secure' ),
				),
			)
		);
	}

	/**
	 * Warn when salt rotation invalidated stored credentials.
	 *
	 * @return void
	 */
	public function salt_rotation_notice() {
		if ( ! current_user_can( 'manage_options' ) || ! $this->plugin->credentials->is_invalidated() ) {
			return;
		}
		printf(
			'<div class="notice notice-error"><p><strong>%s</strong> %s <a href="%s">%s</a></p></div>',
			esc_html__( 'BLT Secure:', 'blt-secure' ),
			esc_html__( 'the WordPress security keys changed, so the stored credentials (Cloudflare token, GitHub updates token, Slack webhook, fleet enrollment token) could not be decrypted and were removed. Those features are paused until you re-enter them. This notice stays until you store a credential again.', 'blt-secure' ),
			esc_url( self::tab_url( 'cloudflare' ) ),
			esc_html__( 'Re-enter tokens', 'blt-secure' )
		);
	}

	/**
	 * Make the no-update-token state visible where it matters: against a
	 * private repo, without a token API calls 404 and update checks silently
	 * find nothing, so the site would quietly fall behind. When the repo is
	 * public (the default), no token is needed and this notice never shows.
	 *
	 * @return void
	 */
	public function update_token_notice() {
		global $pagenow;

		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		// Public repo: updates work without a token, so there is nothing to warn about.
		if ( Blt_Secure_Updater::repo_public() ) {
			return;
		}

		$on_updates_screen = in_array( $pagenow, array( 'plugins.php', 'update-core.php' ), true );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$on_our_screen = 'admin.php' === $pagenow && isset( $_GET['page'] ) && 0 === strpos( sanitize_key( wp_unslash( $_GET['page'] ) ), 'blt-secure' );
		if ( ! $on_updates_screen && ! $on_our_screen ) {
			return;
		}

		if ( null === $this->plugin->updater || null !== $this->plugin->updater->token() ) {
			return;
		}

		printf(
			'<div class="notice notice-warning"><p><strong>%s</strong> %s <a href="%s">%s</a></p></div>',
			esc_html__( 'BLT Secure:', 'blt-secure' ),
			esc_html__( 'plugin updates cannot be checked — no GitHub access token is configured. Add one on the Advanced tab, or define BLT_SECURE_GITHUB_TOKEN in wp-config.php.', 'blt-secure' ),
			esc_url( self::tab_url( 'advanced' ) ),
			esc_html__( 'Add token', 'blt-secure' )
		);
	}

	/**
	 * Admin notice: the last update was refused by the release-signature
	 * guard (or the source-archive guard). Shown once to administrators on
	 * the update screens and our own pages, then cleared.
	 *
	 * @return void
	 */
	public function update_refused_notice() {
		global $pagenow;

		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$on_updates_screen = in_array( $pagenow, array( 'plugins.php', 'update-core.php', 'update.php' ), true );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$on_our_screen = 'admin.php' === $pagenow && isset( $_GET['page'] ) && 0 === strpos( sanitize_key( wp_unslash( $_GET['page'] ) ), 'blt-secure' );
		if ( ! $on_updates_screen && ! $on_our_screen ) {
			return;
		}

		$reason = get_transient( Blt_Secure_Updater::REFUSED_TRANSIENT );
		if ( ! is_string( $reason ) || '' === $reason ) {
			return;
		}
		delete_transient( Blt_Secure_Updater::REFUSED_TRANSIENT );

		printf(
			'<div class="notice notice-error"><p><strong>%s</strong> %s</p></div>',
			esc_html__( 'BLT Secure update refused:', 'blt-secure' ),
			esc_html( $reason )
		);
	}

	/**
	 * Render the tabbed page.
	 *
	 * @return void
	 */
	public function render_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		// The tab comes from the submenu page slug (blt-secure-{tab}); the
		// plain slug honors ?tab= so pre-submenu bookmarks keep working.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		$tab  = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'health';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		if ( 0 === strpos( $page, 'blt-secure-' ) ) {
			$tab = substr( $page, strlen( 'blt-secure-' ) );
		}

		$tabs = $this->tabs();
		if ( ! isset( $tabs[ $tab ] ) ) {
			$tab = 'health';
		}

		$options   = $this->plugin->options;
		$updater   = $this->plugin->updater;
		$cf_state  = $this->cf_state;
		$store     = $this->plugin->credentials;
		$whitelist = $this->plugin->whitelist;
		$admin     = $this;
		$health    = isset( $this->plugin->modules['health'] ) ? $this->plugin->modules['health'] : null;
		$scanner   = isset( $this->plugin->modules['scanner'] ) ? $this->plugin->modules['scanner'] : null;
		$malware   = isset( $this->plugin->modules['malware'] ) ? $this->plugin->modules['malware'] : null;
		$baseline  = isset( $this->plugin->modules['baseline'] ) ? $this->plugin->modules['baseline'] : null;
		$ioc       = isset( $this->plugin->modules['ioc'] ) ? $this->plugin->modules['ioc'] : null;
		$timeline  = isset( $this->plugin->modules['timeline'] ) ? $this->plugin->modules['timeline'] : null;

		require BLT_SECURE_DIR . 'admin/views/settings-page.php';
	}

	/**
	 * Deploy-card metadata for the Cloudflare tab.
	 *
	 * @return array[]
	 */
	public function cf_cards() {
		$zone = $this->cf_state->zone();
		$plan = Blt_Secure_Rule_Definitions::normalize_plan( isset( $zone['plan'] ) ? $zone['plan'] : '' );
		$paid = in_array( $plan, array( 'pro', 'business', 'enterprise' ), true );

		return array(
			'waf_managed'   => array(
				'title' => __( 'Managed WAF rules', 'blt-secure' ),
				'desc'  => __( 'Cloudflare Managed Ruleset with the WordPress category emphasized, plus the OWASP Core Ruleset at paranoia level 2 (Pro plan or higher). Free-plan zones get the Free Managed Ruleset instead; the tier is chosen from your zone\'s plan.', 'blt-secure' ),
			),
			'custom_pack'   => array(
				'title' => __( 'Custom rules pack', 'blt-secure' ),
				'desc'  => $this->block_xmlrpc_at_edge()
					? __( 'Challenge high-abuse hosting ASNs, TOR exits and ?author= enumeration (REST API, WP-Cron and XML-RPC are exempt from the ASN challenge so webhooks and loopbacks keep working). Block the WordPress attack surface outright: wp-config / .env / .git / .htaccess probes, .sql / .bak / debug.log downloads, PHP under wp-content/uploads, anonymous REST user enumeration, and xmlrpc.php (mirroring your XML-RPC kill switch). Uses 2 of your custom rules.', 'blt-secure' )
					: __( 'Challenge high-abuse hosting ASNs, TOR exits and ?author= enumeration (REST API, WP-Cron and XML-RPC are exempt from the ASN challenge so webhooks and loopbacks keep working). Block the WordPress attack surface outright: wp-config / .env / .git / .htaccess probes, .sql / .bak / debug.log downloads, PHP under wp-content/uploads, and anonymous REST user enumeration. Turn the XML-RPC kill switch on to block xmlrpc.php at the edge too. Uses 2 of your custom rules.', 'blt-secure' ),
			),
			'country_block' => array(
				'title' => __( 'Country blocking', 'blt-secure' ),
				'desc'  => __( 'Block traffic from the countries you list, enforced at the Cloudflare edge before it reaches your server. Use the login-only mode to keep the site readable worldwide while stopping sign-ins — and be careful with full-site blocking if you rely on crawlers or customers from those regions. Uses 1 custom rule.', 'blt-secure' ),
			),
			'rate_limit'    => array(
				'title' => __( 'Login rate limiting', 'blt-secure' ),
				'desc'  => $paid
					? __( '5 requests per minute per IP on wp-login.php, xmlrpc.php, and your custom login slug; violators blocked for 10 minutes at the edge.', 'blt-secure' )
					: __( 'Free-plan limits apply: 5 requests per 10 seconds per IP on wp-login.php, xmlrpc.php, and your custom login slug; violators blocked for 10 seconds at the edge (Cloudflare Free only allows 10-second windows). Pro and higher get 5 per minute with a 10-minute block.', 'blt-secure' ),
			),
			'leaked_creds'  => array(
				'title' => __( 'Leaked-credential check', 'blt-secure' ),
				'desc'  => $paid
					? __( 'Cloudflare\'s default leaked-credential detection (it already understands the WordPress login form) challenges logins whose username/password pair appears in a breach. Enterprise zones also get a custom detection on the log/pwd fields. Uses 1 custom rule.', 'blt-secure' )
					: __( 'Free plans check the password only (the username-and-password check needs Pro or higher, custom form detection needs Enterprise); matching logins get a challenge before they reach PHP. Uses 1 custom rule.', 'blt-secure' ),
			),
			'access'        => array(
				'title' => __( 'Cloudflare Access (Zero Trust)', 'blt-secure' ),
				'desc'  => __( 'Puts wp-admin and your login URL behind Cloudflare Access with an email allow-list (the site admin email). An admin-ajax.php / admin-post.php bypass is created automatically so front-end features keep working. Requires the token to also carry Account → Access: Apps and Policies: Edit; the scope is checked before anything is created.', 'blt-secure' ),
			),
		);
	}

	// -------------------------------------------------------------------
	// AJAX.
	// -------------------------------------------------------------------

	/**
	 * Normalize a pasted secret (API token, enrollment token): trimmed, one
	 * run of printable ASCII, no whitespace. sanitize_text_field() is wrong for
	 * secrets — it strips tag-like runs and %xx sequences and so silently
	 * corrupts a valid value.
	 *
	 * Pure function (unit-tested).
	 *
	 * @param mixed $raw Raw (already unslashed) value.
	 * @return string The secret, or '' when absent or malformed.
	 */
	public static function normalize_secret( $raw ) {
		if ( ! is_string( $raw ) ) {
			return '';
		}
		$raw = trim( $raw );
		return 1 === preg_match( '/^[\x21-\x7E]{8,512}$/', $raw ) ? $raw : '';
	}

	/**
	 * Read a pasted secret from the (already nonce-checked) POST body.
	 *
	 * @param string $field POST field name.
	 * @return string
	 */
	private static function posted_secret( $field ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- guard() ran check_ajax_referer; normalize_secret() validates.
		return isset( $_POST[ $field ] ) ? self::normalize_secret( wp_unslash( $_POST[ $field ] ) ) : '';
	}

	/**
	 * Shared AJAX guard.
	 *
	 * @return void
	 */
	private function guard() {
		check_ajax_referer( 'blt_secure_cf' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Insufficient permissions.', 'blt-secure' ) ), 403 );
		}
	}

	/**
	 * Deployer wired to the stored token.
	 *
	 * @return Blt_Secure_Cloudflare_Deployer|WP_Error
	 */
	private function deployer() {
		$token = Blt_Secure_Cloudflare_Api::resolve_token( $this->plugin->credentials );
		if ( '' === $token ) {
			return new WP_Error( 'blt_cf_no_token', __( 'No Cloudflare token is configured.', 'blt-secure' ) );
		}
		return new Blt_Secure_Cloudflare_Deployer( new Blt_Secure_Cloudflare_Api( $token ), $this->cf_state, $this->site_host() );
	}

	/**
	 * This site's host, for the zone-drift guard.
	 *
	 * @return string
	 */
	private function site_host() {
		return strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
	}

	/**
	 * Save + verify a token, discover the zone.
	 *
	 * @return void
	 */
	public function ajax_save_token() {
		$this->guard();

		$token = self::posted_secret( 'token' );
		if ( '' === $token ) {
			wp_send_json_error( array( 'message' => __( 'Token is empty or not in a valid format.', 'blt-secure' ) ) );
		}

		if ( ! $this->plugin->credentials->is_available() ) {
			wp_send_json_error( array( 'message' => __( 'This server has no authenticated-encryption support (libsodium or OpenSSL AES-GCM); the token cannot be stored safely and was NOT saved.', 'blt-secure' ) ) );
		}

		$deployer = new Blt_Secure_Cloudflare_Deployer( new Blt_Secure_Cloudflare_Api( $token ), $this->cf_state );
		$host     = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$zone     = $deployer->connect( $host, false ); // Verify + discover only; nothing is persisted yet.

		if ( is_wp_error( $zone ) ) {
			wp_send_json_error( array( 'message' => $zone->get_error_message() ) );
		}

		// Store the token FIRST so a failed write never leaves a zone identity
		// (and Deploy buttons) without a token behind it.
		$stored = $this->plugin->credentials->set( 'cf_token', $token );
		if ( is_wp_error( $stored ) ) {
			wp_send_json_error( array( 'message' => $stored->get_error_message() ) );
		}
		$this->cf_state->set_zone( $zone );

		wp_send_json_success(
			array(
				'message' => sprintf(
					/* translators: 1: zone name, 2: plan */
					__( 'Connected to zone %1$s (%2$s plan).', 'blt-secure' ),
					$zone['zone_name'],
					$zone['plan'] ? $zone['plan'] : 'unknown'
				),
				'zone'    => $zone,
			)
		);
	}

	/**
	 * Forget the token and deployment state (rules stay at Cloudflare).
	 *
	 * @return void
	 */
	public function ajax_delete_token() {
		$this->guard();

		$this->plugin->credentials->delete( 'cf_token' );
		$this->cf_state->reset();

		wp_send_json_success( array( 'message' => __( 'Token removed. Rules already deployed at Cloudflare were left untouched.', 'blt-secure' ) ) );
	}

	/**
	 * Deploy a feature.
	 *
	 * @return void
	 */
	public function ajax_deploy() {
		$this->guard();

		$feature = isset( $_POST['feature'] ) ? sanitize_key( wp_unslash( $_POST['feature'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- guard() ran check_ajax_referer.
		if ( ! in_array( $feature, Blt_Secure_Cloudflare_Deployer::FEATURES, true ) ) {
			wp_send_json_error( array( 'message' => __( 'Unknown feature.', 'blt-secure' ) ) );
		}

		$deployer = $this->deployer();
		if ( is_wp_error( $deployer ) ) {
			wp_send_json_error( array( 'message' => $deployer->get_error_message() ) );
		}

		$config = array(
			'login_slug'   => (string) $this->plugin->options->get( 'login', 'slug', '' ),
			'base_path'    => (string) wp_parse_url( home_url(), PHP_URL_PATH ),
			'emails'       => array( get_option( 'admin_email' ) ),
			// The custom pack blocks xmlrpc.php at the edge only while the local
			// kill switch is on, so the edge and PHP never disagree.
			'block_xmlrpc' => $this->block_xmlrpc_at_edge(),
		);
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- guard() ran check_ajax_referer.
		if ( isset( $_POST['paranoia'] ) ) {
			$config['paranoia'] = max( 1, min( 4, absint( wp_unslash( $_POST['paranoia'] ) ) ) );
		}
		if ( isset( $_POST['score_threshold'] ) ) {
			$threshold                 = absint( wp_unslash( $_POST['score_threshold'] ) );
			$config['score_threshold'] = in_array( $threshold, array( 25, 40, 60 ), true ) ? $threshold : 40;
		}
		if ( isset( $_POST['countries'] ) ) {
			$config['countries'] = Blt_Secure_Rule_Definitions::sanitize_country_codes(
				sanitize_text_field( wp_unslash( $_POST['countries'] ) )
			);
		}
		if ( isset( $_POST['login_only'] ) ) {
			$config['login_only'] = '1' === sanitize_text_field( wp_unslash( $_POST['login_only'] ) );
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		// The country selection is NOT persisted to settings: any write to the
		// registered blt_secure_settings option runs through sanitize_settings(),
		// which drops sections that no module owns. The deployment record the
		// deployer stores (countries + login_only) is the source of truth, and
		// the card reads its inputs back from there.
		$result = $deployer->deploy( $feature, $config );

		if ( is_wp_error( $result ) ) {
			$hint = '';
			if ( 'blt_cf_scope' === $result->get_error_code() ) {
				$hint = ' ' . __( 'Your token is missing a permission — edit it at dash.cloudflare.com → My Profile → API Tokens and add the permission named in the card description, then retry.', 'blt-secure' );
			}
			// A budget refusal is a deliberate skip (nothing was changed), which
			// "Deploy all" reports separately from a failure.
			wp_send_json_error(
				array(
					'message' => $result->get_error_message() . $hint,
					'skipped' => 'blt_cf_budget' === $result->get_error_code(),
				)
			);
		}

		wp_send_json_success(
			array(
				'message' => trim( __( 'Deployed.', 'blt-secure' ) . ' ' . implode( ' ', $deployer->notes() ) ),
				'record'  => $result,
			)
		);
	}

	/**
	 * Save the GitHub updates token after proving it can see the repo.
	 *
	 * @return void
	 */
	public function ajax_gh_save_token() {
		$this->guard();

		$token = self::posted_secret( 'token' );
		if ( '' === $token ) {
			wp_send_json_error( array( 'message' => __( 'Token is empty or not in a valid format.', 'blt-secure' ) ) );
		}

		if ( ! $this->plugin->credentials->is_available() ) {
			wp_send_json_error( array( 'message' => __( 'This server has no authenticated-encryption support (libsodium or OpenSSL AES-GCM); the token cannot be stored safely and was NOT saved.', 'blt-secure' ) ) );
		}

		// Verify the token can actually read the plugin repo before storing.
		$repo_path = trim( (string) wp_parse_url( Blt_Secure_Updater::REPO_URL, PHP_URL_PATH ), '/' );
		$response  = wp_remote_get(
			'https://api.github.com/repos/' . $repo_path,
			array(
				'timeout' => 15,
				'headers' => array(
					'Authorization' => 'Bearer ' . $token,
					'Accept'        => 'application/vnd.github+json',
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			wp_send_json_error( array( 'message' => __( 'Could not reach GitHub to verify the token. Try again in a moment.', 'blt-secure' ) ) );
		}
		$status = (int) wp_remote_retrieve_response_code( $response );
		if ( 200 !== $status ) {
			wp_send_json_error(
				array(
					'message' => sprintf(
						/* translators: 1: repository path, 2: HTTP status code */
						__( 'GitHub rejected the token for %1$s (HTTP %2$d). Use a fine-grained personal access token with read-only Contents permission on that repository.', 'blt-secure' ),
						$repo_path,
						$status
					),
				)
			);
		}

		$stored = $this->plugin->credentials->set( Blt_Secure_Updater::TOKEN_KEY, $token );
		if ( is_wp_error( $stored ) ) {
			wp_send_json_error( array( 'message' => $stored->get_error_message() ) );
		}

		wp_send_json_success( array( 'message' => __( 'Token verified and stored encrypted. Update checks are now enabled.', 'blt-secure' ) ) );
	}

	/**
	 * Forget the GitHub updates token.
	 *
	 * @return void
	 */
	public function ajax_gh_delete_token() {
		$this->guard();

		$this->plugin->credentials->delete( Blt_Secure_Updater::TOKEN_KEY );

		wp_send_json_success( array( 'message' => __( 'Token removed. Update checks against the private repository will stop working.', 'blt-secure' ) ) );
	}

	/**
	 * Save a Slack incoming-webhook URL (stored encrypted) and send a test.
	 *
	 * @return void
	 */
	public function ajax_slack_save() {
		$this->guard();

		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- guard() ran check_ajax_referer; the URL is validated below.
		$webhook = isset( $_POST['webhook'] ) && is_string( $_POST['webhook'] ) ? esc_url_raw( trim( wp_unslash( $_POST['webhook'] ) ), array( 'https' ) ) : '';
		if ( '' === $webhook || ! Blt_Secure_Alert_Channels::is_allowed_webhook( $webhook ) ) {
			wp_send_json_error( array( 'message' => __( 'Enter a Slack incoming-webhook URL (https://hooks.slack.com/services/…).', 'blt-secure' ) ) );
		}

		if ( ! $this->plugin->credentials->is_available() ) {
			wp_send_json_error( array( 'message' => __( 'This server has no authenticated-encryption support; the webhook cannot be stored safely and was NOT saved.', 'blt-secure' ) ) );
		}

		// Prove the webhook works before storing it. wp_safe_remote_post()
		// refuses internal addresses; the raw transport error is never shown.
		$test = wp_safe_remote_post(
			$webhook,
			array(
				'timeout'     => 10,
				'redirection' => 0,
				'headers'     => array( 'Content-Type' => 'application/json' ),
				'body'        => wp_json_encode( Blt_Secure_Alert_Channels::slack_payload( __( 'BLT Secure: Slack alerts are now connected.', 'blt-secure' ) ) ),
			)
		);
		if ( is_wp_error( $test ) || 200 !== (int) wp_remote_retrieve_response_code( $test ) ) {
			wp_send_json_error( array( 'message' => __( 'Slack did not accept the webhook. Double-check the URL.', 'blt-secure' ) ) );
		}

		$stored = $this->plugin->credentials->set( 'slack_webhook', $webhook );
		if ( is_wp_error( $stored ) ) {
			wp_send_json_error( array( 'message' => $stored->get_error_message() ) );
		}

		wp_send_json_success( array( 'message' => __( 'Webhook verified and stored. A test message was sent to your Slack channel.', 'blt-secure' ) ) );
	}

	/**
	 * Forget the Slack webhook.
	 *
	 * @return void
	 */
	public function ajax_slack_delete() {
		$this->guard();

		$this->plugin->credentials->delete( 'slack_webhook' );

		wp_send_json_success( array( 'message' => __( 'Slack webhook removed.', 'blt-secure' ) ) );
	}

	/**
	 * Store the per-site fleet token (encrypted).
	 *
	 * @return void
	 */
	public function ajax_fleet_save() {
		$this->guard();

		$token = self::posted_secret( 'token' );
		if ( '' === $token ) {
			wp_send_json_error( array( 'message' => __( 'Enrollment token is empty or not in a valid format.', 'blt-secure' ) ) );
		}
		if ( ! $this->plugin->credentials->is_available() ) {
			wp_send_json_error( array( 'message' => __( 'This server has no authenticated-encryption support; the token cannot be stored safely and was NOT saved.', 'blt-secure' ) ) );
		}

		$stored = $this->plugin->credentials->set( Blt_Secure_Fleet::TOKEN_KEY, $token );
		if ( is_wp_error( $stored ) ) {
			wp_send_json_error( array( 'message' => $stored->get_error_message() ) );
		}

		wp_send_json_success( array( 'message' => __( 'Enrollment token stored. Enable fleet reporting and save, then send a report.', 'blt-secure' ) ) );
	}

	/**
	 * Forget the fleet token.
	 *
	 * @return void
	 */
	public function ajax_fleet_delete() {
		$this->guard();

		$this->plugin->credentials->delete( Blt_Secure_Fleet::TOKEN_KEY );

		wp_send_json_success( array( 'message' => __( 'Fleet token removed.', 'blt-secure' ) ) );
	}

	/**
	 * Send a fleet report now.
	 *
	 * @return void
	 */
	public function ajax_fleet_report() {
		$this->guard();

		if ( ! isset( $this->plugin->modules['fleet'] ) ) {
			wp_send_json_error( array( 'message' => __( 'Fleet reporting is unavailable.', 'blt-secure' ) ) );
		}

		$result = $this->plugin->modules['fleet']->report();
		if ( isset( $result['status'] ) && 'ok' === $result['status'] ) {
			wp_send_json_success( array( 'message' => __( 'Report sent to the dashboard.', 'blt-secure' ) ) );
		}

		// The transport error text stays server-side (in the stored status); the
		// browser only gets a fixed message.
		$message = 'not_configured' === $result['status']
			? __( 'Set the dashboard endpoint (an https:// URL), enable + save, and store an enrollment token first.', 'blt-secure' )
			: __( 'The report could not be sent. Check that the endpoint is a reachable https:// URL and the enrollment token is current.', 'blt-secure' );
		wp_send_json_error( array( 'message' => $message ) );
	}

	/**
	 * Whitelist ("ignore") a scanner finding by fingerprint.
	 *
	 * @return void
	 */
	public function ajax_whitelist_add() {
		$this->guard();

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- guard() ran check_ajax_referer.
		$fingerprint = isset( $_POST['fingerprint'] ) ? sanitize_text_field( wp_unslash( $_POST['fingerprint'] ) ) : '';

		// Only a finding a scanner actually stored can be ignored, and the scanner and label come
		// from that stored finding, not from the request.
		$stored = Blt_Secure_Scan_Whitelist::locate(
			$fingerprint,
			array(
				'core'     => $this->stored_findings( Blt_Secure_Scanner::RESULTS_OPTION, 'issues' ),
				'malware'  => $this->stored_findings( Blt_Secure_Malware::RESULTS_OPTION, 'findings' ),
				'baseline' => $this->stored_findings( Blt_Secure_Baseline::RESULTS_OPTION, 'findings' ),
			)
		);
		if ( null === $stored ) {
			wp_send_json_error( array( 'message' => __( 'That finding is no longer in the latest scan results. Run the scan again.', 'blt-secure' ) ) );
		}

		$finding = $stored['finding'];
		foreach ( array( 'label', 'path', 'key' ) as $field ) {
			if ( ! empty( $finding[ $field ] ) && is_string( $finding[ $field ] ) ) {
				$label = sanitize_text_field( $finding[ $field ] );
				break;
			}
		}

		$this->plugin->whitelist->add(
			$fingerprint,
			array(
				'scanner' => $stored['scanner'],
				'label'   => isset( $label ) ? $label : '',
				'time'    => time(),
				'user'    => get_current_user_id(),
			)
		);

		wp_send_json_success( array( 'message' => __( 'Finding ignored.', 'blt-secure' ) ) );
	}

	/**
	 * A scanner's stored finding list, or an empty array.
	 *
	 * @param string $option Results option name.
	 * @param string $key    Findings key inside the payload.
	 * @return array
	 */
	private function stored_findings( $option, $key ) {
		$payload = get_option( $option, array() );
		return is_array( $payload ) && isset( $payload[ $key ] ) && is_array( $payload[ $key ] ) ? $payload[ $key ] : array();
	}

	/**
	 * Remove a finding from the whitelist (un-ignore it).
	 *
	 * @return void
	 */
	public function ajax_whitelist_remove() {
		$this->guard();

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- guard() ran check_ajax_referer.
		$fingerprint = isset( $_POST['fingerprint'] ) ? sanitize_text_field( wp_unslash( $_POST['fingerprint'] ) ) : '';

		if ( ! Blt_Secure_Scan_Whitelist::is_valid_fingerprint( $fingerprint ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid finding reference.', 'blt-secure' ) ) );
		}

		$this->plugin->whitelist->remove( $fingerprint );
		wp_send_json_success( array( 'message' => __( 'Finding restored.', 'blt-secure' ) ) );
	}

	/**
	 * Whether the local XML-RPC kill switch is on (the module boots when the
	 * setting is off), so the custom pack mirrors it at the edge.
	 *
	 * @return bool
	 */
	public function block_xmlrpc_at_edge() {
		return ! $this->plugin->options->get( 'xmlrpc', 'enabled', false );
	}

	/**
	 * Turn Bot Fight Mode / Super Bot Fight Mode on, or revert it. Never part
	 * of "Deploy all".
	 *
	 * @return void
	 */
	public function ajax_bot_fight() {
		$this->guard();

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- guard() ran check_ajax_referer.
		$enable = isset( $_POST['enable'] ) && '1' === sanitize_text_field( wp_unslash( $_POST['enable'] ) );

		$deployer = $this->deployer();
		if ( is_wp_error( $deployer ) ) {
			wp_send_json_error( array( 'message' => $deployer->get_error_message() ) );
		}

		$result = $enable ? $deployer->enable_bot_fight_mode() : $deployer->revert_bot_fight_mode();
		if ( is_wp_error( $result ) ) {
			$hint = '';
			if ( 'blt_cf_scope' === $result->get_error_code() ) {
				$hint = ' ' . __( 'Your token is missing Zone → Bot Management: Edit — add it at dash.cloudflare.com → My Profile → API Tokens, then retry.', 'blt-secure' );
			}
			wp_send_json_error( array( 'message' => $result->get_error_message() . $hint ) );
		}

		wp_send_json_success(
			array(
				'message' => $enable
					? __( 'Bot protection is on. If webhooks, WP-Cron or an app stop working, use Revert.', 'blt-secure' )
					: __( 'Reverted to the settings the zone had before.', 'blt-secure' ),
				'enabled' => $enable,
			)
		);
	}

	/**
	 * Remove a feature.
	 *
	 * @return void
	 */
	public function ajax_remove() {
		$this->guard();

		$feature = isset( $_POST['feature'] ) ? sanitize_key( wp_unslash( $_POST['feature'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- guard() ran check_ajax_referer.
		if ( ! in_array( $feature, Blt_Secure_Cloudflare_Deployer::FEATURES, true ) ) {
			wp_send_json_error( array( 'message' => __( 'Unknown feature.', 'blt-secure' ) ) );
		}

		$deployer = $this->deployer();
		if ( is_wp_error( $deployer ) ) {
			wp_send_json_error( array( 'message' => $deployer->get_error_message() ) );
		}

		$result = $deployer->remove( $feature );
		if ( is_wp_error( $result ) ) {
			wp_send_json_error( array( 'message' => $result->get_error_message() ) );
		}

		wp_send_json_success( array( 'message' => trim( __( 'Removed.', 'blt-secure' ) . ' ' . implode( ' ', $deployer->notes() ) ) ) );
	}
}
