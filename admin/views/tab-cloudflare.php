<?php
/**
 * Cloudflare tab: token + deploy cards (AJAX).
 *
 * @var Blt_Secure_Options          $options  Settings.
 * @var Blt_Secure_Cloudflare_State $cf_state CF state.
 * @var Blt_Secure_Credential_Store $store    Credential store.
 * @var Blt_Secure_Admin            $admin    Controller.
 *
 * @package Blt_Secure
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$blt_secure_zone      = $cf_state->zone();
$blt_secure_has_token = '' !== Blt_Secure_Cloudflare_Api::resolve_token( $store );
$blt_secure_connected = $blt_secure_has_token && ! empty( $blt_secure_zone['zone_id'] );
$blt_secure_plan      = Blt_Secure_Rule_Definitions::normalize_plan( isset( $blt_secure_zone['plan'] ) ? $blt_secure_zone['plan'] : '' );
$blt_secure_base      = (string) wp_parse_url( home_url(), PHP_URL_PATH );
$blt_secure_site_host = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
$blt_secure_drifted   = $blt_secure_connected && ! empty( $blt_secure_zone['host'] ) && strtolower( (string) $blt_secure_zone['host'] ) !== $blt_secure_site_host;

// Custom rules this plugin currently holds in the zone (budget display).
$blt_secure_rules_used = 0;
foreach ( array( 'custom_pack', 'country_block', 'leaked_creds', 'ioc' ) as $blt_secure_custom_feature ) {
	$blt_secure_custom_record = $cf_state->deployment( $blt_secure_custom_feature );
	if ( is_array( $blt_secure_custom_record ) && ! empty( $blt_secure_custom_record['rule_ids'] ) ) {
		$blt_secure_rules_used += count( (array) $blt_secure_custom_record['rule_ids'] );
	}
}
$blt_secure_rules_limit = Blt_Secure_Rule_Definitions::custom_rule_limit( $blt_secure_plan );
?>
<div class="blt-cf">

	<h2><?php esc_html_e( 'Connection', 'blt-secure' ); ?></h2>

	<?php if ( ! $store->is_available() ) : ?>
		<div class="notice notice-error inline"><p>
			<?php esc_html_e( 'This server has no authenticated-encryption support (libsodium or OpenSSL AES-GCM). A Cloudflare token cannot be stored safely, so edge features are unavailable.', 'blt-secure' ); ?>
		</p></div>
	<?php else : ?>

		<p class="description" style="max-width:720px;">
			<?php esc_html_e( 'Create a custom API token at dash.cloudflare.com → My Profile → API Tokens with: Zone → Zone: Read, Zone → Zone WAF: Edit (scoped to this site’s zone). Add Account → Access: Apps and Policies: Edit only if you want the Cloudflare Access feature.', 'blt-secure' ); ?>
		</p>

		<div class="blt-field">
			<div class="blt-field-label"><label for="blt-cf-token"><?php esc_html_e( 'API token', 'blt-secure' ); ?></label></div>
			<div>
				<?php if ( $blt_secure_connected ) : ?>
					<p id="blt-cf-status">
						<span class="blt-badge blt-badge-ok">✓</span>
						<?php
						printf(
							/* translators: 1: zone name, 2: plan name */
							esc_html__( 'Connected to zone %1$s (%2$s plan). The token is stored encrypted.', 'blt-secure' ),
							'<strong>' . esc_html( $blt_secure_zone['zone_name'] ) . '</strong>',
							esc_html( $blt_secure_zone['plan'] ? $blt_secure_zone['plan'] : 'unknown' )
						);
						?>
					</p>
					<button type="button" class="button" id="blt-cf-disconnect"><?php esc_html_e( 'Disconnect (forget token)', 'blt-secure' ); ?></button>
				<?php else : ?>
					<input type="password" id="blt-cf-token" class="regular-text" autocomplete="off" placeholder="<?php esc_attr_e( 'Paste your zone-scoped API token', 'blt-secure' ); ?>" />
					<button type="button" class="button button-primary" id="blt-cf-connect"><?php esc_html_e( 'Verify & save', 'blt-secure' ); ?></button>
					<p id="blt-cf-status" class="description"></p>
				<?php endif; ?>
			</div>
		</div>

		<?php if ( $blt_secure_drifted ) : ?>
			<div class="notice notice-warning inline"><p>
				<?php
				printf(
					/* translators: 1: host Cloudflare was connected for, 2: this site's host */
					esc_html__( 'Cloudflare was connected for %1$s but this site is now %2$s. Deploy and Remove are blocked until you disconnect and reconnect the token on this site, so a moved site or a staging clone cannot change the live zone.', 'blt-secure' ),
					'<strong>' . esc_html( $blt_secure_zone['host'] ) . '</strong>',
					'<strong>' . esc_html( $blt_secure_site_host ) . '</strong>'
				);
				?>
			</p></div>
		<?php endif; ?>

		<h2><?php esc_html_e( 'Edge protections', 'blt-secure' ); ?></h2>
		<?php if ( $blt_secure_connected && $blt_secure_rules_limit > 0 ) : ?>
			<p class="description" style="max-width:720px;">
				<?php
				printf(
					/* translators: 1: custom rules this plugin holds, 2: plan name, 3: plan custom-rule limit */
					esc_html__( 'Custom rules used by this plugin: %1$d (your %2$s plan allows %3$d per zone, shared with any rules you created yourself). A card that does not fit is skipped with an explanation instead of failing halfway.', 'blt-secure' ),
					(int) $blt_secure_rules_used,
					esc_html( $blt_secure_plan ),
					(int) $blt_secure_rules_limit
				);
				?>
			</p>
		<?php endif; ?>
		<?php if ( ! $blt_secure_connected ) : ?>
			<p class="description"><?php esc_html_e( 'Connect a token above to enable one-click deployment.', 'blt-secure' ); ?></p>
		<?php else : ?>
			<p class="blt-deploy-all-row">
				<button type="button" class="button button-primary" id="blt-cf-deploy-all"><?php esc_html_e( 'Deploy all protections', 'blt-secure' ); ?></button>
				<span id="blt-cf-deploy-all-status" class="description"></span>
			</p>
			<p class="description" style="max-width:720px;">
				<?php esc_html_e( 'One click deploys every card below with its current settings. Cloudflare Access is excluded (deploy it separately — it changes how you sign in), and country blocking is skipped until you list countries on its card.', 'blt-secure' ); ?>
			</p>
		<?php endif; ?>

		<div class="blt-cards">
			<?php
			$blt_secure_login_slug = (string) $options->get( 'login', 'slug', '' );

			// The country card renders what is live at the edge: the deployer's
			// deployment record carries the deployed selection (settings can't —
			// the Settings API sanitizer owns that option and drops this section).
			$blt_secure_cb_record  = $cf_state->deployment( 'country_block' );
			$blt_secure_countries  = ( is_array( $blt_secure_cb_record ) && isset( $blt_secure_cb_record['countries'] ) && is_array( $blt_secure_cb_record['countries'] ) ) ? $blt_secure_cb_record['countries'] : array();
			$blt_secure_login_only = is_array( $blt_secure_cb_record ) && ! empty( $blt_secure_cb_record['login_only'] );

			foreach ( $admin->cf_cards() as $blt_secure_feature => $blt_secure_card ) :
				$blt_secure_record    = $cf_state->deployment( $blt_secure_feature );
				$blt_secure_deployed  = null !== $blt_secure_record;
				$blt_secure_stale     = false;
				$blt_secure_stale_msg = '';
				$blt_secure_partial   = $blt_secure_deployed && is_array( $blt_secure_record ) && ! empty( $blt_secure_record['partial'] );
				$blt_secure_slug_msg  = __( 'Your login slug changed since this rule was deployed — redeploy to update it.', 'blt-secure' );
				$blt_secure_def_msg   = __( 'The rule definition changed in this plugin version — redeploy to update it.', 'blt-secure' );
				if ( $blt_secure_deployed && ! $blt_secure_partial ) {
					if ( 'rate_limit' === $blt_secure_feature ) {
						$blt_secure_stale     = $cf_state->is_stale( 'rate_limit', Blt_Secure_Rule_Definitions::config_hash( Blt_Secure_Rule_Definitions::rate_limit_rules( $blt_secure_login_slug, $blt_secure_plan, $blt_secure_base ) ) );
						$blt_secure_stale_msg = $blt_secure_slug_msg;
					} elseif ( 'country_block' === $blt_secure_feature && ! empty( $blt_secure_countries ) ) {
						$blt_secure_stale     = $cf_state->is_stale( 'country_block', Blt_Secure_Rule_Definitions::config_hash( Blt_Secure_Rule_Definitions::country_block_rules( $blt_secure_countries, $blt_secure_login_only, $blt_secure_login_slug, $blt_secure_base ) ) );
						$blt_secure_stale_msg = $blt_secure_slug_msg;
					} elseif ( 'custom_pack' === $blt_secure_feature ) {
						$blt_secure_stale     = $cf_state->is_stale( 'custom_pack', Blt_Secure_Rule_Definitions::config_hash( Blt_Secure_Rule_Definitions::custom_pack_rules( $blt_secure_base, array( 'block_xmlrpc' => $admin->block_xmlrpc_at_edge() ) ) ) );
						$blt_secure_stale_msg = $blt_secure_def_msg;
					} elseif ( 'leaked_creds' === $blt_secure_feature ) {
						$blt_secure_stale     = $cf_state->is_stale( 'leaked_creds', Blt_Secure_Rule_Definitions::config_hash( Blt_Secure_Rule_Definitions::leaked_creds_rules( $blt_secure_plan ) ) );
						$blt_secure_stale_msg = __( 'Your Cloudflare plan changed since this was deployed — redeploy to use the matching check.', 'blt-secure' );
					} elseif ( 'access' === $blt_secure_feature && ! empty( $blt_secure_zone['host'] ) ) {
						$blt_secure_stale     = $cf_state->is_stale( 'access', Blt_Secure_Rule_Definitions::access_config_hash( $blt_secure_zone['host'], $blt_secure_login_slug, array( (string) get_option( 'admin_email' ) ), $blt_secure_base ) );
						$blt_secure_stale_msg = __( 'The login slug or admin email changed since this was deployed — redeploy to update it.', 'blt-secure' );
					}
				}
				?>
				<div class="blt-card" data-feature="<?php echo esc_attr( $blt_secure_feature ); ?>">
					<h3><?php echo esc_html( $blt_secure_card['title'] ); ?></h3>
					<p><?php echo esc_html( $blt_secure_card['desc'] ); ?></p>

					<?php if ( 'country_block' === $blt_secure_feature ) : ?>
						<p class="blt-country-controls">
							<label for="blt-countries-input"><?php esc_html_e( 'Countries to block (two-letter ISO codes, comma-separated):', 'blt-secure' ); ?></label><br />
							<input type="text" id="blt-countries-input" class="blt-countries regular-text" value="<?php echo esc_attr( implode( ', ', $blt_secure_countries ) ); ?>" placeholder="<?php esc_attr_e( 'e.g. CN, RU, KP', 'blt-secure' ); ?>" />
						</p>
						<p class="blt-country-controls">
							<label class="blt-toggle">
								<input type="checkbox" class="blt-country-login-only" <?php checked( $blt_secure_login_only ); ?> />
								<span class="blt-toggle-track" aria-hidden="true"><span class="blt-toggle-thumb"></span></span>
								<span class="blt-toggle-text">
									<span class="blt-toggle-label"><?php esc_html_e( 'Only block the login endpoints (visitors from these countries can still view the site)', 'blt-secure' ); ?></span>
								</span>
							</label>
						</p>
					<?php endif; ?>

					<?php if ( 'waf_managed' === $blt_secure_feature ) : ?>
						<p class="blt-waf-controls">
							<label><?php esc_html_e( 'OWASP paranoia:', 'blt-secure' ); ?>
								<select class="blt-paranoia">
									<?php for ( $blt_secure_pl = 1; $blt_secure_pl <= 4; $blt_secure_pl++ ) : ?>
										<option value="<?php echo esc_attr( $blt_secure_pl ); ?>" <?php selected( 2, $blt_secure_pl ); ?>>PL<?php echo esc_html( $blt_secure_pl ); ?></option>
									<?php endfor; ?>
								</select>
							</label>
							<label><?php esc_html_e( 'Sensitivity:', 'blt-secure' ); ?>
								<select class="blt-threshold">
									<option value="60"><?php esc_html_e( 'Low (threshold 60)', 'blt-secure' ); ?></option>
									<option value="40" selected><?php esc_html_e( 'Medium (threshold 40)', 'blt-secure' ); ?></option>
									<option value="25"><?php esc_html_e( 'High (threshold 25)', 'blt-secure' ); ?></option>
								</select>
							</label>
						</p>
					<?php endif; ?>

					<p class="blt-card-status">
						<?php if ( $blt_secure_partial ) : ?>
							<span class="blt-badge blt-badge-warn"><?php esc_html_e( 'Partially deployed', 'blt-secure' ); ?></span>
							<em><?php esc_html_e( 'A previous deploy did not finish. Redeploy to complete it, or Remove to clear what was created.', 'blt-secure' ); ?></em>
						<?php elseif ( $blt_secure_stale ) : ?>
							<span class="blt-badge blt-badge-warn"><?php esc_html_e( 'Update available', 'blt-secure' ); ?></span>
							<em><?php echo esc_html( $blt_secure_stale_msg ); ?></em>
						<?php elseif ( $blt_secure_deployed ) : ?>
							<span class="blt-badge blt-badge-ok"><?php esc_html_e( 'Deployed', 'blt-secure' ); ?></span>
							<?php if ( isset( $blt_secure_record['tier'] ) && 'free' === $blt_secure_record['tier'] ) : ?>
								<em><?php esc_html_e( 'Free plan: the limited Free Managed Ruleset was deployed (paid managed rulesets need Pro or higher).', 'blt-secure' ); ?></em>
							<?php endif; ?>
						<?php else : ?>
							<span class="blt-badge"><?php esc_html_e( 'Not deployed', 'blt-secure' ); ?></span>
						<?php endif; ?>
					</p>

					<p class="blt-card-actions">
						<button type="button" class="button button-primary blt-deploy" <?php disabled( ! $blt_secure_connected ); ?>>
							<?php echo $blt_secure_deployed ? esc_html__( 'Redeploy', 'blt-secure' ) : esc_html__( 'Deploy', 'blt-secure' ); ?>
						</button>
						<button type="button" class="button blt-remove" <?php disabled( ! $blt_secure_connected || ! $blt_secure_deployed ); ?>>
							<?php esc_html_e( 'Remove', 'blt-secure' ); ?>
						</button>
						<span class="blt-card-message description"></span>
					</p>
				</div>
			<?php endforeach; ?>
		</div>

		<?php
		$blt_secure_bot_record  = $cf_state->deployment( Blt_Secure_Cloudflare_Deployer::BOT_FIGHT_KEY );
		$blt_secure_bot_on      = is_array( $blt_secure_bot_record );
		$blt_secure_bot_product = Blt_Secure_Rule_Definitions::bot_product( $blt_secure_plan );
		$blt_secure_bot_title   = 'sbfm' === $blt_secure_bot_product ? __( 'Super Bot Fight Mode', 'blt-secure' ) : __( 'Bot Fight Mode', 'blt-secure' );
		?>
		<div class="blt-card blt-card-opt-in" id="blt-bot-fight">
			<h3><?php echo esc_html( $blt_secure_bot_title ); ?> <span class="blt-badge"><?php esc_html_e( 'Opt-in', 'blt-secure' ); ?></span></h3>
			<p>
				<?php
				if ( 'sbfm' === $blt_secure_bot_product ) {
					esc_html_e( 'Challenges traffic Cloudflare scores as definitely automated, leaves verified bots and static resources alone, and turns on the WordPress optimisation. "Likely automated" is not changed: it catches real browsers behind corporate proxies and every Cloudflare Tunnel origin, so opt into that one in the dashboard if you want it.', 'blt-secure' );
				} elseif ( 'enterprise' === $blt_secure_bot_product ) {
					esc_html_e( 'Enterprise zones use Bot Management, which is configured in the Cloudflare dashboard.', 'blt-secure' );
				} else {
					esc_html_e( 'Cloudflare\'s free Bot Fight Mode challenges requests that match known bot patterns before they reach your server.', 'blt-secure' );
				}
				?>
			</p>
			<p class="description">
				<strong><?php esc_html_e( 'Read before turning on:', 'blt-secure' ); ?></strong>
				<?php esc_html_e( 'Bot Fight Mode cannot be bypassed by WAF skip rules or IP allow-lists. It may challenge Jetpack, WooCommerce and payment-gateway webhooks, WP-Cron loopback requests and mobile-app API traffic. It is never part of "Deploy all". Revert puts back exactly the settings the zone had before. Needs the token permission Zone → Bot Management: Edit.', 'blt-secure' ); ?>
			</p>
			<p class="blt-card-status">
				<?php if ( $blt_secure_bot_on ) : ?>
					<span class="blt-badge blt-badge-ok"><?php esc_html_e( 'On', 'blt-secure' ); ?></span>
				<?php else : ?>
					<span class="blt-badge"><?php esc_html_e( 'Off', 'blt-secure' ); ?></span>
				<?php endif; ?>
			</p>
			<p class="blt-card-actions">
				<button type="button" class="button button-primary blt-bot-enable" <?php disabled( ! $blt_secure_connected || 'enterprise' === $blt_secure_bot_product ); ?>>
					<?php esc_html_e( 'Turn on', 'blt-secure' ); ?>
				</button>
				<button type="button" class="button blt-bot-revert" <?php disabled( ! $blt_secure_connected || ! $blt_secure_bot_on ); ?>>
					<?php esc_html_e( 'Revert', 'blt-secure' ); ?>
				</button>
				<span class="blt-card-message description"></span>
			</p>
		</div>

	<?php endif; ?>
</div>
