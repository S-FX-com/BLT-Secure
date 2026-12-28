<?php
/**
 * Advanced tab: IP trust, uninstall behavior, recent events.
 *
 * @var Blt_Secure_Options      $options Settings.
 * @var Blt_Secure_Updater|null $updater Update checker wiring (null on front-end requests).
 *
 * @package Blt_Secure
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$blt_secure_advanced = $options->section( 'advanced' );
$blt_secure_opt      = Blt_Secure_Options::OPTION;
$blt_secure_events   = get_option( 'blt_secure_events', array() );
$blt_secure_events   = is_array( $blt_secure_events ) ? array_slice( array_reverse( $blt_secure_events ), 0, 20 ) : array();
?>
<form method="post" action="options.php" class="blt-settings">
	<?php settings_fields( 'blt_secure' ); ?>

	<div class="blt-card">
		<div class="blt-card-header">
			<h2><?php esc_html_e( 'Client IP detection', 'blt-secure' ); ?></h2>
		</div>
		<div class="blt-card-body">
		<?php
		blt_secure_setting_open(
			__( 'Trust CF-Connecting-IP', 'blt-secure' ),
			__( 'Affects the failed-login lockout: with the wrong setting behind a proxy, one attacker could lock out everyone (or no one).', 'blt-secure' )
		);
		blt_secure_setting_control();
		?>
			<select id="blt-trust-cf" name="<?php echo esc_attr( $blt_secure_opt ); ?>[advanced][trust_cf_header]">
				<option value="auto" <?php selected( $blt_secure_advanced['trust_cf_header'], 'auto' ); ?>><?php esc_html_e( 'Auto (recommended)', 'blt-secure' ); ?></option>
				<option value="always" <?php selected( $blt_secure_advanced['trust_cf_header'], 'always' ); ?>><?php esc_html_e( 'Always', 'blt-secure' ); ?></option>
				<option value="never" <?php selected( $blt_secure_advanced['trust_cf_header'], 'never' ); ?>><?php esc_html_e( 'Never (use REMOTE_ADDR)', 'blt-secure' ); ?></option>
			</select>
		<?php
		blt_secure_setting_close();
		?>
		</div>
	</div>

	<div class="blt-card">
		<div class="blt-card-header">
			<h2><?php esc_html_e( 'Uninstall behavior', 'blt-secure' ); ?></h2>
		</div>
		<div class="blt-card-body">
		<?php
		blt_secure_setting_open( __( 'Delete all data on uninstall', 'blt-secure' ), __( 'Remove all plugin settings and user 2FA data when the plugin is uninstalled.', 'blt-secure' ) );
		blt_secure_setting_control();
		blt_secure_toggle( $blt_secure_opt . '[advanced][delete_data_on_uninstall]', ! empty( $blt_secure_advanced['delete_data_on_uninstall'] ) );
		blt_secure_setting_close();

		blt_secure_setting_open( __( 'Remove Cloudflare rules on uninstall', 'blt-secure' ), __( 'Best-effort removal of the Cloudflare rules this plugin deployed (requires the stored token to still work). Deactivating never touches Cloudflare — removal is always explicit.', 'blt-secure' ) );
		blt_secure_setting_control();
		blt_secure_toggle( $blt_secure_opt . '[advanced][remove_cf_on_uninstall]', ! empty( $blt_secure_advanced['remove_cf_on_uninstall'] ) );
		blt_secure_setting_close();
		?>
		</div>
	</div>

	<?php $blt_secure_alerts = $options->section( 'alerts' ); ?>
	<div class="blt-card">
		<div class="blt-card-header">
			<h2><?php esc_html_e( 'Alert notifications', 'blt-secure' ); ?></h2>
			<p><?php esc_html_e( 'Get notified when a high-signal security event occurs (lockouts, blocked uploads, malware or integrity findings, a new administrator). Notifications of the same type are throttled to avoid floods.', 'blt-secure' ); ?></p>
		</div>
		<div class="blt-card-body">
		<?php
		blt_secure_setting_open( __( 'Email notifications', 'blt-secure' ), __( 'Send alerts by email.', 'blt-secure' ) );
		blt_secure_setting_control();
		blt_secure_toggle( $blt_secure_opt . '[alerts][email_enabled]', ! empty( $blt_secure_alerts['email_enabled'] ) );
		blt_secure_setting_close();
		?>
		<div class="blt-setting">
			<div class="blt-setting-info">
				<div class="blt-setting-title"><?php esc_html_e( 'Notification email', 'blt-secure' ); ?></div>
				<p class="blt-setting-desc"><?php esc_html_e( 'Where to send email alerts. Leave blank to use the site admin email.', 'blt-secure' ); ?></p>
			</div>
			<div class="blt-setting-control">
				<input type="email" name="<?php echo esc_attr( $blt_secure_opt ); ?>[alerts][email_to]" value="<?php echo esc_attr( isset( $blt_secure_alerts['email_to'] ) ? $blt_secure_alerts['email_to'] : '' ); ?>" class="regular-text" placeholder="<?php echo esc_attr( (string) get_option( 'admin_email' ) ); ?>" />
			</div>
		</div>
		<?php
		blt_secure_setting_open( __( 'Slack notifications', 'blt-secure' ), __( 'Post alerts to a Slack channel via an incoming webhook (configured below).', 'blt-secure' ) );
		blt_secure_setting_control();
		blt_secure_toggle( $blt_secure_opt . '[alerts][slack_enabled]', ! empty( $blt_secure_alerts['slack_enabled'] ) );
		blt_secure_setting_close();
		?>
		</div>
	</div>

	<?php $blt_secure_fleet = $options->section( 'fleet' ); ?>
	<div class="blt-card">
		<div class="blt-card-header">
			<h2><?php esc_html_e( 'Fleet reporting', 'blt-secure' ); ?></h2>
			<p><?php esc_html_e( 'Push a compact security-posture snapshot (scores, counts, statuses, versions — never secrets or file contents) to your BLT Secure fleet dashboard. Off by default.', 'blt-secure' ); ?></p>
		</div>
		<div class="blt-card-body">
		<?php
		blt_secure_setting_open( __( 'Enable fleet reporting', 'blt-secure' ), __( 'Send a daily snapshot and an immediate push when a high-signal event occurs.', 'blt-secure' ) );
		blt_secure_setting_control();
		blt_secure_toggle( $blt_secure_opt . '[fleet][enabled]', ! empty( $blt_secure_fleet['enabled'] ) );
		blt_secure_setting_close();
		?>
		<div class="blt-setting">
			<div class="blt-setting-info">
				<div class="blt-setting-title"><?php esc_html_e( 'Dashboard endpoint', 'blt-secure' ); ?></div>
				<p class="blt-setting-desc"><?php esc_html_e( 'The https:// base URL of your fleet dashboard Worker (e.g. https://fleet.example.com). Plain http:// is rejected. Legacy feature — superseded by BLT Connect.', 'blt-secure' ); ?></p>
			</div>
			<div class="blt-setting-control">
				<input type="url" name="<?php echo esc_attr( $blt_secure_opt ); ?>[fleet][endpoint]" value="<?php echo esc_attr( isset( $blt_secure_fleet['endpoint'] ) ? $blt_secure_fleet['endpoint'] : '' ); ?>" class="regular-text" placeholder="https://fleet.example.com" />
			</div>
		</div>
		<?php
		blt_secure_setting_open( __( 'Accept remote commands', 'blt-secure' ), __( 'Let the dashboard queue scans/syncs this site pulls and runs hourly (at most 5 per pull; the response must carry a valid signature). Only a fixed whitelist of scan/sync actions is ever executed — never arbitrary code.', 'blt-secure' ) );
		blt_secure_setting_control();
		blt_secure_toggle( $blt_secure_opt . '[fleet][commands]', ! empty( $blt_secure_fleet['commands'] ) );
		blt_secure_setting_close();
		?>
		</div>
	</div>

	<?php $blt_secure_badge = $options->section( 'badge' ); ?>
	<div class="blt-card">
		<div class="blt-card-header">
			<h2><?php esc_html_e( 'Trust badge', 'blt-secure' ); ?></h2>
			<p><?php esc_html_e( 'Show a "Protected by BLT Secure" badge on your site. It discloses nothing about your security posture — just a padlock and a label.', 'blt-secure' ); ?></p>
		</div>
		<div class="blt-card-body">
		<?php
		blt_secure_setting_open( __( 'Enable the trust badge', 'blt-secure' ), __( 'Registers the [blt_secure_badge] shortcode. Place it in a widget, footer, or page.', 'blt-secure' ) );
		blt_secure_setting_control();
		blt_secure_toggle( $blt_secure_opt . '[badge][enabled]', ! empty( $blt_secure_badge['enabled'] ) );
		blt_secure_setting_close();
		?>
		<?php if ( ! empty( $blt_secure_badge['enabled'] ) ) : ?>
			<div class="blt-setting">
				<div class="blt-setting-info">
					<div class="blt-setting-title"><?php esc_html_e( 'Shortcode', 'blt-secure' ); ?></div>
					<p class="blt-setting-desc"><?php esc_html_e( 'Paste this where you want the badge. Optional attributes: style="dark" and a custom label.', 'blt-secure' ); ?></p>
					<p><code>[blt_secure_badge]</code></p>
					<p><?php echo wp_kses_post( Blt_Secure_Badge::render( __( 'Protected by BLT Secure', 'blt-secure' ) ) ); ?></p>
				</div>
			</div>
		<?php endif; ?>
		</div>
	</div>

	<div class="blt-settings-footer">
		<?php submit_button( null, 'primary blt-save-button', 'submit', false ); ?>
	</div>
</form>

<div class="blt-card">
	<div class="blt-card-header">
		<h2><?php esc_html_e( 'Fleet enrollment', 'blt-secure' ); ?></h2>
	</div>
	<div class="blt-card-body">
	<div class="blt-setting">
		<div class="blt-setting-info">
			<div class="blt-setting-title"><?php esc_html_e( 'Enrollment token', 'blt-secure' ); ?></div>
			<?php if ( is_string( $store->get( Blt_Secure_Fleet::TOKEN_KEY ) ) ) : ?>
				<p id="blt-fleet-status" class="blt-setting-desc">
					<span class="blt-badge blt-badge-ok">✓</span>
					<?php esc_html_e( 'An enrollment token is stored encrypted.', 'blt-secure' ); ?>
				</p>
				<p>
					<button type="button" class="button button-primary" id="blt-fleet-report"><?php esc_html_e( 'Send report now', 'blt-secure' ); ?></button>
					<button type="button" class="button" id="blt-fleet-disconnect"><?php esc_html_e( 'Remove token', 'blt-secure' ); ?></button>
					<span id="blt-fleet-msg" class="blt-card-message"></span>
				</p>
			<?php else : ?>
				<p>
					<input type="password" id="blt-fleet-token" class="regular-text" autocomplete="off" placeholder="<?php esc_attr_e( 'paste enrollment token', 'blt-secure' ); ?>" />
					<button type="button" class="button" id="blt-fleet-connect"><?php esc_html_e( 'Save token', 'blt-secure' ); ?></button>
				</p>
				<p id="blt-fleet-status" class="blt-setting-desc"></p>
				<p class="blt-setting-desc"><?php esc_html_e( 'Generate an enrollment token for this site in your fleet dashboard and paste it here. It is stored encrypted and used to authenticate reports.', 'blt-secure' ); ?></p>
			<?php endif; ?>
		</div>
	</div>
	</div>
</div>

<div class="blt-card">
	<div class="blt-card-header">
		<h2><?php esc_html_e( 'Slack webhook', 'blt-secure' ); ?></h2>
	</div>
	<div class="blt-card-body">
	<div class="blt-setting">
		<div class="blt-setting-info">
			<div class="blt-setting-title"><?php esc_html_e( 'Incoming webhook URL', 'blt-secure' ); ?></div>
			<?php if ( is_string( $store->get( 'slack_webhook' ) ) ) : ?>
				<p id="blt-slack-status" class="blt-setting-desc">
					<span class="blt-badge blt-badge-ok">✓</span>
					<?php esc_html_e( 'A Slack webhook is stored encrypted. Enable "Slack notifications" above to use it.', 'blt-secure' ); ?>
				</p>
				<p><button type="button" class="button" id="blt-slack-disconnect"><?php esc_html_e( 'Remove webhook', 'blt-secure' ); ?></button></p>
			<?php else : ?>
				<p>
					<input type="url" id="blt-slack-webhook" class="regular-text" autocomplete="off" placeholder="https://hooks.slack.com/services/…" />
					<button type="button" class="button" id="blt-slack-connect"><?php esc_html_e( 'Verify & save', 'blt-secure' ); ?></button>
				</p>
				<p id="blt-slack-status" class="blt-setting-desc"></p>
				<p class="blt-setting-desc"><?php esc_html_e( 'Create an incoming webhook in your Slack workspace (Apps → Incoming Webhooks) and paste the URL here. A test message is sent when you save; the URL is stored encrypted.', 'blt-secure' ); ?></p>
			<?php endif; ?>
		</div>
	</div>
	</div>
</div>

<div class="blt-card">
	<div class="blt-card-header">
		<h2><?php esc_html_e( 'Plugin updates', 'blt-secure' ); ?></h2>
	</div>
	<div class="blt-card-body">
	<div class="blt-setting">
		<div class="blt-setting-info">
			<div class="blt-setting-title"><?php esc_html_e( 'GitHub access token', 'blt-secure' ); ?></div>
			<?php $blt_secure_repo_public = Blt_Secure_Updater::repo_public(); ?>
			<?php if ( defined( 'BLT_SECURE_GITHUB_TOKEN' ) && BLT_SECURE_GITHUB_TOKEN ) : ?>
				<p class="blt-setting-desc">
					<span class="blt-badge blt-badge-ok">✓</span>
					<?php esc_html_e( 'The token is provided by the BLT_SECURE_GITHUB_TOKEN constant in wp-config.php.', 'blt-secure' ); ?>
				</p>
			<?php elseif ( is_string( $store->get( Blt_Secure_Updater::TOKEN_KEY ) ) ) : ?>
				<p id="blt-gh-status" class="blt-setting-desc">
					<span class="blt-badge blt-badge-ok">✓</span>
					<?php esc_html_e( 'A token is stored encrypted and used for update checks.', 'blt-secure' ); ?>
				</p>
				<p><button type="button" class="button" id="blt-gh-disconnect"><?php esc_html_e( 'Remove token', 'blt-secure' ); ?></button></p>
			<?php else : ?>
				<?php if ( $blt_secure_repo_public ) : ?>
					<p id="blt-gh-status-public" class="blt-setting-desc">
						<span class="blt-badge blt-badge-ok">✓</span>
						<?php esc_html_e( 'Updates are enabled automatically — the plugin repository is public, so no token is required.', 'blt-secure' ); ?>
					</p>
				<?php endif; ?>
				<p>
					<input type="password" id="blt-gh-token" class="regular-text" autocomplete="off" placeholder="<?php esc_attr_e( 'github_pat_…', 'blt-secure' ); ?>" />
					<button type="button" class="button" id="blt-gh-connect"><?php esc_html_e( 'Verify & save', 'blt-secure' ); ?></button>
				</p>
				<p id="blt-gh-status" class="blt-setting-desc"></p>
				<p class="blt-setting-desc">
					<?php
					if ( $blt_secure_repo_public ) {
						esc_html_e( 'A token is optional: add one only to raise the GitHub API rate limit on hosts that share an outbound IP, or if the repository is later made private. Create a fine-grained personal access token with read-only Contents permission on S-FX-com/BLT-Secure only (do not use a classic token — its repo scope grants write access to every repository you own). The token is stored encrypted. Alternatively, define BLT_SECURE_GITHUB_TOKEN in wp-config.php.', 'blt-secure' );
					} else {
						esc_html_e( 'BLT Secure updates itself from a private GitHub repository, which requires a token. Create a fine-grained personal access token with read-only Contents permission on S-FX-com/BLT-Secure only (do not use a classic token — its repo scope grants write access to every repository you own). The token is stored encrypted. Alternatively, define BLT_SECURE_GITHUB_TOKEN in wp-config.php.', 'blt-secure' );
					}
					?>
				</p>
			<?php endif; ?>
		</div>
	</div>
	<div class="blt-setting">
		<div class="blt-setting-info">
			<div class="blt-setting-title"><?php esc_html_e( 'Update checks', 'blt-secure' ); ?></div>
			<?php
			/*
			 * The automatic check runs once a day at midnight site time (the
			 * shared BLT family update policy). This link is the same manual
			 * check the Plugins screen offers: it runs immediately and ignores
			 * that daily floor.
			 */
			$blt_secure_last_check = null !== $updater ? BLT_Family_Updates::last_check_time( $updater->checker() ) : 0;
			?>
			<p class="blt-setting-desc">
				<?php
				if ( $blt_secure_last_check > 0 ) {
					printf(
						/* translators: %s: human-readable time difference, e.g. "3 hours" */
						esc_html__( 'Checked %s ago. BLT Secure checks for updates automatically once a day, at midnight site time.', 'blt-secure' ),
						esc_html( human_time_diff( $blt_secure_last_check, time() ) )
					);
				} else {
					esc_html_e( 'BLT Secure checks for updates automatically once a day, at midnight site time.', 'blt-secure' );
				}
				?>
			</p>
			<p class="blt-setting-desc">
				<?php
				if ( ! Blt_Secure_Release_Signature::sodium_available() ) {
					esc_html_e( 'Release signatures: this server has no libsodium, so signed updates cannot be verified and will be refused.', 'blt-secure' );
				} elseif ( Blt_Secure_Release_Signature::key_is_placeholder() ) {
					esc_html_e( 'Release signatures: this build carries a placeholder signing key, so every update will be refused until a build with the real key is installed.', 'blt-secure' );
				} else {
					esc_html_e( 'Release signatures: every update is verified against the BLT Secure release key before it is installed.', 'blt-secure' );
				}
				?>
			</p>
			<?php
			/*
			 * Only for users who can actually reach the destination. The link
			 * lands on plugins.php, which needs 'activate_plugins'; this screen
			 * only needs 'manage_options'. On multisite those come apart —
			 * map_meta_cap() maps 'activate_plugins' to 'manage_network_plugins'
			 * unless the network exposes the Plugins menu — so a subsite admin
			 * would see the button and get "Sorry, you are not allowed to manage
			 * plugins for this site" instead of an update check.
			 */
			if ( current_user_can( 'activate_plugins' ) ) :
				?>
				<p>
					<a class="button" href="<?php echo esc_url( BLT_Family_Updates::check_now_url( 'blt-secure' ) ); ?>">
						<?php esc_html_e( 'Check for Updates', 'blt-secure' ); ?>
					</a>
				</p>
			<?php endif; ?>
		</div>
	</div>
	</div>
</div>

<div class="blt-card">
	<div class="blt-card-header">
		<h2><?php esc_html_e( 'Threat-intel blocklist (Cloudflare)', 'blt-secure' ); ?></h2>
	</div>
	<div class="blt-card-body">
	<div class="blt-setting">
		<div class="blt-setting-info">
			<div class="blt-setting-title"><?php esc_html_e( 'IOC feed sync', 'blt-secure' ); ?></div>
			<?php
			$blt_secure_ioc_state  = $ioc ? $ioc->latest() : null;
			$blt_secure_ioc_status = is_array( $blt_secure_ioc_state ) && isset( $blt_secure_ioc_state['status'] ) ? $blt_secure_ioc_state['status'] : '';
			$blt_secure_ioc_msg    = '';
			switch ( $blt_secure_ioc_status ) {
				case 'ok':
					$blt_secure_ioc_msg = sprintf(
						/* translators: 1: number of indicators, 2: human time diff */
						__( '%1$d indicators synced to the Cloudflare IP List %2$s ago.', 'blt-secure' ),
						isset( $blt_secure_ioc_state['count'] ) ? (int) $blt_secure_ioc_state['count'] : 0,
						human_time_diff( (int) $blt_secure_ioc_state['time'], time() )
					);
					break;
				case 'no_token':
					$blt_secure_ioc_msg = __( 'Connect a Cloudflare token on the Cloudflare tab to enable edge blocking.', 'blt-secure' );
					break;
				case 'no_feeds':
					$blt_secure_ioc_msg = __( 'No threat-intel feeds are enabled. Enable an ip-list or ioc-json feed in feeds/feeds.json.', 'blt-secure' );
					break;
				case 'empty':
					$blt_secure_ioc_msg = __( 'The enabled feeds returned no usable indicators.', 'blt-secure' );
					break;
				case 'error':
					$blt_secure_ioc_msg = isset( $blt_secure_ioc_state['error'] ) ? $blt_secure_ioc_state['error'] : __( 'The last sync failed.', 'blt-secure' );
					break;
				default:
					$blt_secure_ioc_msg = __( 'No sync has run yet. Enable feeds and connect Cloudflare, then sync.', 'blt-secure' );
			}
			?>
			<p class="blt-setting-desc">
				<?php if ( 'ok' === $blt_secure_ioc_status ) : ?>
					<span class="blt-badge blt-badge-ok">✓</span>
				<?php endif; ?>
				<?php echo esc_html( $blt_secure_ioc_msg ); ?>
			</p>
			<p class="blt-setting-desc">
				<?php esc_html_e( 'Pulls the enabled abuse.ch / Spamhaus-style feeds and blocks their IPs at the Cloudflare edge. Requires the token to also carry Account → Account Filter Lists: Edit.', 'blt-secure' ); ?>
			</p>
			<p>
				<button type="button" class="button" id="blt-ioc-run"><?php esc_html_e( 'Sync now', 'blt-secure' ); ?></button>
				<span id="blt-ioc-status" class="blt-card-message"></span>
			</p>
			<?php
			$blt_secure_changelog = ( new Blt_Secure_Feed_Changelog() )->entries( 10 );
			if ( ! empty( $blt_secure_changelog ) ) :
				?>
				<p class="blt-setting-title" style="margin-top:16px;"><?php esc_html_e( 'Recent feed changes', 'blt-secure' ); ?></p>
				<ul class="blt-hc-list">
					<?php foreach ( $blt_secure_changelog as $blt_secure_cl ) : ?>
						<li class="blt-hc-item blt-hc-skip">
							<span class="blt-hc-body">
								<span class="blt-hc-title"><?php echo esc_html( wp_date( 'Y-m-d H:i', (int) $blt_secure_cl['time'] ) ); ?></span>
								<span class="blt-hc-msg">
									<?php
									printf(
										/* translators: 1: total, 2: added, 3: removed */
										esc_html__( '%1$d indicators (+%2$d / −%3$d since last refresh)', 'blt-secure' ),
										(int) $blt_secure_cl['total'],
										(int) $blt_secure_cl['added'],
										(int) $blt_secure_cl['removed']
									);
									?>
								</span>
							</span>
						</li>
					<?php endforeach; ?>
				</ul>
			<?php endif; ?>
		</div>
	</div>
	</div>
</div>

<div class="blt-card">
	<div class="blt-card-header">
		<h2><?php esc_html_e( 'Recent security events', 'blt-secure' ); ?></h2>
	</div>
	<div class="blt-card-body">
<?php if ( empty( $blt_secure_events ) ) : ?>
	<div class="blt-empty">
		<span class="blt-empty-title"><?php esc_html_e( 'No events recorded yet', 'blt-secure' ); ?></span>
		<span><?php esc_html_e( 'Lockouts, blocked uploads and integrity findings show up here as they happen.', 'blt-secure' ); ?></span>
	</div>
<?php else : ?>
	<table class="widefat striped">
		<thead>
			<tr>
				<th><?php esc_html_e( 'Time', 'blt-secure' ); ?></th>
				<th><?php esc_html_e( 'Event', 'blt-secure' ); ?></th>
				<th><?php esc_html_e( 'Details', 'blt-secure' ); ?></th>
			</tr>
		</thead>
		<tbody>
			<?php foreach ( $blt_secure_events as $blt_secure_event ) : ?>
				<tr>
					<td><?php echo esc_html( wp_date( 'Y-m-d H:i:s', isset( $blt_secure_event['time'] ) ? (int) $blt_secure_event['time'] : 0 ) ); ?></td>
					<td><code><?php echo esc_html( isset( $blt_secure_event['type'] ) ? $blt_secure_event['type'] : '' ); ?></code></td>
					<td><code><?php echo esc_html( wp_json_encode( isset( $blt_secure_event['context'] ) ? $blt_secure_event['context'] : array() ) ); ?></code></td>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
<?php endif; ?>
	</div>
</div>
