<?php
/**
 * Scanner tab: core file integrity + malware signature results.
 *
 * @var Blt_Secure_Scanner|null       $scanner   Core scanner module (null if disabled).
 * @var Blt_Secure_Malware|null       $malware   Malware module (null if disabled).
 * @var Blt_Secure_Baseline|null      $baseline  Baseline module (null if disabled).
 * @var Blt_Secure_Filemon|null       $filemon   File-change monitor module (null if disabled).
 * @var Blt_Secure_Scan_Whitelist     $whitelist Shared finding whitelist.
 *
 * @package Blt_Secure
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$blt_secure_scan = $scanner ? $scanner->latest() : null;
$blt_secure_mw   = $malware ? $malware->latest() : null;

$blt_secure_core_issues  = ( $blt_secure_scan && ! empty( $blt_secure_scan['issues'] ) ) ? $blt_secure_scan['issues'] : array();
$blt_secure_core_active  = $whitelist->active( $blt_secure_core_issues );
$blt_secure_core_ignored = $whitelist->ignored( $blt_secure_core_issues );
$blt_secure_mw_findings  = ( $blt_secure_mw && ! empty( $blt_secure_mw['findings'] ) ) ? $blt_secure_mw['findings'] : array();
$blt_secure_mw_active    = $whitelist->active( $blt_secure_mw_findings );
$blt_secure_mw_ignored   = $whitelist->ignored( $blt_secure_mw_findings );

$blt_secure_core_meta = array(
	Blt_Secure_Core_Scanner::STATUS_MODIFIED => __( 'Modified', 'blt-secure' ),
	Blt_Secure_Core_Scanner::STATUS_MISSING  => __( 'Missing', 'blt-secure' ),
	Blt_Secure_Core_Scanner::STATUS_UNKNOWN  => __( 'Unexpected', 'blt-secure' ),
);

$blt_secure_sev_class = array(
	'critical' => 'blt-hc-fail',
	'high'     => 'blt-hc-fail',
	'medium'   => 'blt-hc-warn',
	'low'      => 'blt-hc-warn',
);
?>
<div class="blt-hc">

	<h2 class="blt-hc-cat"><?php esc_html_e( 'Core file integrity', 'blt-secure' ); ?></h2>
	<p class="description">
		<?php esc_html_e( 'Verifies your WordPress core files against the official md5 checksums published by WordPress.org. Modified, missing, or unexpected files in wp-admin and wp-includes can indicate a compromise. Runs automatically once a day.', 'blt-secure' ); ?>
	</p>

	<?php if ( null === $scanner ) : ?>
		<div class="notice notice-warning inline"><p><?php esc_html_e( 'The core scanner is disabled.', 'blt-secure' ); ?></p></div>
	<?php else : ?>

		<?php if ( $blt_secure_scan && empty( $blt_secure_scan['error'] ) ) : ?>
			<?php
			$blt_secure_issue_count = count( $blt_secure_core_active );
			$blt_secure_clean       = ( 0 === $blt_secure_issue_count );
			?>
			<div class="blt-hc-scoreboard">
				<div class="blt-hc-score <?php echo $blt_secure_clean ? 'blt-hc-score-good' : 'blt-hc-score-bad'; ?>">
					<span class="blt-hc-score-num"><?php echo $blt_secure_clean ? '✓' : esc_html( $blt_secure_issue_count ); ?></span>
					<span class="blt-hc-score-label"><?php echo $blt_secure_clean ? esc_html__( 'Core intact', 'blt-secure' ) : esc_html__( 'Issues', 'blt-secure' ); ?></span>
				</div>
				<ul class="blt-hc-tallies">
					<li><strong><?php echo esc_html( isset( $blt_secure_scan['checked'] ) ? (int) $blt_secure_scan['checked'] : 0 ); ?></strong> <?php esc_html_e( 'Core files verified', 'blt-secure' ); ?></li>
					<li><strong><?php echo esc_html( isset( $blt_secure_scan['version'] ) ? $blt_secure_scan['version'] : '' ); ?></strong> <?php esc_html_e( 'WordPress version', 'blt-secure' ); ?></li>
				</ul>
			</div>
			<p class="blt-hc-meta">
				<?php
				printf(
					/* translators: %s: human-readable time difference */
					esc_html__( 'Last scanned %s ago.', 'blt-secure' ),
					esc_html( human_time_diff( (int) $blt_secure_scan['time'], time() ) )
				);
				?>
			</p>
		<?php elseif ( $blt_secure_scan && ! empty( $blt_secure_scan['error'] ) ) : ?>
			<div class="notice notice-warning inline"><p><?php echo esc_html( $blt_secure_scan['error'] ); ?></p></div>
		<?php else : ?>
			<div class="blt-hc-scoreboard blt-hc-empty">
				<p><?php esc_html_e( 'No scan has run yet. Run a scan to verify your core files.', 'blt-secure' ); ?></p>
			</div>
		<?php endif; ?>

		<p>
			<button type="button" class="button button-primary" id="blt-scan-run"><?php esc_html_e( 'Scan core files now', 'blt-secure' ); ?></button>
			<span id="blt-scan-status" class="blt-card-message"></span>
		</p>

		<?php if ( ! empty( $blt_secure_core_active ) ) : ?>
			<ul class="blt-hc-list">
				<?php foreach ( $blt_secure_core_active as $blt_secure_issue ) : ?>
					<?php
					$blt_secure_st    = isset( $blt_secure_issue['status'] ) ? $blt_secure_issue['status'] : Blt_Secure_Core_Scanner::STATUS_MODIFIED;
					$blt_secure_label = isset( $blt_secure_core_meta[ $blt_secure_st ] ) ? $blt_secure_core_meta[ $blt_secure_st ] : $blt_secure_st;
					$blt_secure_cls   = Blt_Secure_Core_Scanner::STATUS_MISSING === $blt_secure_st ? 'blt-hc-warn' : 'blt-hc-fail';
					$blt_secure_path  = isset( $blt_secure_issue['path'] ) ? $blt_secure_issue['path'] : '';
					?>
					<li class="blt-hc-item <?php echo esc_attr( $blt_secure_cls ); ?>">
						<span class="blt-hc-icon" aria-hidden="true">!</span>
						<span class="blt-hc-body">
							<span class="blt-hc-title"><code><?php echo esc_html( $blt_secure_path ); ?></code></span>
							<span class="blt-hc-msg"><?php echo esc_html( $blt_secure_label ); ?></span>
						</span>
						<?php blt_secure_ignore_button( 'core', isset( $blt_secure_issue['fingerprint'] ) ? $blt_secure_issue['fingerprint'] : '', $blt_secure_label . ' — ' . $blt_secure_path ); ?>
					</li>
				<?php endforeach; ?>
			</ul>
			<?php if ( ! empty( $blt_secure_scan['truncated'] ) ) : ?>
				<p class="description"><?php esc_html_e( 'The list was truncated — fix these and re-scan to see any remaining issues.', 'blt-secure' ); ?></p>
			<?php endif; ?>
			<p class="description"><?php esc_html_e( 'To restore modified or missing core files, go to Dashboard → Updates and click “Re-install version”. Investigate any “unexpected” files before deleting them.', 'blt-secure' ); ?></p>
		<?php elseif ( $blt_secure_scan && empty( $blt_secure_scan['error'] ) && empty( $blt_secure_core_ignored ) ) : ?>
			<div class="notice notice-success inline"><p><?php esc_html_e( 'Every core file matches the official WordPress checksums.', 'blt-secure' ); ?></p></div>
		<?php endif; ?>

		<?php
		if ( ! empty( $blt_secure_core_ignored ) ) {
			$blt_secure_items = array();
			foreach ( $blt_secure_core_ignored as $blt_secure_issue ) {
				$blt_secure_st      = isset( $blt_secure_issue['status'] ) ? $blt_secure_issue['status'] : Blt_Secure_Core_Scanner::STATUS_MODIFIED;
				$blt_secure_items[] = array(
					'title'       => isset( $blt_secure_issue['path'] ) ? $blt_secure_issue['path'] : '',
					'meta'        => isset( $blt_secure_core_meta[ $blt_secure_st ] ) ? $blt_secure_core_meta[ $blt_secure_st ] : $blt_secure_st,
					'fingerprint' => isset( $blt_secure_issue['fingerprint'] ) ? $blt_secure_issue['fingerprint'] : '',
				);
			}
			blt_secure_ignored_details( $blt_secure_items );
		}
		?>

	<?php endif; ?>

	<hr style="margin:32px 0;" />

	<h2 class="blt-hc-cat"><?php esc_html_e( 'Malware scan', 'blt-secure' ); ?></h2>
	<p class="description">
		<?php esc_html_e( 'Scans wp-content (uploads, plugins, themes, mu-plugins) for known malware and webshell signatures, and specifically flags any executable or script file (PHP, HTML, JS, SVG, server scripts, config overrides) found in the uploads directory — where only media and documents belong. Signature matches are occasionally false positives — inspect each flagged file before acting. Runs automatically once a week.', 'blt-secure' ); ?>
	</p>

	<?php if ( null === $malware ) : ?>
		<div class="notice notice-warning inline"><p><?php esc_html_e( 'The malware scanner is disabled.', 'blt-secure' ); ?></p></div>
	<?php else : ?>

		<?php if ( $blt_secure_mw && empty( $blt_secure_mw['error'] ) ) : ?>
			<?php
			$blt_secure_mw_count = count( $blt_secure_mw_active );
			$blt_secure_mw_clean = ( 0 === $blt_secure_mw_count );
			?>
			<div class="blt-hc-scoreboard">
				<div class="blt-hc-score <?php echo $blt_secure_mw_clean ? 'blt-hc-score-good' : 'blt-hc-score-bad'; ?>">
					<span class="blt-hc-score-num"><?php echo $blt_secure_mw_clean ? '✓' : esc_html( $blt_secure_mw_count ); ?></span>
					<span class="blt-hc-score-label"><?php echo $blt_secure_mw_clean ? esc_html__( 'Clean', 'blt-secure' ) : esc_html__( 'Findings', 'blt-secure' ); ?></span>
				</div>
				<ul class="blt-hc-tallies">
					<li><strong><?php echo esc_html( isset( $blt_secure_mw['scanned'] ) ? (int) $blt_secure_mw['scanned'] : 0 ); ?></strong> <?php esc_html_e( 'Files scanned', 'blt-secure' ); ?></li>
				</ul>
			</div>
			<p class="blt-hc-meta">
				<?php
				printf(
					/* translators: %s: human-readable time difference */
					esc_html__( 'Last scanned %s ago.', 'blt-secure' ),
					esc_html( human_time_diff( (int) $blt_secure_mw['time'], time() ) )
				);
				?>
			</p>
		<?php elseif ( $blt_secure_mw && ! empty( $blt_secure_mw['error'] ) ) : ?>
			<div class="notice notice-warning inline"><p><?php echo esc_html( $blt_secure_mw['error'] ); ?></p></div>
		<?php else : ?>
			<div class="blt-hc-scoreboard blt-hc-empty">
				<p><?php esc_html_e( 'No malware scan has run yet. Run a scan to check wp-content.', 'blt-secure' ); ?></p>
			</div>
		<?php endif; ?>

		<p>
			<button type="button" class="button button-primary" id="blt-mw-run"><?php esc_html_e( 'Scan for malware now', 'blt-secure' ); ?></button>
			<span id="blt-mw-status" class="blt-card-message"></span>
		</p>

		<?php if ( ! empty( $blt_secure_mw_active ) ) : ?>
			<ul class="blt-hc-list">
				<?php foreach ( $blt_secure_mw_active as $blt_secure_find ) : ?>
					<?php
					$blt_secure_sev  = isset( $blt_secure_find['severity'] ) ? $blt_secure_find['severity'] : 'medium';
					$blt_secure_cls  = isset( $blt_secure_sev_class[ $blt_secure_sev ] ) ? $blt_secure_sev_class[ $blt_secure_sev ] : 'blt-hc-warn';
					$blt_secure_ln   = isset( $blt_secure_find['line'] ) ? (int) $blt_secure_find['line'] : 0;
					$blt_secure_path = isset( $blt_secure_find['path'] ) ? $blt_secure_find['path'] : '';
					$blt_secure_desc = isset( $blt_secure_find['description'] ) ? $blt_secure_find['description'] : '';
					?>
					<li class="blt-hc-item <?php echo esc_attr( $blt_secure_cls ); ?>">
						<span class="blt-hc-icon" aria-hidden="true">!</span>
						<span class="blt-hc-body">
							<span class="blt-hc-title"><code><?php echo esc_html( $blt_secure_path ); ?></code>
								<?php if ( $blt_secure_ln > 0 ) : ?>
									<?php
									printf(
										/* translators: %d: line number */
										' <span class="blt-hc-details">' . esc_html__( 'line %d', 'blt-secure' ) . '</span>',
										(int) $blt_secure_ln
									);
									?>
								<?php endif; ?>
							</span>
							<span class="blt-hc-msg">
								<strong><?php echo esc_html( ucfirst( $blt_secure_sev ) ); ?>:</strong>
								<?php echo esc_html( $blt_secure_desc ); ?>
							</span>
							<?php if ( ! empty( $blt_secure_find['snippet'] ) ) : ?>
								<span class="blt-hc-details"><code><?php echo esc_html( $blt_secure_find['snippet'] ); ?></code></span>
							<?php endif; ?>
						</span>
						<span class="blt-hc-actions">
							<?php blt_secure_ignore_button( 'malware', isset( $blt_secure_find['fingerprint'] ) ? $blt_secure_find['fingerprint'] : '', $blt_secure_path . ' — ' . $blt_secure_desc ); ?>
							<?php blt_secure_delete_button( isset( $blt_secure_find['fingerprint'] ) ? $blt_secure_find['fingerprint'] : '', $blt_secure_path ); ?>
						</span>
					</li>
				<?php endforeach; ?>
			</ul>
			<?php if ( ! empty( $blt_secure_mw['truncated'] ) ) : ?>
				<p class="description"><?php esc_html_e( 'The findings list was truncated — clean these up and re-scan to see the rest.', 'blt-secure' ); ?></p>
			<?php endif; ?>
		<?php elseif ( $blt_secure_mw && empty( $blt_secure_mw['error'] ) && empty( $blt_secure_mw_ignored ) ) : ?>
			<div class="notice notice-success inline"><p><?php esc_html_e( 'No files in wp-content matched the malware signatures.', 'blt-secure' ); ?></p></div>
		<?php endif; ?>

		<?php
		if ( ! empty( $blt_secure_mw_ignored ) ) {
			$blt_secure_items = array();
			foreach ( $blt_secure_mw_ignored as $blt_secure_find ) {
				$blt_secure_items[] = array(
					'title'       => isset( $blt_secure_find['path'] ) ? $blt_secure_find['path'] : '',
					'meta'        => isset( $blt_secure_find['description'] ) ? $blt_secure_find['description'] : '',
					'fingerprint' => isset( $blt_secure_find['fingerprint'] ) ? $blt_secure_find['fingerprint'] : '',
				);
			}
			blt_secure_ignored_details( $blt_secure_items );
		}
		?>

	<?php endif; ?>

	<hr style="margin:32px 0;" />

	<h2 class="blt-hc-cat"><?php esc_html_e( 'Plugin & theme integrity', 'blt-secure' ); ?></h2>
	<p class="description">
		<?php esc_html_e( 'Records a hash baseline of each installed plugin and theme and flags files that change without a version update — a sign of tampering. A normal update re-baselines automatically. Runs automatically once a week.', 'blt-secure' ); ?>
	</p>

	<?php if ( null === $baseline ) : ?>
		<div class="notice notice-warning inline"><p><?php esc_html_e( 'The baseline monitor is disabled.', 'blt-secure' ); ?></p></div>
	<?php else : ?>
		<?php
		$blt_secure_bl          = $baseline->latest();
		$blt_secure_bl_findings = ( $blt_secure_bl && ! empty( $blt_secure_bl['findings'] ) ) ? $blt_secure_bl['findings'] : array();
		$blt_secure_bl_active   = $whitelist->active( $blt_secure_bl_findings );
		$blt_secure_bl_ignored  = $whitelist->ignored( $blt_secure_bl_findings );
		?>

		<?php if ( $blt_secure_bl ) : ?>
			<?php
			$blt_secure_bl_count = count( $blt_secure_bl_active );
			$blt_secure_bl_clean = ( 0 === $blt_secure_bl_count );
			?>
			<div class="blt-hc-scoreboard">
				<div class="blt-hc-score <?php echo $blt_secure_bl_clean ? 'blt-hc-score-good' : 'blt-hc-score-bad'; ?>">
					<span class="blt-hc-score-num"><?php echo $blt_secure_bl_clean ? '✓' : esc_html( $blt_secure_bl_count ); ?></span>
					<span class="blt-hc-score-label"><?php echo $blt_secure_bl_clean ? esc_html__( 'Unchanged', 'blt-secure' ) : esc_html__( 'Changed', 'blt-secure' ); ?></span>
				</div>
				<ul class="blt-hc-tallies">
					<li><strong><?php echo esc_html( isset( $blt_secure_bl['targets'] ) ? (int) $blt_secure_bl['targets'] : 0 ); ?></strong> <?php esc_html_e( 'Extensions tracked', 'blt-secure' ); ?></li>
				</ul>
			</div>
			<p class="blt-hc-meta">
				<?php
				printf(
					/* translators: %s: human-readable time difference */
					esc_html__( 'Last checked %s ago.', 'blt-secure' ),
					esc_html( human_time_diff( (int) $blt_secure_bl['time'], time() ) )
				);
				?>
			</p>
		<?php else : ?>
			<div class="blt-hc-scoreboard blt-hc-empty">
				<p><?php esc_html_e( 'No baseline check has run yet. The first run records the baseline.', 'blt-secure' ); ?></p>
			</div>
		<?php endif; ?>

		<p>
			<button type="button" class="button button-primary" id="blt-bl-run"><?php esc_html_e( 'Check integrity now', 'blt-secure' ); ?></button>
			<span id="blt-bl-status" class="blt-card-message"></span>
		</p>

		<?php if ( ! empty( $blt_secure_bl_active ) ) : ?>
			<ul class="blt-hc-list">
				<?php foreach ( $blt_secure_bl_active as $blt_secure_bf ) : ?>
					<?php $blt_secure_bf_label = isset( $blt_secure_bf['label'] ) ? $blt_secure_bf['label'] : $blt_secure_bf['key']; ?>
					<li class="blt-hc-item blt-hc-fail">
						<span class="blt-hc-icon" aria-hidden="true">!</span>
						<span class="blt-hc-body">
							<span class="blt-hc-title"><?php echo esc_html( $blt_secure_bf_label ); ?></span>
							<span class="blt-hc-msg">
								<?php
								$blt_secure_bf_kind = isset( $blt_secure_bf['kind'] ) ? (string) $blt_secure_bf['kind'] : 'drift';
								if ( 'unmonitored' === $blt_secure_bf_kind ) {
									// The label already says why; there are no counts to show.
									esc_html_e( 'These files cannot be checked for changes, so tampering here would go unnoticed.', 'blt-secure' );
								} elseif ( 'version_bump' === $blt_secure_bf_kind ) {
									printf(
										/* translators: 1: modified count, 2: added count, 3: removed count */
										esc_html__( 'The version changed without an update through WordPress, and %1$d files are modified, %2$d added, %3$d removed. If you updated this by hand, add it to the ignore list to accept the new files as the baseline.', 'blt-secure' ),
										(int) $blt_secure_bf['modified'],
										(int) $blt_secure_bf['added'],
										(int) $blt_secure_bf['removed']
									);
								} else {
									printf(
										/* translators: 1: modified count, 2: added count, 3: removed count */
										esc_html__( '%1$d modified, %2$d added, %3$d removed at the same version', 'blt-secure' ),
										(int) $blt_secure_bf['modified'],
										(int) $blt_secure_bf['added'],
										(int) $blt_secure_bf['removed']
									);
								}
								?>
							</span>
							<?php if ( ! empty( $blt_secure_bf['files'] ) ) : ?>
								<span class="blt-hc-details"><code><?php echo esc_html( implode( ', ', $blt_secure_bf['files'] ) ); ?></code></span>
							<?php endif; ?>
						</span>
						<?php blt_secure_ignore_button( 'baseline', isset( $blt_secure_bf['fingerprint'] ) ? $blt_secure_bf['fingerprint'] : '', $blt_secure_bf_label ); ?>
					</li>
				<?php endforeach; ?>
			</ul>
		<?php elseif ( $blt_secure_bl && empty( $blt_secure_bl_ignored ) ) : ?>
			<div class="notice notice-success inline"><p><?php esc_html_e( 'Every tracked plugin and theme matches its baseline.', 'blt-secure' ); ?></p></div>
		<?php endif; ?>

		<?php
		if ( ! empty( $blt_secure_bl_ignored ) ) {
			$blt_secure_items = array();
			foreach ( $blt_secure_bl_ignored as $blt_secure_bf ) {
				$blt_secure_items[] = array(
					'title'       => isset( $blt_secure_bf['label'] ) ? $blt_secure_bf['label'] : ( isset( $blt_secure_bf['key'] ) ? $blt_secure_bf['key'] : '' ),
					'meta'        => __( 'Changed without a version update', 'blt-secure' ),
					'fingerprint' => isset( $blt_secure_bf['fingerprint'] ) ? $blt_secure_bf['fingerprint'] : '',
					'code'        => false,
				);
			}
			blt_secure_ignored_details( $blt_secure_items );
		}
		?>

	<?php endif; ?>

	<hr style="margin:32px 0;" />

	<h2 class="blt-hc-cat"><?php esc_html_e( 'File change monitor', 'blt-secure' ); ?></h2>
	<p class="description">
		<?php esc_html_e( 'Every hour, checks the size and modification time of every PHP and server-config file under the site root and wp-content — no file contents are read, so it is cheap enough for shared hosting. Flags new PHP files, drop-ins, edits at the site root, code written under uploads and timestamps moved into the past, then runs only the changed files through the malware signatures. Large sites are checked across several hourly runs.', 'blt-secure' ); ?>
	</p>

	<?php if ( null === $filemon ) : ?>
		<div class="notice notice-warning inline"><p><?php esc_html_e( 'The file change monitor is disabled.', 'blt-secure' ); ?></p></div>
	<?php else : ?>
		<?php
		$blt_secure_fm          = $filemon->latest();
		$blt_secure_fm_cursor   = $filemon->cursor();
		$blt_secure_fm_findings = ( $blt_secure_fm && ! empty( $blt_secure_fm['findings'] ) ) ? $blt_secure_fm['findings'] : array();
		$blt_secure_fm_active   = $whitelist->active( $blt_secure_fm_findings );
		$blt_secure_fm_ignored  = $whitelist->ignored( $blt_secure_fm_findings );
		?>

		<?php if ( $blt_secure_fm ) : ?>
			<?php
			$blt_secure_fm_count = count( $blt_secure_fm_active );
			$blt_secure_fm_clean = ( 0 === $blt_secure_fm_count );
			?>
			<div class="blt-hc-scoreboard">
				<div class="blt-hc-score <?php echo $blt_secure_fm_clean ? 'blt-hc-score-good' : 'blt-hc-score-bad'; ?>">
					<span class="blt-hc-score-num"><?php echo $blt_secure_fm_clean ? '✓' : esc_html( $blt_secure_fm_count ); ?></span>
					<span class="blt-hc-score-label"><?php echo $blt_secure_fm_clean ? esc_html__( 'Quiet', 'blt-secure' ) : esc_html__( 'Changes', 'blt-secure' ); ?></span>
				</div>
				<ul class="blt-hc-tallies">
					<li><strong><?php echo esc_html( isset( $blt_secure_fm['files'] ) ? (int) $blt_secure_fm['files'] : 0 ); ?></strong> <?php esc_html_e( 'Code files tracked', 'blt-secure' ); ?></li>
					<li><strong><?php echo esc_html( isset( $blt_secure_fm['added'] ) ? (int) $blt_secure_fm['added'] : 0 ); ?></strong> <?php esc_html_e( 'Added', 'blt-secure' ); ?></li>
					<li><strong><?php echo esc_html( isset( $blt_secure_fm['modified'] ) ? (int) $blt_secure_fm['modified'] : 0 ); ?></strong> <?php esc_html_e( 'Modified', 'blt-secure' ); ?></li>
					<li><strong><?php echo esc_html( isset( $blt_secure_fm['removed'] ) ? (int) $blt_secure_fm['removed'] : 0 ); ?></strong> <?php esc_html_e( 'Removed', 'blt-secure' ); ?></li>
				</ul>
			</div>
			<p class="blt-hc-meta">
				<?php
				printf(
					/* translators: %s: human-readable time difference */
					esc_html__( 'Last pass completed %s ago.', 'blt-secure' ),
					esc_html( human_time_diff( (int) $blt_secure_fm['time'], time() ) )
				);
				if ( $blt_secure_fm_cursor ) {
					echo ' ';
					printf(
						/* translators: 1: directories checked so far, 2: total directories */
						esc_html__( 'A new pass is in progress (%1$d of %2$d directories).', 'blt-secure' ),
						(int) $blt_secure_fm_cursor['pos'],
						count( $blt_secure_fm_cursor['units'] )
					);
				}
				?>
			</p>
		<?php else : ?>
			<div class="blt-hc-scoreboard blt-hc-empty">
				<p>
					<?php
					if ( $blt_secure_fm_cursor ) {
						printf(
							/* translators: 1: directories checked so far, 2: total directories */
							esc_html__( 'The first pass is in progress (%1$d of %2$d directories). It records what is on disk; changes are reported from the next pass on.', 'blt-secure' ),
							(int) $blt_secure_fm_cursor['pos'],
							count( $blt_secure_fm_cursor['units'] )
						);
					} else {
						esc_html_e( 'No pass has completed yet. The first pass records what is on disk; changes are reported from the next pass on.', 'blt-secure' );
					}
					?>
				</p>
			</div>
		<?php endif; ?>

		<p>
			<button type="button" class="button button-primary" id="blt-fm-run"><?php esc_html_e( 'Check for changes now', 'blt-secure' ); ?></button>
			<span id="blt-fm-status" class="blt-card-message"></span>
		</p>

		<?php if ( ! empty( $blt_secure_fm_active ) ) : ?>
			<ul class="blt-hc-list">
				<?php foreach ( $blt_secure_fm_active as $blt_secure_ff ) : ?>
					<?php
					$blt_secure_sev  = isset( $blt_secure_ff['severity'] ) ? $blt_secure_ff['severity'] : 'medium';
					$blt_secure_cls  = isset( $blt_secure_sev_class[ $blt_secure_sev ] ) ? $blt_secure_sev_class[ $blt_secure_sev ] : 'blt-hc-warn';
					$blt_secure_path = isset( $blt_secure_ff['path'] ) ? $blt_secure_ff['path'] : '';
					$blt_secure_desc = isset( $blt_secure_ff['description'] ) ? $blt_secure_ff['description'] : '';
					?>
					<li class="blt-hc-item <?php echo esc_attr( $blt_secure_cls ); ?>">
						<span class="blt-hc-icon" aria-hidden="true">!</span>
						<span class="blt-hc-body">
							<span class="blt-hc-title"><code><?php echo esc_html( $blt_secure_path ); ?></code></span>
							<span class="blt-hc-msg">
								<strong><?php echo esc_html( ucfirst( $blt_secure_sev ) ); ?>:</strong>
								<?php echo esc_html( $blt_secure_desc ); ?>
							</span>
							<?php if ( ! empty( $blt_secure_ff['files'] ) ) : ?>
								<span class="blt-hc-details"><code><?php echo esc_html( implode( ', ', $blt_secure_ff['files'] ) ); ?></code><?php echo ( isset( $blt_secure_ff['count'] ) && (int) $blt_secure_ff['count'] > count( $blt_secure_ff['files'] ) ) ? ' …' : ''; ?></span>
							<?php endif; ?>
						</span>
						<span class="blt-hc-actions">
							<?php blt_secure_ignore_button( 'filemon', isset( $blt_secure_ff['fingerprint'] ) ? $blt_secure_ff['fingerprint'] : '', $blt_secure_path . ' — ' . $blt_secure_desc ); ?>
						</span>
					</li>
				<?php endforeach; ?>
			</ul>
			<?php if ( ! empty( $blt_secure_fm['truncated'] ) ) : ?>
				<p class="description"><?php esc_html_e( 'Not everything could be checked in this pass (too many changes or an oversized directory) — review these and the next pass will cover the rest.', 'blt-secure' ); ?></p>
			<?php endif; ?>
		<?php elseif ( $blt_secure_fm && empty( $blt_secure_fm_ignored ) ) : ?>
			<div class="notice notice-success inline"><p><?php esc_html_e( 'No unexpected file changes since the previous pass.', 'blt-secure' ); ?></p></div>
		<?php endif; ?>

		<?php
		if ( ! empty( $blt_secure_fm_ignored ) ) {
			$blt_secure_items = array();
			foreach ( $blt_secure_fm_ignored as $blt_secure_ff ) {
				$blt_secure_items[] = array(
					'title'       => isset( $blt_secure_ff['path'] ) ? $blt_secure_ff['path'] : '',
					'meta'        => isset( $blt_secure_ff['description'] ) ? $blt_secure_ff['description'] : '',
					'fingerprint' => isset( $blt_secure_ff['fingerprint'] ) ? $blt_secure_ff['fingerprint'] : '',
				);
			}
			blt_secure_ignored_details( $blt_secure_items );
		}
		?>

	<?php endif; ?>

	<hr style="margin:32px 0;" />

	<h2 class="blt-hc-cat"><?php esc_html_e( 'Ignore list', 'blt-secure' ); ?></h2>
	<p class="description">
		<?php esc_html_e( 'Everything ignored across all scanners, including findings that no longer appear in the latest scan results. Restoring an entry makes the finding count again the next time it is detected.', 'blt-secure' ); ?>
	</p>

	<?php
	$blt_secure_wl_entries = $whitelist->all();
	uasort(
		$blt_secure_wl_entries,
		static function ( $a, $b ) {
			$ta = isset( $a['time'] ) ? (int) $a['time'] : 0;
			$tb = isset( $b['time'] ) ? (int) $b['time'] : 0;
			return $tb <=> $ta;
		}
	);
	$blt_secure_wl_scanners = array(
		'core'     => __( 'Core files', 'blt-secure' ),
		'malware'  => __( 'Malware', 'blt-secure' ),
		'baseline' => __( 'Plugin & theme integrity', 'blt-secure' ),
		'filemon'  => __( 'File change monitor', 'blt-secure' ),
	);
	?>

	<?php if ( empty( $blt_secure_wl_entries ) ) : ?>
		<div class="blt-hc-scoreboard blt-hc-empty">
			<p><?php esc_html_e( 'Nothing has been ignored. Use the “Ignore” button on a finding to acknowledge it.', 'blt-secure' ); ?></p>
		</div>
	<?php else : ?>
		<table class="widefat striped blt-wl-table">
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'Finding', 'blt-secure' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Scanner', 'blt-secure' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Ignored', 'blt-secure' ); ?></th>
					<th scope="col"><span class="screen-reader-text"><?php esc_html_e( 'Actions', 'blt-secure' ); ?></span></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $blt_secure_wl_entries as $blt_secure_wl_fp => $blt_secure_wl_entry ) : ?>
					<?php
					$blt_secure_wl_label   = isset( $blt_secure_wl_entry['label'] ) && '' !== $blt_secure_wl_entry['label'] ? $blt_secure_wl_entry['label'] : $blt_secure_wl_fp;
					$blt_secure_wl_scanner = isset( $blt_secure_wl_entry['scanner'] ) ? $blt_secure_wl_entry['scanner'] : '';
					$blt_secure_wl_time    = isset( $blt_secure_wl_entry['time'] ) ? (int) $blt_secure_wl_entry['time'] : 0;
					$blt_secure_wl_user    = isset( $blt_secure_wl_entry['user'] ) ? get_userdata( (int) $blt_secure_wl_entry['user'] ) : false;
					?>
					<tr>
						<td><code><?php echo esc_html( $blt_secure_wl_label ); ?></code></td>
						<td><?php echo esc_html( isset( $blt_secure_wl_scanners[ $blt_secure_wl_scanner ] ) ? $blt_secure_wl_scanners[ $blt_secure_wl_scanner ] : $blt_secure_wl_scanner ); ?></td>
						<td>
							<?php
							if ( $blt_secure_wl_time > 0 ) {
								echo esc_html( date_i18n( get_option( 'date_format' ), $blt_secure_wl_time ) );
							}
							if ( $blt_secure_wl_user ) {
								printf(
									/* translators: %s: user display name */
									' ' . esc_html__( 'by %s', 'blt-secure' ),
									esc_html( $blt_secure_wl_user->display_name )
								);
							}
							?>
						</td>
						<td>
							<button type="button" class="button-link blt-wl-restore" data-fp="<?php echo esc_attr( $blt_secure_wl_fp ); ?>"><?php esc_html_e( 'Restore', 'blt-secure' ); ?></button>
						</td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
	<?php endif; ?>
</div>
