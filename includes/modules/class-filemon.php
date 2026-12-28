<?php
/**
 * File-change monitor module: hourly stat-only pass over the code roots.
 *
 * @package Blt_Secure
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Drives Blt_Secure_File_Monitor on WP-Cron (hourly) and on demand. A pass
 * walks the roots unit by unit within a time budget and resumes from a saved
 * cursor on the next tick, so a 30k-file site finishes across ticks without
 * ever hitting max_execution_time. Snapshots live in one non-autoloaded
 * option per unit; the last completed pass is the stored result.
 */
class Blt_Secure_Filemon implements Blt_Secure_Module {

	const RESULTS_OPTION = 'blt_secure_filemon_results';
	const CURSOR_OPTION  = 'blt_secure_filemon_cursor';
	const INDEX_OPTION   = 'blt_secure_filemon_index';
	const LOCK_OPTION    = 'blt_secure_filemon_lock';
	const CRON_HOOK      = 'blt_secure_filemon_tick';
	const AJAX_RUN       = 'blt_secure_filemon_run';

	const DEFAULT_BUDGET = 20;   // Seconds per tick.
	const STALE_AFTER    = 172800; // A pass older than two days means cron is not running.

	/**
	 * Settings.
	 *
	 * @var Blt_Secure_Options
	 */
	private $options;

	/**
	 * Optional alerting sink.
	 *
	 * @var Blt_Secure_Alerting|null
	 */
	private $alerting;

	/**
	 * Finding whitelist.
	 *
	 * @var Blt_Secure_Scan_Whitelist
	 */
	private $whitelist;

	/**
	 * Constructor.
	 *
	 * @param Blt_Secure_Options             $options   Settings access.
	 * @param Blt_Secure_Alerting|null       $alerting  Alerting sink.
	 * @param Blt_Secure_Scan_Whitelist|null $whitelist Finding whitelist.
	 */
	public function __construct( Blt_Secure_Options $options, $alerting = null, $whitelist = null ) {
		$this->options   = $options;
		$this->alerting  = $alerting;
		$this->whitelist = $whitelist instanceof Blt_Secure_Scan_Whitelist ? $whitelist : new Blt_Secure_Scan_Whitelist();
	}

	/**
	 * Module id.
	 *
	 * @return string
	 */
	public function id() {
		return 'filemon';
	}

	/**
	 * Defaults.
	 *
	 * @return array
	 */
	public function defaults() {
		return array(
			'enabled'  => true,
			'schedule' => true,
		);
	}

	/**
	 * Enabled?
	 *
	 * @return bool
	 */
	public function is_enabled() {
		return (bool) $this->options->get( 'filemon', 'enabled', true );
	}

	/**
	 * Register hooks.
	 *
	 * @return void
	 */
	public function boot() {
		add_action( self::CRON_HOOK, array( $this, 'run_tick' ) );
		add_filter( 'blt_secure_health_checks', array( $this, 'register_health_check' ) );

		if ( $this->options->get( 'filemon', 'schedule', true ) ) {
			add_action( 'admin_init', array( $this, 'ensure_scheduled' ) );
		}

		if ( is_admin() ) {
			add_action( 'wp_ajax_' . self::AJAX_RUN, array( $this, 'ajax_run' ) );
		}
	}

	/**
	 * Sanitize section.
	 *
	 * @param array $input   Raw input.
	 * @param array $current Current values.
	 * @return array
	 */
	public function sanitize( $input, $current ) {
		return array(
			'enabled'  => ! empty( $input['enabled'] ),
			'schedule' => ! empty( $input['schedule'] ),
		);
	}

	/**
	 * Ensure the hourly tick is scheduled.
	 *
	 * @return void
	 */
	public function ensure_scheduled() {
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + ( 10 * MINUTE_IN_SECONDS ), 'hourly', self::CRON_HOOK );
		}
	}

	// -------------------------------------------------------------------
	// Roots.
	// -------------------------------------------------------------------

	/**
	 * The roots to monitor. Code roots first so uploads can never starve them.
	 *
	 * @return array label => array{dir:string,recursive:bool,prefix:string}
	 */
	protected function roots() {
		$content = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : ABSPATH . 'wp-content';
		$roots   = array(
			'abspath'    => array(
				'dir'       => defined( 'ABSPATH' ) ? rtrim( ABSPATH, '/\\' ) : '',
				'recursive' => false,
				'prefix'    => '.',
			),
			'content'    => array(
				'dir'       => $content,
				'recursive' => false,
				'prefix'    => 'wp-content',
			),
			'mu-plugins' => array(
				'dir'       => defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : $content . '/mu-plugins',
				'recursive' => true,
				'prefix'    => 'wp-content/mu-plugins',
			),
			'plugins'    => array(
				'dir'       => defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : $content . '/plugins',
				'recursive' => true,
				'prefix'    => 'wp-content/plugins',
			),
			'themes'     => array(
				'dir'       => function_exists( 'get_theme_root' ) ? get_theme_root() : $content . '/themes',
				'recursive' => true,
				'prefix'    => 'wp-content/themes',
			),
		);
		$uploads = function_exists( 'wp_upload_dir' ) ? wp_upload_dir() : array();
		if ( ! empty( $uploads['basedir'] ) ) {
			$roots['uploads'] = array(
				'dir'       => $uploads['basedir'],
				'recursive' => true,
				'prefix'    => 'wp-content/uploads',
			);
		}
		return $roots;
	}

	/**
	 * Baseline keys (plugin/<dir>, theme/<slug>) WordPress updated since a time,
	 * from the update events the baseline module records. New files in those
	 * are expected.
	 *
	 * @param int $since Timestamp.
	 * @return array<string,true>
	 */
	protected function updated_keys( $since ) {
		$events = get_option( Blt_Secure_Baseline::EVENTS_OPTION, array() );
		$keys   = array();
		if ( is_array( $events ) ) {
			foreach ( $events as $key => $time ) {
				if ( is_int( $time ) && $time >= $since ) {
					$keys[ (string) $key ] = true;
				}
			}
		}
		return $keys;
	}

	/**
	 * Whether a unit was updated through WordPress.
	 *
	 * Pure function (unit-tested).
	 *
	 * @param array $unit    Unit descriptor.
	 * @param array $updated Keys from updated_keys().
	 * @return bool
	 */
	public static function unit_updated( array $unit, array $updated ) {
		if ( ! empty( $unit['top'] ) ) {
			return false;
		}
		$name = basename( (string) $unit['dir'] );
		$map  = array(
			'plugins' => 'plugin/' . $name,
			'themes'  => 'theme/' . $name,
		);
		return isset( $map[ $unit['label'] ] ) && isset( $updated[ $map[ $unit['label'] ] ] );
	}

	// -------------------------------------------------------------------
	// Pass driver.
	// -------------------------------------------------------------------

	/**
	 * Run one tick: start or resume a pass, work until the budget is spent,
	 * and store the result when the pass completes.
	 *
	 * @return array{done:bool,units:int,pos:int,phase:string}|array{locked:true,error:string}
	 */
	public function run_tick() {
		require_once BLT_SECURE_DIR . 'includes/scanner/class-file-monitor.php';
		require_once BLT_SECURE_DIR . 'includes/scanner/class-malware-scanner.php';

		if ( ! $this->acquire_lock() ) {
			return array(
				'locked' => true,
				'error'  => __( 'A file check is already running — try again in a minute.', 'blt-secure' ),
			);
		}

		try {
			$started = microtime( true );
			$budget  = $this->time_budget();
			$engine  = new Blt_Secure_File_Monitor();
			$cursor  = $this->cursor();
			$latest  = $this->latest();
			$last    = $latest ? (int) $latest['time'] : 0;

			if ( null === $cursor ) {
				$cursor = $this->start_pass( $last );
			}

			if ( 'walk' === $cursor['phase'] ) {
				$updated = $this->updated_keys( $last );
				$index   = $this->index();
				$worked  = false;
				$total   = count( $cursor['units'] );
				// At least one unit per tick, so a pass always moves forward even on a
				// host whose budget is smaller than one unit's walk.
				while ( $cursor['pos'] < $total ) {
					if ( $worked && ( microtime( true ) - $started ) > $budget ) {
						$this->save_cursor( $cursor );
						return $this->progress( $cursor );
					}
					$unit = $cursor['units'][ $cursor['pos'] ];
					$this->walk_unit( $engine, $unit, $cursor, $index, $last, self::unit_updated( $unit, $updated ) );
					++$cursor['pos'];
					$worked = true;
					$this->save_cursor( $cursor );
				}
				$this->prune_index( $index, $cursor['units'] );
				$cursor['phase']    = 'scan';
				$cursor['scan_pos'] = 0;
				$this->save_cursor( $cursor );
			}

			if ( 'scan' === $cursor['phase'] ) {
				$signatures = Blt_Secure_Malware_Scanner::load_signatures();
				$worked     = false;
				$total      = count( $cursor['scan'] );
				while ( $cursor['scan_pos'] < $total ) {
					if ( $worked && ( microtime( true ) - $started ) > $budget ) {
						$this->save_cursor( $cursor );
						return $this->progress( $cursor );
					}
					$batch = array_slice( $cursor['scan'], $cursor['scan_pos'], 25 );
					$this->add_findings( $cursor, Blt_Secure_File_Monitor::scan_files( $batch, $signatures['rules'], $signatures['hashes'] ) );
					$cursor['stats']['scanned'] += count( $batch );
					$cursor['scan_pos']         += count( $batch );
					$worked                      = true;
				}
			}

			$payload = $this->finish_pass( $cursor );
		} finally {
			delete_option( self::LOCK_OPTION );
		}

		$active = empty( $payload['findings'] ) ? array() : $this->whitelist->active( $payload['findings'] );
		if ( $this->alerting && ! empty( $active ) && ! empty( $payload['started'] ) && 0 !== $last ) {
			$this->alerting->notify(
				'file_changes',
				array(
					'count' => count( $active ),
					'high'  => count(
						array_filter(
							$active,
							static function ( $f ) {
								return in_array( $f['severity'], array( 'high', 'critical' ), true );
							}
						)
					),
				)
			);
		}

		/**
		 * Fires after a file-monitor pass completes.
		 *
		 * @param array $payload Stored pass payload.
		 */
		do_action( 'blt_secure_filemon_passed', $payload );

		return array(
			'done'  => true,
			'units' => count( $cursor['units'] ),
			'pos'   => count( $cursor['units'] ),
			'phase' => 'done',
		);
	}

	/**
	 * Begin a pass: enumerate units into a fresh cursor.
	 *
	 * @param int $last When the previous pass finished.
	 * @return array
	 */
	private function start_pass( $last ) {
		return array(
			'started'  => time(),
			'last'     => $last,
			'phase'    => 'walk',
			'units'    => Blt_Secure_File_Monitor::units( $this->roots() ),
			'pos'      => 0,
			'scan'     => array(),
			'scan_pos' => 0,
			'findings' => array(),
			'stats'    => array(
				'files'      => 0,
				'added'      => 0,
				'modified'   => 0,
				'removed'    => 0,
				'scanned'    => 0,
				'truncated'  => false,
				'unreadable' => 0,
				'baselined'  => 0,
			),
		);
	}

	/**
	 * Walk one unit, diff it against its snapshot, store the new snapshot and
	 * queue what changed.
	 *
	 * @param Blt_Secure_File_Monitor $engine  Engine.
	 * @param array                   $unit    Unit.
	 * @param array                   $cursor  Cursor (by reference).
	 * @param array                   $index   Unit index (by reference).
	 * @param int                     $last    Previous pass time.
	 * @param bool                    $updated Updated through WordPress since then.
	 * @return void
	 */
	private function walk_unit( Blt_Secure_File_Monitor $engine, array $unit, array &$cursor, array &$index, $last, $updated ) {
		$snapshot = $engine->walk( $unit );
		if ( null === $snapshot ) {
			++$cursor['stats']['unreadable'];
			return;
		}
		if ( isset( $snapshot['#truncated'] ) ) {
			$cursor['stats']['truncated'] = true;
		}
		$name                      = Blt_Secure_File_Monitor::store_name( $unit['id'] );
		$old                       = isset( $index[ $unit['id'] ] ) ? get_option( $name, null ) : null;
		$files                     = count( $snapshot ) - ( isset( $snapshot['#truncated'] ) ? 1 : 0 );
		$cursor['stats']['files'] += $files;

		if ( is_array( $old ) ) {
			$diff                         = Blt_Secure_File_Monitor::diff( $old, $snapshot );
			$result                       = Blt_Secure_File_Monitor::classify( $unit, $diff, $snapshot, $last, $updated );
			$cursor['stats']['added']    += count( $diff['added'] );
			$cursor['stats']['modified'] += count( $diff['modified'] );
			$cursor['stats']['removed']  += count( $diff['removed'] );
			$this->add_findings( $cursor, $result['findings'] );
			foreach ( $result['scan'] as $rel ) {
				if ( count( $cursor['scan'] ) >= Blt_Secure_File_Monitor::MAX_SCAN ) {
					$cursor['stats']['truncated'] = true;
					break;
				}
				$cursor['scan'][] = array(
					'full' => $unit['dir'] . '/' . $rel,
					'path' => $unit['prefix'] . '/' . $rel,
				);
			}
		} else {
			++$cursor['stats']['baselined']; // First sight: record, nothing to compare against.
		}

		update_option( $name, $snapshot, false );
		$index[ $unit['id'] ] = array(
			'option' => $name,
			'files'  => $files,
			'time'   => time(),
		);
		update_option( self::INDEX_OPTION, $index, false );
	}

	/**
	 * Append findings to the cursor, capped.
	 *
	 * @param array   $cursor   Cursor (by reference).
	 * @param array[] $findings New findings.
	 * @return void
	 */
	private function add_findings( array &$cursor, array $findings ) {
		foreach ( $findings as $finding ) {
			if ( count( $cursor['findings'] ) >= Blt_Secure_File_Monitor::MAX_FINDINGS ) {
				$cursor['stats']['truncated'] = true;
				return;
			}
			$cursor['findings'][] = $finding;
		}
	}

	/**
	 * Drop snapshots of units that no longer exist (deleted plugins/themes).
	 *
	 * @param array   $index Unit index (by reference).
	 * @param array[] $units Units seen this pass.
	 * @return void
	 */
	private function prune_index( array &$index, array $units ) {
		$seen = array();
		foreach ( $units as $unit ) {
			$seen[ $unit['id'] ] = true;
		}
		$dirty = false;
		foreach ( $index as $id => $entry ) {
			if ( ! isset( $seen[ $id ] ) ) {
				delete_option( isset( $entry['option'] ) ? $entry['option'] : Blt_Secure_File_Monitor::store_name( $id ) );
				unset( $index[ $id ] );
				$dirty = true;
			}
		}
		if ( $dirty ) {
			update_option( self::INDEX_OPTION, $index, false );
		}
	}

	/**
	 * Store the completed pass and clear the cursor.
	 *
	 * @param array $cursor Cursor.
	 * @return array Stored payload.
	 */
	private function finish_pass( array $cursor ) {
		$payload = array_merge(
			$cursor['stats'],
			array(
				'time'     => time(),
				'started'  => (int) $cursor['started'],
				'units'    => count( $cursor['units'] ),
				'findings' => $cursor['findings'],
				'error'    => '',
			)
		);
		update_option( self::RESULTS_OPTION, $payload, false );
		delete_option( self::CURSOR_OPTION );
		return $payload;
	}

	/**
	 * Progress summary for an unfinished pass.
	 *
	 * @param array $cursor Cursor.
	 * @return array
	 */
	private function progress( array $cursor ) {
		return array(
			'done'  => false,
			'units' => count( $cursor['units'] ),
			'pos'   => (int) $cursor['pos'],
			'phase' => (string) $cursor['phase'],
		);
	}

	// -------------------------------------------------------------------
	// Storage.
	// -------------------------------------------------------------------

	/**
	 * The in-progress cursor, or null.
	 *
	 * @return array|null
	 */
	public function cursor() {
		$cursor = get_option( self::CURSOR_OPTION, null );
		if ( ! is_array( $cursor ) || ! isset( $cursor['units'], $cursor['phase'], $cursor['pos'] ) ) {
			return null;
		}
		// A pass abandoned for a day (plugin deactivated mid-pass, cron stopped)
		// restarts from scratch so its unit list is current.
		if ( ! isset( $cursor['started'] ) || ( time() - (int) $cursor['started'] ) > DAY_IN_SECONDS ) {
			delete_option( self::CURSOR_OPTION );
			return null;
		}
		return $cursor;
	}

	/**
	 * Persist the cursor.
	 *
	 * @param array $cursor Cursor.
	 * @return void
	 */
	private function save_cursor( array $cursor ) {
		update_option( self::CURSOR_OPTION, $cursor, false );
	}

	/**
	 * The unit index.
	 *
	 * @return array
	 */
	private function index() {
		$index = get_option( self::INDEX_OPTION, array() );
		return is_array( $index ) ? $index : array();
	}

	/**
	 * The last completed pass, or null.
	 *
	 * @return array|null
	 */
	public function latest() {
		$payload = get_option( self::RESULTS_OPTION, null );
		return is_array( $payload ) && isset( $payload['time'] ) ? $payload : null;
	}

	/**
	 * One tick at a time.
	 *
	 * @return bool
	 */
	private function acquire_lock() {
		$now = time();
		if ( add_option( self::LOCK_OPTION, $now, '', 'no' ) ) {
			return true;
		}
		$held = (int) get_option( self::LOCK_OPTION, 0 );
		if ( $held > 0 && ( $now - $held ) > 300 ) {
			update_option( self::LOCK_OPTION, $now, false );
			return true;
		}
		return false;
	}

	/**
	 * Wall-clock budget for one tick, in seconds.
	 *
	 * @return float
	 */
	protected function time_budget() {
		$max    = (int) ini_get( 'max_execution_time' );
		$budget = $max > 0 ? max( 5, min( self::DEFAULT_BUDGET, $max - 8 ) ) : self::DEFAULT_BUDGET;
		/**
		 * Filter the seconds one file-monitor tick may spend.
		 *
		 * @param float $budget Seconds.
		 */
		return (float) apply_filters( 'blt_secure_filemon_tick_budget', $budget );
	}

	// -------------------------------------------------------------------
	// Health + AJAX.
	// -------------------------------------------------------------------

	/**
	 * Contribute a summary check to the Health Check catalogue.
	 *
	 * @param array[] $checks Existing checks.
	 * @return array[]
	 */
	public function register_health_check( $checks ) {
		$checks[] = array(
			'id'       => 'file_changes',
			'label'    => __( 'No unexpected file changes since the last check', 'blt-secure' ),
			'category' => 'files',
			'callback' => array( $this, 'health_check' ),
		);
		return $checks;
	}

	/**
	 * Health-check callback.
	 *
	 * @return array
	 */
	public function health_check() {
		$payload = $this->latest();
		if ( null === $payload ) {
			return array(
				'status'  => Blt_Secure_Health_Result::SKIP,
				'message' => __( 'The file monitor has not completed a pass yet — it runs hourly through WP-Cron.', 'blt-secure' ),
			);
		}
		if ( ( time() - (int) $payload['time'] ) > self::STALE_AFTER ) {
			return array(
				'status'  => Blt_Secure_Health_Result::WARN,
				'message' => __( 'The file monitor has not completed a pass in two days — WP-Cron may not be running.', 'blt-secure' ),
				'details' => __( 'On hosts that disable WP-Cron, point a system cron at wp-cron.php or run the check from the Scanner tab.', 'blt-secure' ),
			);
		}

		$active = isset( $payload['findings'] ) ? $this->whitelist->active( $payload['findings'] ) : array();
		if ( empty( $active ) ) {
			return array(
				'status'  => Blt_Secure_Health_Result::PASS,
				'message' => sprintf(
					/* translators: %d: number of files tracked */
					__( '%d code files tracked; nothing unexpected changed.', 'blt-secure' ),
					isset( $payload['files'] ) ? (int) $payload['files'] : 0
				),
			);
		}
		$high = 0;
		foreach ( $active as $f ) {
			if ( in_array( $f['severity'], array( 'high', 'critical' ), true ) ) {
				++$high;
			}
		}
		return array(
			'status'  => $high > 0 ? Blt_Secure_Health_Result::FAIL : Blt_Secure_Health_Result::WARN,
			'message' => sprintf(
				/* translators: %d: number of findings */
				_n( '%d unexpected file change since the last check.', '%d unexpected file changes since the last check.', count( $active ), 'blt-secure' ),
				count( $active )
			),
			'details' => __( 'New PHP files, drop-ins, edits at the site root and code written under uploads are how most compromises land. Review them on the Scanner tab.', 'blt-secure' ),
		);
	}

	/**
	 * AJAX: run one tick now and report progress.
	 *
	 * @return void
	 */
	public function ajax_run() {
		check_ajax_referer( 'blt_secure_cf' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Insufficient permissions.', 'blt-secure' ) ), 403 );
		}

		$result = $this->run_tick();
		if ( ! empty( $result['locked'] ) ) {
			wp_send_json_error( array( 'message' => $result['error'] ) );
		}
		wp_send_json_success( $result );
	}
}
