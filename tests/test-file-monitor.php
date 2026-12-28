<?php
/**
 * File-change monitor: stat-only snapshots, change classification, cursor-resumed
 * passes, content checks on the changed set, whitelist and Buoy integration.
 *
 * @package Blt_Secure
 */

use PHPUnit\Framework\TestCase;

require_once BLT_SECURE_DIR . 'includes/modules/class-baseline.php';
require_once BLT_SECURE_DIR . 'includes/modules/class-filemon.php';

/**
 * Module double: roots and the per-tick budget are injectable.
 */
class Blt_Test_Filemon extends Blt_Secure_Filemon {

	/**
	 * Roots.
	 *
	 * @var array
	 */
	public $fake_roots = array();

	/**
	 * Budget in seconds (negative = stop after the first unit).
	 *
	 * @var float
	 */
	public $budget = 60.0;

	/**
	 * Roots.
	 *
	 * @return array
	 */
	protected function roots() {
		return $this->fake_roots;
	}

	/**
	 * Budget.
	 *
	 * @return float
	 */
	protected function time_budget() {
		return $this->budget;
	}
}

/**
 * Alerting double.
 */
class Blt_Test_Filemon_Alerting {

	/**
	 * Notifications.
	 *
	 * @var array[]
	 */
	public $sent = array();

	/**
	 * Record.
	 *
	 * @param string $type    Type.
	 * @param array  $context Context.
	 * @return void
	 */
	public function notify( $type, array $context = array() ) {
		$this->sent[] = array( $type, $context );
	}
}

/**
 * Tests.
 */
class Test_File_Monitor extends TestCase {

	/**
	 * Temp site root.
	 *
	 * @var string
	 */
	private $dir;

	protected function setUp(): void {
		$GLOBALS['blt_test_options'] = array();
		$this->dir                   = str_replace( '\\', '/', sys_get_temp_dir() ) . '/blt-fm-' . uniqid( '', true );
		foreach ( array( 'wp-content/plugins/plug/inc', 'wp-content/plugins/other', 'wp-content/themes/theme', 'wp-content/uploads/2026/12', 'wp-content/cache' ) as $sub ) {
			mkdir( $this->dir . '/' . $sub, 0777, true );
		}
		$this->put( 'wp-config.php', '<?php // config' );
		$this->put( 'index.php', '<?php // index' );
		$this->put( 'wp-content/index.php', '<?php // silence' );
		$this->put( 'wp-content/plugins/plug/plug.php', '<?php // plug' );
		$this->put( 'wp-content/plugins/plug/inc/lib.php', '<?php // lib' );
		$this->put( 'wp-content/plugins/plug/readme.txt', 'not code' );
		$this->put( 'wp-content/plugins/other/other.php', '<?php // other' );
		$this->put( 'wp-content/themes/theme/functions.php', '<?php // fn' );
		$this->put( 'wp-content/themes/theme/style.css', 'body{}' );
		$this->put( 'wp-content/uploads/2026/12/photo.jpg', 'JPEG' );
		$this->put( 'wp-content/cache/junk.php', '<?php // never walked' );
	}

	protected function tearDown(): void {
		$this->rrmdir( $this->dir );
		$GLOBALS['blt_test_options'] = array();
	}

	/**
	 * Write a file under the temp root.
	 *
	 * @param string $rel     Path.
	 * @param string $content Content.
	 * @return string Full path.
	 */
	private function put( $rel, $content ) {
		$full = $this->dir . '/' . $rel;
		file_put_contents( $full, $content );
		return $full;
	}

	/**
	 * Recursively delete.
	 *
	 * @param string $path Path.
	 * @return void
	 */
	private function rrmdir( $path ) {
		if ( is_link( $path ) || is_file( $path ) ) {
			unlink( $path );
			return;
		}
		if ( ! is_dir( $path ) ) {
			return;
		}
		foreach ( scandir( $path ) as $item ) {
			if ( '.' !== $item && '..' !== $item ) {
				$this->rrmdir( $path . '/' . $item );
			}
		}
		rmdir( $path );
	}

	/**
	 * Roots over the temp site, in the module's own shape and order.
	 *
	 * @return array
	 */
	private function roots() {
		$c = $this->dir . '/wp-content';
		return array(
			'abspath' => array(
				'dir'       => $this->dir,
				'recursive' => false,
				'prefix'    => '.',
			),
			'content' => array(
				'dir'       => $c,
				'recursive' => false,
				'prefix'    => 'wp-content',
			),
			'plugins' => array(
				'dir'       => $c . '/plugins',
				'recursive' => true,
				'prefix'    => 'wp-content/plugins',
			),
			'themes'  => array(
				'dir'       => $c . '/themes',
				'recursive' => true,
				'prefix'    => 'wp-content/themes',
			),
			'uploads' => array(
				'dir'       => $c . '/uploads',
				'recursive' => true,
				'prefix'    => 'wp-content/uploads',
			),
		);
	}

	/**
	 * A module over the temp site.
	 *
	 * @param object|null $alerting Alerting double.
	 * @return Blt_Test_Filemon
	 */
	private function module( $alerting = null ) {
		$module             = new Blt_Test_Filemon( new Blt_Secure_Options(), $alerting );
		$module->fake_roots = $this->roots();
		return $module;
	}

	/**
	 * Run ticks until a pass completes.
	 *
	 * @param Blt_Test_Filemon $module Module.
	 * @param int              $max    Safety cap.
	 * @return int Ticks used.
	 */
	private function complete_pass( Blt_Test_Filemon $module, $max = 50 ) {
		for ( $i = 1; $i <= $max; $i++ ) {
			$r = $module->run_tick();
			$this->assertArrayNotHasKey( 'locked', $r );
			if ( $r['done'] ) {
				return $i;
			}
		}
		$this->fail( 'Pass did not complete.' );
	}

	/**
	 * Active findings of the latest pass, keyed by type.
	 *
	 * @param Blt_Test_Filemon $module Module.
	 * @return array type => findings[]
	 */
	private function by_type( Blt_Test_Filemon $module ) {
		$out = array();
		foreach ( (array) $module->latest()['findings'] as $f ) {
			$out[ $f['type'] ][] = $f;
		}
		return $out;
	}

	/**
	 * Set a file's mtime, and make sure it is later than the last pass.
	 *
	 * @param string $rel  Path.
	 * @param int    $time Time.
	 * @return void
	 */
	private function touch_at( $rel, $time ) {
		touch( $this->dir . '/' . $rel, $time );
		clearstatcache();
	}

	// -------------------------------------------------------------------
	// Pure logic.
	// -------------------------------------------------------------------

	public function test_monitored_set_is_php_and_server_config_only() {
		foreach ( array( 'a.php', 'A.PHP', 'x.phtml', 'y.php7', 'z.inc', '.htaccess', '.user.ini', 'php.ini', 'web.config' ) as $name ) {
			$this->assertTrue( Blt_Secure_File_Monitor::is_monitored( $name ), $name );
		}
		foreach ( array( 'style.css', 'app.js', 'photo.jpg', 'readme.txt', 'composer.json', 'file.php.bak' ) as $name ) {
			$this->assertFalse( Blt_Secure_File_Monitor::is_monitored( $name ), $name );
		}
	}

	public function test_diff_reports_added_modified_removed_and_backwards_mtime() {
		$old = array(
			'same.php'  => array( 10, 1000 ),
			'grew.php'  => array( 10, 1000 ),
			'older.php' => array( 10, 1000 ),
			'gone.php'  => array( 10, 1000 ),
		);
		$new = array(
			'same.php'   => array( 10, 1000 ),
			'grew.php'   => array( 11, 1000 ),
			'older.php'  => array( 10, 900 ),
			'new.php'    => array( 5, 2000 ),
			'#truncated' => true,
		);
		$this->assertSame(
			array(
				'added'     => array( 'new.php' ),
				'modified'  => array( 'grew.php', 'older.php' ),
				'removed'   => array( 'gone.php' ),
				'backwards' => array( 'older.php' ),
			),
			Blt_Secure_File_Monitor::diff( $old, $new )
		);
	}

	public function test_classification_rules() {
		$plug = array(
			'id'        => 'plugins/plug',
			'label'     => 'plugins',
			'dir'       => '/x/plug',
			'recursive' => true,
			'prefix'    => 'wp-content/plugins/plug',
			'top'       => false,
		);
		$new  = array(
			'a.php' => array( 1, 500 ),
			'b.php' => array( 1, 500 ),
			'c.php' => array( 1, 50 ),
		);
		$diff = Blt_Secure_File_Monitor::diff( array( 'c.php' => array( 1, 100 ) ), $new );

		$r     = Blt_Secure_File_Monitor::classify( $plug, $diff, $new, 400 );
		$types = array_column( $r['findings'], 'type' );
		$this->assertSame( array( Blt_Secure_File_Monitor::TYPE_NEW_CODE, Blt_Secure_File_Monitor::TYPE_TIMESTOMP ), $types );
		$this->assertSame( 'wp-content/plugins/plug', $r['findings'][0]['path'], 'new files in a plugin are one aggregated finding' );
		$this->assertSame( array( 'a.php', 'b.php' ), $r['findings'][0]['files'] );
		$this->assertSame( 2, $r['findings'][0]['count'] );
		$this->assertSame( 'medium', $r['findings'][0]['severity'] );
		$this->assertSame( 'high', $r['findings'][1]['severity'] );
		$this->assertSame( array( 'a.php', 'b.php', 'c.php' ), $r['scan'], 'added and modified files are content-checked' );

		// Updated through WordPress: new files are expected, the timestomp is not.
		$r = Blt_Secure_File_Monitor::classify( $plug, $diff, $new, 400, true );
		$this->assertSame( array( Blt_Secure_File_Monitor::TYPE_TIMESTOMP ), array_column( $r['findings'], 'type' ) );
		$this->assertCount( 3, $r['scan'] );

		// wp-content top level: drop-ins and stray PHP are per-file and high; root edits medium.
		$content = array(
			'id'        => 'content/',
			'label'     => 'content',
			'dir'       => '/x/wp-content',
			'recursive' => false,
			'prefix'    => 'wp-content',
			'top'       => true,
		);
		$new     = array(
			'db.php'    => array( 1, 500 ),
			'x.php'     => array( 1, 500 ),
			'index.php' => array( 2, 500 ),
		);
		$diff    = Blt_Secure_File_Monitor::diff( array( 'index.php' => array( 1, 400 ) ), $new );
		$r       = Blt_Secure_File_Monitor::classify( $content, $diff, $new, 400 );
		$by_path = array();
		foreach ( $r['findings'] as $f ) {
			$by_path[ $f['path'] ] = $f['type'] . ':' . $f['severity'];
		}
		$this->assertSame(
			array(
				'wp-content/db.php'    => Blt_Secure_File_Monitor::TYPE_DROPIN . ':high',
				'wp-content/x.php'     => Blt_Secure_File_Monitor::TYPE_NEW_CODE . ':high',
				'wp-content/index.php' => Blt_Secure_File_Monitor::TYPE_ROOT_MOD . ':medium',
			),
			$by_path
		);

		// Uploads: anything added is high; a modification only counts when written since the last pass.
		$uploads = array(
			'id'        => 'uploads/2026',
			'label'     => 'uploads',
			'dir'       => '/x/uploads/2026',
			'recursive' => true,
			'prefix'    => 'wp-content/uploads/2026',
			'top'       => false,
		);
		$new     = array(
			'new.php'  => array( 1, 50 ),
			'old.php'  => array( 2, 300 ),
			'live.php' => array( 2, 500 ),
		);
		$diff    = Blt_Secure_File_Monitor::diff(
			array(
				'old.php'  => array( 1, 300 ),
				'live.php' => array( 1, 300 ),
			),
			$new
		);
		$r       = Blt_Secure_File_Monitor::classify( $uploads, $diff, $new, 400 );
		$by_path = array();
		foreach ( $r['findings'] as $f ) {
			$by_path[ $f['path'] ] = $f['type'];
		}
		$this->assertSame(
			array(
				'wp-content/uploads/2026/new.php'  => Blt_Secure_File_Monitor::TYPE_UPLOADS,
				'wp-content/uploads/2026/live.php' => Blt_Secure_File_Monitor::TYPE_UPLOADS,
			),
			$by_path
		);
	}

	public function test_fingerprints_are_scoped_to_the_exact_state() {
		$a = Blt_Secure_File_Monitor::finding_row( 'x', 'p.php', 'high', 'desc', '1:100' );
		$b = Blt_Secure_File_Monitor::finding_row( 'x', 'p.php', 'high', 'other words', '1:100' );
		$c = Blt_Secure_File_Monitor::finding_row( 'x', 'p.php', 'high', 'desc', '1:200' );
		$this->assertSame( $a['fingerprint'], $b['fingerprint'], 'description (translated) is not part of the fingerprint' );
		$this->assertNotSame( $a['fingerprint'], $c['fingerprint'], 'a further change re-flags' );
		$this->assertSame( Blt_Secure_Scan_Whitelist::fingerprint( 'filemon', array( 'x', 'p.php', '1:100' ) ), $a['fingerprint'] );
		$this->assertTrue( Blt_Secure_Scan_Whitelist::is_valid_fingerprint( $a['fingerprint'] ) );
	}

	public function test_unit_updated_maps_plugin_and_theme_directories_to_baseline_keys() {
		$updated = array(
			'plugin/plug' => true,
			'theme/t'     => true,
		);
		$unit    = array(
			'label' => 'plugins',
			'dir'   => '/x/plugins/plug',
			'top'   => false,
		);
		$this->assertTrue( Blt_Secure_Filemon::unit_updated( $unit, $updated ) );
		$unit['dir'] = '/x/plugins/other';
		$this->assertFalse( Blt_Secure_Filemon::unit_updated( $unit, $updated ) );
		$this->assertTrue(
			Blt_Secure_Filemon::unit_updated(
				array(
					'label' => 'themes',
					'dir'   => '/x/themes/t',
					'top'   => false,
				),
				$updated
			)
		);
		$this->assertFalse(
			Blt_Secure_Filemon::unit_updated(
				array(
					'label' => 'plugins',
					'dir'   => '/x/plugins',
					'top'   => true,
				),
				array( 'plugin/plugins' => true )
			),
			'loose files are never "updated"'
		);
	}

	// -------------------------------------------------------------------
	// Walking.
	// -------------------------------------------------------------------

	public function test_units_split_roots_by_top_level_directory_and_skip_caches_and_links() {
		if ( ! @symlink( $this->dir . '/wp-content/plugins/other', $this->dir . '/wp-content/plugins/linked' ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			$this->markTestSkipped( 'symlinks unavailable' );
		}
		$ids = array_column( Blt_Secure_File_Monitor::units( $this->roots() ), 'id' );
		$this->assertSame( array( 'abspath/', 'content/', 'plugins/', 'plugins/other', 'plugins/plug', 'themes/', 'themes/theme', 'uploads/', 'uploads/2026' ), $ids );
	}

	public function test_walk_records_only_monitored_files_and_never_enters_caches() {
		$engine = new Blt_Secure_File_Monitor();
		$units  = Blt_Secure_File_Monitor::units( $this->roots() );
		$by_id  = array();
		foreach ( $units as $u ) {
			$by_id[ $u['id'] ] = $engine->walk( $u );
		}
		$this->assertSame( array( 'index.php', 'wp-config.php' ), array_keys( $by_id['abspath/'] ) );
		$this->assertSame( array( 'index.php' ), array_keys( $by_id['content/'] ), 'cache/ is a directory, not walked at the top level' );
		$this->assertSame( array( 'inc/lib.php', 'plug.php' ), array_keys( $by_id['plugins/plug'] ) );
		$this->assertSame( array(), $by_id['uploads/2026'], 'media is not tracked' );
		$this->assertSame( array( filesize( $this->dir . '/wp-config.php' ), filemtime( $this->dir . '/wp-config.php' ) ), $by_id['abspath/']['wp-config.php'] );
		$this->assertNull( $engine->walk( array( 'dir' => $this->dir . '/nope', 'recursive' => true ) ) );
		$this->assertSame( 'unreadable', $engine->last_reason );
	}

	// -------------------------------------------------------------------
	// Passes.
	// -------------------------------------------------------------------

	public function test_first_pass_baselines_without_findings_and_stores_one_option_per_unit() {
		$module = $this->module();
		$this->assertSame( 1, $this->complete_pass( $module ) );

		$latest = $module->latest();
		$this->assertSame( array(), $latest['findings'] );
		$this->assertSame( 7, $latest['files'] );
		$this->assertSame( 9, $latest['baselined'] );
		$this->assertNull( $module->cursor() );

		$index = get_option( Blt_Secure_Filemon::INDEX_OPTION );
		$this->assertCount( 9, $index );
		$this->assertSame( 2, $index['abspath/']['files'] );
		$this->assertSame( array( 'inc/lib.php', 'plug.php' ), array_keys( get_option( Blt_Secure_File_Monitor::store_name( 'plugins/plug' ) ) ) );
		$this->assertStringStartsWith( 'blt_secure_fm_', Blt_Secure_File_Monitor::store_name( 'plugins/plug' ) );
		$this->assertArrayNotHasKey( Blt_Secure_Filemon::LOCK_OPTION, $GLOBALS['blt_test_options'], 'lock released' );
	}

	public function test_dropped_dropin_and_root_edit_are_flagged_within_one_pass() {
		$alerting = new Blt_Test_Filemon_Alerting();
		$module   = $this->module( $alerting );
		$this->complete_pass( $module );
		$this->assertSame( array(), $alerting->sent, 'the baseline pass never alerts' );

		$this->put( 'wp-content/db.php', '<?php // dropped' );
		$this->put( 'wp-config.php', '<?php // config edited!' );
		$this->touch_at( 'wp-config.php', time() + 5 );
		$this->complete_pass( $module );

		$by = $this->by_type( $module );
		$this->assertSame( 'wp-content/db.php', $by[ Blt_Secure_File_Monitor::TYPE_DROPIN ][0]['path'] );
		$this->assertSame( 'high', $by[ Blt_Secure_File_Monitor::TYPE_DROPIN ][0]['severity'] );
		$this->assertSame( './wp-config.php', $by[ Blt_Secure_File_Monitor::TYPE_ROOT_MOD ][0]['path'] );
		$this->assertCount( 1, $alerting->sent );
		$this->assertSame( 'file_changes', $alerting->sent[0][0] );
		$this->assertSame( array( 'count' => 2, 'high' => 1 ), $alerting->sent[0][1] );
		$this->assertSame( 2, $module->latest()['scanned'], 'only the two changed files were read' );

		// Nothing else changed: the next pass is quiet (the db.php is now known).
		$this->complete_pass( $module );
		$this->assertSame( array(), $module->latest()['findings'] );
		$this->assertCount( 1, $alerting->sent );
	}

	public function test_php_written_under_uploads_is_flagged_and_content_checked() {
		$module = $this->module();
		$this->complete_pass( $module );

		$this->put( 'wp-content/uploads/2026/12/shell.php', '<?php eval(base64_decode($_POST["x"]));' );
		$this->complete_pass( $module );

		$by = $this->by_type( $module );
		$this->assertSame( 'wp-content/uploads/2026/12/shell.php', $by[ Blt_Secure_File_Monitor::TYPE_UPLOADS ][0]['path'] );
		$this->assertArrayHasKey( Blt_Secure_File_Monitor::TYPE_MALWARE, $by, 'the changed set goes through the malware signatures' );
		$this->assertSame( 'wp-content/uploads/2026/12/shell.php', $by[ Blt_Secure_File_Monitor::TYPE_MALWARE ][0]['path'] );
		$this->assertSame( md5( '<?php eval(base64_decode($_POST["x"]));' ), $by[ Blt_Secure_File_Monitor::TYPE_MALWARE ][0]['hash'] );
	}

	public function test_new_plugin_files_are_one_finding_unless_wordpress_updated_the_plugin() {
		$module = $this->module();
		$this->complete_pass( $module );

		$this->put( 'wp-content/plugins/plug/inc/new1.php', '<?php // 1' );
		$this->put( 'wp-content/plugins/plug/inc/new2.php', '<?php // 2' );
		$this->complete_pass( $module );
		$by = $this->by_type( $module );
		$this->assertCount( 1, $by[ Blt_Secure_File_Monitor::TYPE_NEW_CODE ] );
		$this->assertSame( 'wp-content/plugins/plug', $by[ Blt_Secure_File_Monitor::TYPE_NEW_CODE ][0]['path'] );
		$this->assertSame( array( 'inc/new1.php', 'inc/new2.php' ), $by[ Blt_Secure_File_Monitor::TYPE_NEW_CODE ][0]['files'] );

		// The baseline module recorded a WordPress update of "other" after the last pass.
		$this->put( 'wp-content/plugins/other/added.php', '<?php // from the update' );
		update_option( Blt_Secure_Baseline::EVENTS_OPTION, array( 'plugin/other' => time() + 1 ), false );
		$this->complete_pass( $module );
		$this->assertSame( array(), $module->latest()['findings'], 'files an update through WordPress adds are expected' );
		$this->assertSame( 1, $module->latest()['added'] );
	}

	public function test_timestomped_file_is_flagged() {
		$module = $this->module();
		$this->complete_pass( $module );

		$this->put( 'wp-content/themes/theme/functions.php', '<?php // edited and backdated' );
		$this->touch_at( 'wp-content/themes/theme/functions.php', time() - 86400 * 400 );
		$this->complete_pass( $module );

		$by = $this->by_type( $module );
		$this->assertSame( 'wp-content/themes/theme/functions.php', $by[ Blt_Secure_File_Monitor::TYPE_TIMESTOMP ][0]['path'] );
		$this->assertSame( 'high', $by[ Blt_Secure_File_Monitor::TYPE_TIMESTOMP ][0]['severity'] );
	}

	public function test_a_pass_resumes_from_the_cursor_across_ticks_and_keeps_findings() {
		$module = $this->module();
		$this->complete_pass( $module );

		$this->put( 'wp-content/db.php', '<?php // dropped' );
		$this->put( 'wp-content/uploads/2026/12/x.php', '<?php // dropped later' );
		$module->budget = -1.0; // Every tick stops after its first unit of work.

		$r = $module->run_tick();
		$this->assertFalse( $r['done'] );
		$this->assertSame( 'walk', $r['phase'] );
		$this->assertSame( 1, $r['pos'] );
		$this->assertSame( 9, $r['units'] );
		$cursor = $module->cursor();
		$this->assertNotNull( $cursor );
		$this->assertSame( 1, $cursor['pos'] );

		$ticks = $this->complete_pass( $module );
		$this->assertSame( 8, $ticks, 'one unit per tick after the first tick above; the scan of two files fits in the last one' );
		$by = $this->by_type( $module );
		$this->assertArrayHasKey( Blt_Secure_File_Monitor::TYPE_DROPIN, $by, 'a finding from an early tick survives to the end of the pass' );
		$this->assertArrayHasKey( Blt_Secure_File_Monitor::TYPE_UPLOADS, $by );
		$this->assertSame( 2, $module->latest()['scanned'] );
		$this->assertNull( $module->cursor() );
	}

	public function test_a_stale_cursor_is_discarded_and_the_pass_restarts() {
		$module = $this->module();
		$this->complete_pass( $module );
		$module->budget = -1.0;
		$module->run_tick();
		$cursor            = get_option( Blt_Secure_Filemon::CURSOR_OPTION );
		$cursor['started'] = time() - DAY_IN_SECONDS - 10;
		update_option( Blt_Secure_Filemon::CURSOR_OPTION, $cursor, false );
		$this->assertNull( $module->cursor() );
		$this->assertFalse( get_option( Blt_Secure_Filemon::CURSOR_OPTION ) );
	}

	public function test_deleted_plugin_snapshot_is_pruned_and_removed_files_are_counted() {
		$module = $this->module();
		$this->complete_pass( $module );
		$name = Blt_Secure_File_Monitor::store_name( 'plugins/other' );
		$this->assertIsArray( get_option( $name ) );

		$this->rrmdir( $this->dir . '/wp-content/plugins/other' );
		unlink( $this->dir . '/wp-content/plugins/plug/inc/lib.php' );
		$this->complete_pass( $module );

		$this->assertFalse( get_option( $name ), 'snapshot of a deleted plugin is dropped' );
		$this->assertArrayNotHasKey( 'plugins/other', get_option( Blt_Secure_Filemon::INDEX_OPTION ) );
		$this->assertSame( 1, $module->latest()['removed'] );
		$this->assertSame( array(), $module->latest()['findings'], 'removals are counted, not flagged' );
	}

	public function test_overlapping_ticks_are_refused_and_a_dead_lock_expires() {
		$module = $this->module();
		update_option( Blt_Secure_Filemon::LOCK_OPTION, time(), false );
		$r = $module->run_tick();
		$this->assertTrue( $r['locked'] );
		$this->assertNull( $module->latest() );

		update_option( Blt_Secure_Filemon::LOCK_OPTION, time() - 600, false );
		$this->assertTrue( $module->run_tick()['done'] );
	}

	// -------------------------------------------------------------------
	// Health, whitelist, Buoy.
	// -------------------------------------------------------------------

	public function test_health_check_states() {
		$module = $this->module();
		$this->assertSame( Blt_Secure_Health_Result::SKIP, $module->health_check()['status'] );

		$this->complete_pass( $module );
		$this->assertSame( Blt_Secure_Health_Result::PASS, $module->health_check()['status'] );

		$this->put( 'wp-content/db.php', '<?php // dropped' );
		$this->complete_pass( $module );
		$this->assertSame( Blt_Secure_Health_Result::FAIL, $module->health_check()['status'] );

		// Ignoring the finding clears the check.
		$fp = $module->latest()['findings'][0]['fingerprint'];
		( new Blt_Secure_Scan_Whitelist() )->add( $fp, array( 'scanner' => 'filemon' ) );
		$this->assertSame( Blt_Secure_Health_Result::PASS, $module->health_check()['status'] );

		$payload         = $module->latest();
		$payload['time'] = time() - Blt_Secure_Filemon::STALE_AFTER - 1;
		update_option( Blt_Secure_Filemon::RESULTS_OPTION, $payload, false );
		$this->assertSame( Blt_Secure_Health_Result::WARN, $module->health_check()['status'], 'a stalled cron is surfaced' );
	}

	public function test_medium_only_findings_warn_rather_than_fail() {
		$module = $this->module();
		$this->complete_pass( $module );
		$this->put( 'wp-content/plugins/plug/inc/new.php', '<?php // 1' );
		$this->complete_pass( $module );
		$this->assertSame( Blt_Secure_Health_Result::WARN, $module->health_check()['status'] );
	}

	public function test_ignored_findings_do_not_alert_again_and_a_further_change_reflags() {
		$alerting = new Blt_Test_Filemon_Alerting();
		$module   = $this->module( $alerting );
		$this->complete_pass( $module );

		$this->put( 'wp-config.php', '<?php // edit 1' );
		$this->touch_at( 'wp-config.php', time() + 5 );
		$this->complete_pass( $module );
		$this->assertCount( 1, $alerting->sent );
		$fp = $module->latest()['findings'][0]['fingerprint'];
		( new Blt_Secure_Scan_Whitelist() )->add( $fp, array( 'scanner' => 'filemon' ) );

		// Same state next pass: the stored finding list is new each pass; the file did not change again.
		$this->complete_pass( $module );
		$this->assertCount( 1, $alerting->sent );

		$this->put( 'wp-config.php', '<?php // edit 2 — longer' );
		$this->touch_at( 'wp-config.php', time() + 10 );
		$this->complete_pass( $module );
		$this->assertCount( 2, $alerting->sent, 'a further edit is a new finding with a new fingerprint' );
		$this->assertNotSame( $fp, $module->latest()['findings'][0]['fingerprint'] );
	}

	public function test_buoy_bridge_carries_filemon_findings_and_tolerates_none() {
		$whitelist = new Blt_Secure_Scan_Whitelist();
		$rows      = Blt_Secure_Buoy_Bridge::build( array( 'issues' => array() ), array( 'findings' => array() ), array( 'findings' => array() ), $whitelist, false, null );
		$this->assertSame( array(), $rows, 'no completed pass yet: nothing to say, nothing incomplete' );

		$finding = Blt_Secure_File_Monitor::finding_row( Blt_Secure_File_Monitor::TYPE_DROPIN, 'wp-content/db.php', 'high', 'translated words', '12:345' );
		$rows    = Blt_Secure_Buoy_Bridge::build(
			array( 'issues' => array() ),
			array( 'findings' => array() ),
			array( 'findings' => array() ),
			$whitelist,
			false,
			array(
				'time'     => time(),
				'findings' => array( $finding ),
			)
		);
		$this->assertCount( 1, $rows );
		$this->assertSame( array( 'severity', 'signature', 'path' ), array_keys( $rows[0] ) );
		$this->assertSame( 'high', $rows[0]['severity'] );
		$this->assertSame( 'wp-content/db.php', $rows[0]['path'] );
		$this->assertStringStartsWith( 'filemon_dropin_added:', $rows[0]['signature'] );

		$whitelist->add( $finding['fingerprint'], array( 'scanner' => 'filemon' ) );
		$rows = Blt_Secure_Buoy_Bridge::build( array( 'issues' => array() ), array( 'findings' => array() ), array( 'findings' => array() ), $whitelist, false, array( 'time' => time(), 'findings' => array( $finding ) ) );
		$this->assertSame( array(), $rows );
	}

	public function test_scan_files_checks_config_overrides_bad_hashes_and_signatures() {
		$ok   = $this->put( 'wp-content/plugins/plug/fine.php', '<?php echo "hi";' );
		$bad  = $this->put( 'wp-content/plugins/plug/bad.php', '<?php /* known bad */' );
		$sig  = $this->put( 'wp-content/plugins/plug/sig.php', '<?php MAGICBAD();' );
		$ht   = $this->put( 'wp-content/plugins/plug/.htaccess', "AddHandler application/x-httpd-php .jpg\n" );
		$rows = Blt_Secure_File_Monitor::scan_files(
			array(
				array( 'full' => $ok, 'path' => 'p/fine.php' ),
				array( 'full' => $bad, 'path' => 'p/bad.php' ),
				array( 'full' => $sig, 'path' => 'p/sig.php' ),
				array( 'full' => $ht, 'path' => 'p/.htaccess' ),
				array( 'full' => $this->dir . '/missing.php', 'path' => 'missing.php' ),
			),
			array(
				array(
					'id'          => 't1',
					'pattern'     => 'MAGICBAD\\(',
					'severity'    => 'high',
					'description' => 'test rule',
				),
			),
			array( md5( '<?php /* known bad */' ) => 'known webshell' )
		);
		$by = array();
		foreach ( $rows as $r ) {
			$by[ $r['path'] ] = $r['type'] . ':' . $r['severity'] . ':' . $r['description'];
		}
		$this->assertSame(
			array(
				'p/bad.php'   => Blt_Secure_File_Monitor::TYPE_MALWARE . ':critical:known webshell',
				'p/sig.php'   => Blt_Secure_File_Monitor::TYPE_MALWARE . ':high:test rule',
				'p/.htaccess' => Blt_Secure_File_Monitor::TYPE_CONFIG . ':high:The changed server-config file remaps handlers or auto-prepends a file — can make non-PHP files execute.',
			),
			$by
		);
	}

	public function test_module_is_registered_and_its_state_is_uninstalled() {
		$root = dirname( __DIR__ );
		$core = (string) file_get_contents( $root . '/includes/class-blt-secure.php' );
		$this->assertStringContainsString( 'new Blt_Secure_Filemon( $this->options, $alerting, $this->whitelist )', $core );
		$uninstall = (string) file_get_contents( $root . '/uninstall.php' );
		foreach ( array( Blt_Secure_Filemon::RESULTS_OPTION, Blt_Secure_Filemon::CURSOR_OPTION, Blt_Secure_Filemon::INDEX_OPTION, Blt_Secure_Filemon::LOCK_OPTION, Blt_Secure_Filemon::CRON_HOOK ) as $name ) {
			$this->assertStringContainsString( "'{$name}'", $uninstall );
		}
		$this->assertStringContainsString( "blt\\_secure\\_fm\\_%", $uninstall, 'per-unit snapshots are purged by prefix' );
		$this->assertStringContainsString( "blt\\_secure\\_bl\\_%", $uninstall, 'per-extension baselines too' );
		$this->assertContains( 'file_changes', Blt_Secure_Alert_Channels::default_types() );
	}
}
