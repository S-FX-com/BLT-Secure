<?php
/**
 * Stat-only file-change monitor engine.
 *
 * @package Blt_Secure
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Keeps `path => (size, mtime)` snapshots of the code files under the WordPress
 * roots and reports what changed between passes without reading file contents:
 * stat() is cheap enough for shared hosting every hour, hashing is not.
 *
 * The tree is split into units (one per top-level directory of each root, plus
 * one for a root's loose files) so a pass can stop between units and resume
 * from a cursor on the next cron tick. Only the files that changed are then
 * content-hashed and run through the malware signatures.
 *
 * The pure parts (diff, classification, scanning a given list) are unit-tested;
 * the walk is exercised over temp trees.
 */
class Blt_Secure_File_Monitor {

	const TYPE_NEW_CODE  = 'new_code_file';      // *.php / config file appeared.
	const TYPE_DROPIN    = 'dropin_added';       // db.php & co. appeared in wp-content.
	const TYPE_UPLOADS   = 'uploads_code_recent'; // Code file written under uploads since the last pass.
	const TYPE_TIMESTOMP = 'mtime_backwards';    // mtime moved into the past.
	const TYPE_ROOT_MOD  = 'root_file_modified'; // wp-config.php, .htaccess, index.php… changed.
	const TYPE_MALWARE   = 'malware_hit';        // Changed file matches a malware signature or bad hash.
	const TYPE_CONFIG    = 'config_override';    // Changed .htaccess/.user.ini remaps handlers.

	const MAX_FINDINGS       = 200;
	const MAX_SCAN           = 500;     // Changed files content-scanned per pass.
	const MAX_FILES_PER_UNIT = 20000;
	const MAX_LIST           = 10;      // File names kept on an aggregated finding.
	const MAX_READ           = 2097152; // 2 MB.

	/**
	 * Why the last walk returned null.
	 *
	 * @var string
	 */
	public $last_reason = '';

	// -------------------------------------------------------------------
	// Vocabulary.
	// -------------------------------------------------------------------

	/**
	 * Files WordPress loads from wp-content by name when present.
	 *
	 * @return string[]
	 */
	public static function dropin_names() {
		return array( 'db.php', 'object-cache.php', 'advanced-cache.php', 'db-error.php', 'maintenance.php', 'sunrise.php', 'fatal-error-handler.php', 'php-error.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php' );
	}

	/**
	 * Whether a file is tracked: anything the PHP engine may run, plus the
	 * server-config files that decide what it runs.
	 *
	 * Pure function (unit-tested).
	 *
	 * @param string $name Basename.
	 * @return bool
	 */
	public static function is_monitored( $name ) {
		$name = strtolower( (string) $name );
		return Blt_Secure_Malware_Scanner::is_php_file( $name ) || in_array( $name, Blt_Secure_Malware_Scanner::config_filenames(), true );
	}

	/**
	 * Directory names never walked: caches and scratch space churn constantly
	 * and dependency/VCS trees are noise.
	 *
	 * @return string[]
	 */
	public static function skipped_dirs() {
		/**
		 * Filter the directory names the file monitor never enters.
		 *
		 * @param string[] $names Directory basenames.
		 */
		return (array) apply_filters( 'blt_secure_filemon_skipped_dirs', array( 'cache', 'upgrade', 'upgrade-temp-backup', 'et-cache', 'wp-rocket-config', 'node_modules', '.git', '.svn', '.hg' ) );
	}

	// -------------------------------------------------------------------
	// Units.
	// -------------------------------------------------------------------

	/**
	 * Split the roots into resumable units.
	 *
	 * Pure apart from the directory listing (unit-tested over temp trees).
	 *
	 * @param array $roots label => array{dir:string,recursive:bool,prefix:string}.
	 *                     `prefix` is the display path of the root (e.g. "wp-content/plugins").
	 * @return array[] Each: array{id,label,dir,recursive,prefix,top:bool}; `top` marks a root's loose files.
	 */
	public static function units( array $roots ) {
		$units = array();
		$skip  = self::skipped_dirs();
		foreach ( $roots as $label => $root ) {
			$dir = rtrim( str_replace( '\\', '/', (string) $root['dir'] ), '/' );
			if ( '' === $dir || ! is_dir( $dir ) ) {
				continue;
			}
			$prefix = isset( $root['prefix'] ) ? (string) $root['prefix'] : $label;
			// The root's own loose files, never recursed.
			$units[] = array(
				'id'        => $label . '/',
				'label'     => (string) $label,
				'dir'       => $dir,
				'recursive' => false,
				'prefix'    => $prefix,
				'top'       => true,
			);
			if ( empty( $root['recursive'] ) ) {
				continue;
			}
			$entries = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( ! is_array( $entries ) ) {
				continue;
			}
			sort( $entries );
			foreach ( $entries as $entry ) {
				if ( '.' === $entry || '..' === $entry || in_array( $entry, $skip, true ) ) {
					continue;
				}
				$path = $dir . '/' . $entry;
				if ( is_link( $path ) || ! is_dir( $path ) ) {
					continue;
				}
				$units[] = array(
					'id'        => $label . '/' . $entry,
					'label'     => (string) $label,
					'dir'       => $path,
					'recursive' => true,
					'prefix'    => $prefix . '/' . $entry,
					'top'       => false,
				);
			}
		}
		return $units;
	}

	/**
	 * Option name that holds one unit's snapshot.
	 *
	 * @param string $id Unit id.
	 * @return string
	 */
	public static function store_name( $id ) {
		return 'blt_secure_fm_' . substr( md5( (string) $id ), 0, 20 );
	}

	/**
	 * Stat every monitored file in a unit.
	 *
	 * @param array $unit Unit descriptor.
	 * @return array|null rel => array( size, mtime ); null when unreadable (reason in $last_reason).
	 *                    A `#truncated` key is set when the unit exceeded MAX_FILES_PER_UNIT.
	 */
	public function walk( array $unit ) {
		$this->last_reason = '';
		$dir               = (string) $unit['dir'];
		if ( ! is_dir( $dir ) || ! is_readable( $dir ) ) {
			$this->last_reason = 'unreadable';
			return null;
		}
		$skip = self::skipped_dirs();
		try {
			if ( empty( $unit['recursive'] ) ) {
				$iterator = new FilesystemIterator( $dir, FilesystemIterator::SKIP_DOTS );
			} else {
				$inner    = new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS );
				$filter   = new RecursiveCallbackFilterIterator(
					$inner,
					static function ( $current ) use ( $skip ) {
						if ( $current->isDir() ) {
							return ! $current->isLink() && ! in_array( $current->getFilename(), $skip, true );
						}
						return self::is_monitored( $current->getFilename() );
					}
				);
				$iterator = new RecursiveIteratorIterator( $filter );
			}
		} catch ( \Throwable $e ) {
			$this->last_reason = 'unreadable';
			return null;
		}

		$snapshot = array();
		$base     = strlen( $dir ) + 1;
		$count    = 0;
		try {
			foreach ( $iterator as $file ) {
				if ( ! self::is_monitored( $file->getFilename() ) || $file->isLink() || ! $file->isFile() ) {
					continue;
				}
				if ( ++$count > self::MAX_FILES_PER_UNIT ) {
					$snapshot['#truncated'] = true;
					break;
				}
				$rel              = substr( str_replace( '\\', '/', $file->getPathname() ), $base );
				$snapshot[ $rel ] = array( (int) $file->getSize(), (int) $file->getMTime() );
			}
		} catch ( \Throwable $e ) {
			$this->last_reason = 'unreadable';
			return null;
		}
		ksort( $snapshot ); // Directory order is filesystem-dependent; snapshots are not.
		return $snapshot;
	}

	// -------------------------------------------------------------------
	// Pure logic.
	// -------------------------------------------------------------------

	/**
	 * Compare two snapshots.
	 *
	 * Pure function (unit-tested).
	 *
	 * @param array $old     Previous rel => (size, mtime).
	 * @param array $current Current rel => (size, mtime).
	 * @return array{added:string[],modified:string[],removed:string[],backwards:string[]}
	 */
	public static function diff( array $old, array $current ) {
		$out = array(
			'added'     => array(),
			'modified'  => array(),
			'removed'   => array(),
			'backwards' => array(),
		);
		foreach ( $current as $rel => $stat ) {
			if ( '#truncated' === $rel ) {
				continue;
			}
			if ( ! isset( $old[ $rel ] ) || ! is_array( $old[ $rel ] ) ) {
				$out['added'][] = (string) $rel;
				continue;
			}
			if ( $old[ $rel ][0] !== $stat[0] || $old[ $rel ][1] !== $stat[1] ) {
				$out['modified'][] = (string) $rel;
				if ( $stat[1] < $old[ $rel ][1] ) {
					$out['backwards'][] = (string) $rel;
				}
			}
		}
		foreach ( $old as $rel => $stat ) {
			if ( '#truncated' !== $rel && ! isset( $current[ $rel ] ) ) {
				$out['removed'][] = (string) $rel;
			}
		}
		foreach ( $out as &$list ) {
			sort( $list );
		}
		return $out;
	}

	/**
	 * Turn a unit's diff into stat-level findings and the list of files worth
	 * reading.
	 *
	 * Pure function (unit-tested).
	 *
	 * @param array $unit      Unit descriptor.
	 * @param array $diff      diff() result.
	 * @param array $current   Current snapshot (for mtimes).
	 * @param int   $last_pass When the previous pass finished (0 on the first).
	 * @param bool  $updated   Whether WordPress updated this unit since the last pass
	 *                         (new files are then expected, not suspicious).
	 * @return array{findings:array[],scan:string[]} scan = rel paths to content-check.
	 */
	public static function classify( array $unit, array $diff, array $current, $last_pass, $updated = false ) {
		$label    = (string) $unit['label'];
		$prefix   = (string) $unit['prefix'];
		$top      = ! empty( $unit['top'] );
		$findings = array();
		$new_code = array();

		foreach ( $diff['added'] as $rel ) {
			$path = $prefix . '/' . $rel;
			$name = strtolower( basename( $rel ) );
			if ( 'uploads' === $label ) {
				$findings[] = self::finding_row( self::TYPE_UPLOADS, $path, 'high', __( 'A PHP or server-config file appeared in the uploads directory, where only media belongs.', 'blt-secure' ), self::stat_hash( $current, $rel ) );
			} elseif ( 'content' === $label && $top && in_array( $name, self::dropin_names(), true ) ) {
				$findings[] = self::finding_row( self::TYPE_DROPIN, $path, 'high', __( 'A drop-in appeared in wp-content. WordPress loads drop-ins on every request without activation; only a plugin you installed on purpose should add one.', 'blt-secure' ), self::stat_hash( $current, $rel ) );
			} elseif ( 'abspath' === $label || 'content' === $label ) {
				$findings[] = self::finding_row( self::TYPE_NEW_CODE, $path, 'high', __( 'A new PHP or server-config file appeared at the site root. Nothing legitimate adds files here outside a WordPress core update.', 'blt-secure' ), self::stat_hash( $current, $rel ) );
			} elseif ( ! $updated ) {
				$new_code[] = $rel;
			}
		}
		if ( ! empty( $new_code ) ) {
			// One finding per plugin/theme, not one per file: a hand-copied update
			// adds dozens of files at once and is acknowledged with one click.
			$findings[] = self::finding_row(
				self::TYPE_NEW_CODE,
				$prefix,
				'medium',
				sprintf(
					/* translators: %d: number of files */
					_n( '%d new PHP or server-config file appeared without an update through WordPress.', '%d new PHP or server-config files appeared without an update through WordPress.', count( $new_code ), 'blt-secure' ),
					count( $new_code )
				),
				md5( implode( "\n", $new_code ) ),
				array_slice( $new_code, 0, self::MAX_LIST ),
				count( $new_code )
			);
		}

		foreach ( $diff['modified'] as $rel ) {
			$path = $prefix . '/' . $rel;
			if ( 'uploads' === $label && isset( $current[ $rel ] ) && $current[ $rel ][1] > $last_pass ) {
				$findings[] = self::finding_row( self::TYPE_UPLOADS, $path, 'high', __( 'A PHP or server-config file under uploads was written since the last check.', 'blt-secure' ), self::stat_hash( $current, $rel ) );
			} elseif ( ( 'abspath' === $label || 'content' === $label ) && $top ) {
				$findings[] = self::finding_row( self::TYPE_ROOT_MOD, $path, 'medium', __( 'A file at the site root changed. wp-config.php, .htaccess and index.php are the usual places a backdoor is wired in.', 'blt-secure' ), self::stat_hash( $current, $rel ) );
			}
		}

		foreach ( $diff['backwards'] as $rel ) {
			$findings[] = self::finding_row( self::TYPE_TIMESTOMP, $prefix . '/' . $rel, 'high', __( 'The file changed but its modification time moved into the past — a trick used to hide an edited file among old ones.', 'blt-secure' ), self::stat_hash( $current, $rel ) );
		}

		return array(
			'findings' => $findings,
			'scan'     => array_merge( $diff['added'], $diff['modified'] ),
		);
	}

	/**
	 * Content-check the changed files: known-bad hash, malware signatures, and
	 * handler/prepend directives in server-config files.
	 *
	 * Pure apart from the reads (unit-tested over temp files).
	 *
	 * @param array   $files  Each: array{full:string,path:string}.
	 * @param array[] $rules  Malware signature rules.
	 * @param array   $hashes Known-bad md5 => description.
	 * @return array[] Findings.
	 */
	public static function scan_files( array $files, array $rules, array $hashes ) {
		$findings = array();
		foreach ( $files as $file ) {
			$full = (string) $file['full'];
			$path = (string) $file['path'];
			if ( ! is_file( $full ) || is_link( $full ) ) {
				continue;
			}
			$content = @file_get_contents( $full, false, null, 0, self::MAX_READ ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false === $content || '' === $content ) {
				continue;
			}
			$md5  = md5( $content );
			$name = strtolower( basename( $path ) );

			if ( in_array( $name, Blt_Secure_Malware_Scanner::config_filenames(), true ) ) {
				$sev = Blt_Secure_Malware_Scanner::config_override_severity( $content );
				if ( null !== $sev ) {
					$findings[] = self::finding_row( self::TYPE_CONFIG, $path, $sev, __( 'The changed server-config file remaps handlers or auto-prepends a file — can make non-PHP files execute.', 'blt-secure' ), $md5 );
				}
				continue;
			}

			if ( isset( $hashes[ $md5 ] ) ) {
				$findings[] = self::finding_row( self::TYPE_MALWARE, $path, 'critical', (string) $hashes[ $md5 ], $md5 );
				continue;
			}
			$result = Blt_Secure_Malware_Scanner::scan_content_ex( $content, $rules );
			if ( ! empty( $result['hits'] ) ) {
				$hit        = $result['hits'][0];
				$findings[] = self::finding_row( self::TYPE_MALWARE, $path, (string) $hit['severity'], (string) $hit['description'], $md5 );
			}
		}
		return $findings;
	}

	/**
	 * Build a finding row.
	 *
	 * The fingerprint covers the type, path and a content/stat hash, so ignoring a
	 * finding is scoped to that exact state and a further change re-flags it.
	 *
	 * @param string   $type        Type constant.
	 * @param string   $path        Display path.
	 * @param string   $severity    low|medium|high|critical.
	 * @param string   $description Human description.
	 * @param string   $hash        Content md5 or stat hash.
	 * @param string[] $files       Optional file list (aggregated findings).
	 * @param int      $count       Optional total count behind the list.
	 * @return array
	 */
	public static function finding_row( $type, $path, $severity, $description, $hash, array $files = array(), $count = 0 ) {
		$row = array(
			'type'        => (string) $type,
			'path'        => (string) $path,
			'severity'    => (string) $severity,
			'description' => (string) $description,
			'hash'        => (string) $hash,
			'fingerprint' => Blt_Secure_Scan_Whitelist::fingerprint( 'filemon', array( $type, $path, (string) $hash ) ),
		);
		if ( ! empty( $files ) ) {
			$row['files'] = array_values( $files );
			$row['count'] = (int) $count;
		}
		return $row;
	}

	/**
	 * Stable hash of a file's stat tuple.
	 *
	 * @param array  $snapshot Snapshot.
	 * @param string $rel      Rel path.
	 * @return string
	 */
	private static function stat_hash( array $snapshot, $rel ) {
		return isset( $snapshot[ $rel ] ) ? $snapshot[ $rel ][0] . ':' . $snapshot[ $rel ][1] : '';
	}
}
