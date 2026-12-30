<?php
/**
 * Where activity log events are kept: one table for the whole network.
 *
 * @package SWPH
 */

namespace SWPH\Log;

defined( 'ABSPATH' ) || exit;

/**
 * The activity log table.
 *
 * Pro 1.0 kept its log in this same table, so a site that had Pro keeps its
 * history. Rows hold only event codes and plain values (no class names).
 */
final class Store {

	/**
	 * Table name, after the database prefix.
	 */
	const TABLE = 'swph_events';

	/**
	 * Site option holding the table's schema version.
	 */
	const VERSION_OPTION = 'swph_events_db';

	/**
	 * Current schema version.
	 */
	const VERSION = 2;

	/**
	 * Days of history kept.
	 */
	const RETENTION_DAYS = 30;

	/**
	 * Days a longer history stays after whatever asked for it (Pro) has gone,
	 * so a lapsed licence or a deleted add-on doesn't wipe it overnight.
	 */
	const GRACE_DAYS = 90;

	/**
	 * Site option that remembers a longer history: days, and when it was last
	 * asked for.
	 */
	const HISTORY_OPTION = 'swph_log_history';

	/**
	 * Most rows kept for each kind of event, whatever their age. The oldest go
	 * first, and only within their own kind: see Events::lane().
	 */
	const LANES = array(
		'noise'    => 40000,
		'account'  => 40000,
		'main'     => 80000,
		'critical' => 20000,
		'content'  => 40000,
	);

	/**
	 * Site transient set after the table couldn't be created or upgraded.
	 */
	const WAIT = 'swph_log_wait';

	/**
	 * Severities, lowest first.
	 */
	const SEVERITIES = array( 'info', 'warning', 'critical' );

	/**
	 * Full table name.
	 */
	public static function table(): string {
		global $wpdb;
		return $wpdb->base_prefix . self::TABLE;
	}

	/**
	 * Create or upgrade the table when its version is behind.
	 */
	public static function maybe_install(): void {
		if ( (int) get_site_option( self::VERSION_OPTION, 0 ) >= self::VERSION || get_site_transient( self::WAIT ) ) {
			return;
		}
		self::install();
	}

	/**
	 * Create or upgrade the table, one request at a time.
	 */
	public static function install(): void {
		global $wpdb;
		$lock = 'swph_log_' . md5( DB_NAME . self::table() );
		// A database without named locks answers with nothing: carry on then.
		$quiet = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- A lock, not data.
		$got = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK( %s, 0 )', $lock ) );
		$wpdb->suppress_errors( $quiet );
		if ( '0' === (string) $got ) {
			return;
		}
		self::upgrade();
		if ( '1' === (string) $got ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- A lock, not data.
			$wpdb->query( $wpdb->prepare( 'DO RELEASE_LOCK( %s )', $lock ) );
		}
	}

	/**
	 * Create or upgrade the table.
	 */
	private static function upgrade(): void {
		global $wpdb;
		$from_pro = self::exists( self::table() ) && ( 1 === (int) get_site_option( self::VERSION_OPTION, 0 ) || ! self::has_lanes() );
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$table   = self::table();
		$charset = $wpdb->get_charset_collate();
		dbDelta(
			"CREATE TABLE {$table} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				created_at datetime NOT NULL,
				site_id bigint(20) unsigned NOT NULL DEFAULT 0,
				event varchar(64) NOT NULL DEFAULT '',
				severity varchar(10) NOT NULL DEFAULT 'info',
				lane varchar(10) NOT NULL DEFAULT 'main',
				user_id bigint(20) unsigned NOT NULL DEFAULT 0,
				user_login varchar(60) NOT NULL DEFAULT '',
				ip varchar(45) NOT NULL DEFAULT '',
				object_type varchar(32) NOT NULL DEFAULT '',
				object_id varchar(191) NOT NULL DEFAULT '',
				context text NOT NULL,
				PRIMARY KEY  (id),
				KEY created_at (created_at),
				KEY event (event),
				KEY user_id (user_id),
				KEY site_id (site_id),
				KEY lane (lane,id)
			) {$charset};"
		);
		if ( ! self::exists( $table ) || ! self::has_lanes() ) {
			// The database refused. Try again in an hour, not on every page.
			set_site_transient( self::WAIT, 1, HOUR_IN_SECONDS );
			return;
		}
		if ( $from_pro ) {
			self::from_pro();
		}
		// Read on every request, so load it with the others on a single site.
		if ( is_multisite() ) {
			update_site_option( self::VERSION_OPTION, self::VERSION );
		} else {
			update_option( self::VERSION_OPTION, self::VERSION, true );
		}
	}

	/**
	 * Whether the table has the lane column.
	 */
	private static function has_lanes(): bool {
		global $wpdb;
		$table = self::table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- A schema question about our own table.
		return in_array( 'lane', (array) $wpdb->get_col( "DESCRIBE {$table}" ), true );
	}

	/**
	 * Take over a table Pro 1.0 filled: give its rows their lanes, and keep its
	 * year of history for now even if Pro has gone.
	 */
	private static function from_pro(): void {
		global $wpdb;
		$table = self::table();
		self::sort_lanes();
		// Administrators' logins stay with the evidence; see Recorder::login().
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table, once.
		$wpdb->query( "UPDATE {$table} SET lane = 'account' WHERE lane = 'main' AND event = 'login.success' AND context NOT LIKE '%administrator%'" );
		self::remember( 365 );
		// Pro's own daily job; Upkeep does it now.
		wp_clear_scheduled_hook( 'bsmsp_log_prune' );
	}

	/**
	 * Move rows Pro 1.0 wrote (sudo mode, trusted devices) to their own lanes.
	 * It doesn't know about lanes, so they arrive in main. Same rules as
	 * Events::lane(); this plugin's own rows are already where they belong.
	 */
	private static function sort_lanes(): void {
		global $wpdb;
		$table = self::table();
		$noise = "'" . implode( "', '", Events::NOISE ) . "'";
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table and constants.
		$wpdb->query( "UPDATE {$table} SET lane = 'noise' WHERE lane = 'main' AND event IN ( {$noise} )" );
		$wpdb->query( "UPDATE {$table} SET lane = 'critical' WHERE lane = 'main' AND severity = 'critical'" );
		$wpdb->query( "UPDATE {$table} SET lane = 'account' WHERE lane = 'main' AND event NOT IN ( 'login.success', 'login.app_password_used' ) AND ( event LIKE 'login.%' OR event = '2fa.passed' )" );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}

	/**
	 * Whether a table exists.
	 *
	 * @param string $table Full table name.
	 */
	private static function exists( string $table ): bool {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- A schema question.
		$found = (string) $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
		// Some servers store table names in lower case.
		return 0 === strcasecmp( $table, $found );
	}

	/**
	 * Refuse to drop the table. A filter for wpdb's queries, only while Pro 1.0
	 * is deleted: its clean-up drops the log, which now belongs to this plugin.
	 *
	 * @param mixed $sql Query.
	 * @return mixed The query, or a harmless one instead.
	 */
	public static function refuse_drop( $sql ) {
		if ( is_string( $sql ) && preg_match( '/^\s*DROP\s+TABLE\b.*\b' . preg_quote( self::table(), '/' ) . '\b/is', $sql ) ) {
			return 'SELECT 1';
		}
		return $sql;
	}

	/**
	 * Drop the table and the options that go with it.
	 */
	public static function drop(): void {
		global $wpdb;
		$table = self::table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table name; schema change on uninstall.
		$wpdb->query( "DROP TABLE IF EXISTS {$table}" );
		delete_site_option( self::VERSION_OPTION );
		delete_site_option( self::HISTORY_OPTION );
	}

	/**
	 * Add one event.
	 *
	 * @param array<string,mixed> $row Event fields; see Recorder::record().
	 * @return int New row id, or 0 when it wasn't stored.
	 */
	public static function add( array $row ): int {
		global $wpdb;
		// The plugin was deleted earlier in this request, and the log with it.
		if ( ! is_file( SWPH_FILE ) && ! self::exists( self::table() ) ) {
			return 0;
		}
		$severity = in_array( $row['severity'] ?? '', self::SEVERITIES, true ) ? $row['severity'] : 'info';
		$context  = wp_json_encode( (array) ( $row['context'] ?? array() ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Our own table; a cache makes no sense for a write.
		$ok = $wpdb->insert(
			self::table(),
			array(
				'created_at'  => gmdate( 'Y-m-d H:i:s', (int) ( $row['time'] ?? time() ) ),
				'site_id'     => (int) ( $row['site_id'] ?? get_current_blog_id() ),
				'event'       => substr( (string) preg_replace( '/[^a-z0-9._]/', '', strtolower( (string) ( $row['event'] ?? '' ) ) ), 0, 64 ),
				'severity'    => $severity,
				'lane'        => Events::lane( $row ),
				'user_id'     => (int) ( $row['user_id'] ?? 0 ),
				'user_login'  => mb_substr( (string) ( $row['user_login'] ?? '' ), 0, 60 ),
				'ip'          => filter_var( (string) ( $row['ip'] ?? '' ), FILTER_VALIDATE_IP ) ? (string) $row['ip'] : '',
				'object_type' => substr( sanitize_key( (string) ( $row['object_type'] ?? '' ) ), 0, 32 ),
				'object_id'   => mb_substr( wp_check_invalid_utf8( (string) ( $row['object_id'] ?? '' ), true ), 0, 191 ),
				'context'     => false === $context ? '{}' : $context,
			),
			array( '%s', '%d', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s' )
		);
		return $ok ? (int) $wpdb->insert_id : 0;
	}

	/**
	 * Turn filters into a WHERE clause.
	 *
	 * @param array<string,mixed> $filters group, severity, user, from, to (Y-m-d), site (int, 0 = all), before_id.
	 * @return string SQL starting with WHERE, already prepared.
	 */
	private static function where( array $filters ): string {
		global $wpdb;
		$parts = array( '1=1' );
		if ( ! empty( $filters['before_id'] ) ) {
			$parts[] = $wpdb->prepare( 'id < %d', (int) $filters['before_id'] );
		}
		if ( ! empty( $filters['site'] ) ) {
			$parts[] = $wpdb->prepare( 'site_id = %d', (int) $filters['site'] );
		}
		if ( ! empty( $filters['group'] ) ) {
			$parts[] = $wpdb->prepare( 'event LIKE %s', $wpdb->esc_like( (string) $filters['group'] ) . '.%' );
		}
		if ( ! empty( $filters['severity'] ) && in_array( $filters['severity'], self::SEVERITIES, true ) ) {
			$parts[] = $wpdb->prepare( 'severity = %s', (string) $filters['severity'] );
		}
		if ( ! empty( $filters['user'] ) ) {
			$parts[] = $wpdb->prepare( 'user_login LIKE %s', '%' . $wpdb->esc_like( (string) $filters['user'] ) . '%' );
		}
		if ( ! empty( $filters['from'] ) ) {
			$parts[] = $wpdb->prepare( 'created_at >= %s', (string) $filters['from'] . ' 00:00:00' );
		}
		if ( ! empty( $filters['to'] ) ) {
			$parts[] = $wpdb->prepare( 'created_at <= %s', (string) $filters['to'] . ' 23:59:59' );
		}
		return 'WHERE ' . implode( ' AND ', $parts );
	}

	/**
	 * Events, newest first.
	 *
	 * @param array<string,mixed> $filters See where().
	 * @param int                 $limit   Rows.
	 * @param int                 $offset  Rows to skip.
	 * @return array<int,array<string,mixed>>
	 */
	public static function query( array $filters, int $limit = 50, int $offset = 0 ): array {
		global $wpdb;
		$table = self::table();
		$where = self::where( $filters );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table; $where is prepared above.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} {$where} ORDER BY id DESC LIMIT %d OFFSET %d", max( 1, $limit ), max( 0, $offset ) ), ARRAY_A );
		return array_map( array( __CLASS__, 'decode' ), (array) $rows );
	}

	/**
	 * Number of events matching the filters.
	 *
	 * @param array<string,mixed> $filters See where().
	 */
	public static function count( array $filters ): int {
		global $wpdb;
		$table = self::table();
		$where = self::where( $filters );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table; $where is prepared above.
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} {$where}" );
	}

	/**
	 * Decode a row's context.
	 *
	 * @param array<string,mixed> $row Raw row.
	 * @return array<string,mixed>
	 */
	private static function decode( array $row ): array {
		$context        = json_decode( (string) ( $row['context'] ?? '' ), true );
		$row['context'] = is_array( $context ) ? $context : array();
		return $row;
	}

	/**
	 * Days of history asked for now.
	 */
	private static function wanted_days(): int {
		/**
		 * Filters how many days of activity are kept (30 to 730).
		 *
		 * @param int $days Days.
		 */
		return max( 30, min( 730, (int) apply_filters( 'swph_log_retention_days', self::RETENTION_DAYS ) ) );
	}

	/**
	 * Days of history kept, counting a longer history in its grace period.
	 */
	public static function retention_days(): int {
		$held = self::held();
		return max( self::wanted_days(), $held['until'] > time() ? $held['days'] : 0 );
	}

	/**
	 * When the history kept will get shorter, or 0 when it won't.
	 */
	public static function shortens_at(): int {
		$held = self::held();
		return $held['days'] > self::wanted_days() && $held['until'] > time() ? $held['until'] : 0;
	}

	/**
	 * The longer history on record.
	 *
	 * @return array{days:int,until:int}
	 */
	private static function held(): array {
		$held = get_site_option( self::HISTORY_OPTION );
		$held = is_array( $held ) ? $held : array();
		return array(
			'days'  => max( 0, min( 730, (int) ( $held['days'] ?? 0 ) ) ),
			'until' => (int) ( $held['seen'] ?? 0 ) + self::GRACE_DAYS * DAY_IN_SECONDS,
		);
	}

	/**
	 * Keep a note of a longer history while it is asked for, at most one write
	 * a day. On a network where only some sites have Pro, any of them counts,
	 * because the table is shared.
	 */
	public static function note_history(): void {
		$days = self::wanted_days();
		if ( $days <= self::RETENTION_DAYS ) {
			return;
		}
		$held = self::held();
		if ( $days < $held['days'] && $held['until'] > time() ) {
			return;
		}
		if ( $days !== $held['days'] || $held['until'] < time() + ( self::GRACE_DAYS - 1 ) * DAY_IN_SECONDS ) {
			self::remember( $days );
		}
	}

	/**
	 * Record a longer history as asked for now.
	 *
	 * @param int $days Days.
	 */
	private static function remember( int $days ): void {
		update_site_option(
			self::HISTORY_OPTION,
			array(
				'days' => $days,
				'seen' => time(),
			)
		);
	}

	/**
	 * Delete events older than the retention period, then the oldest beyond
	 * each lane's limit. Works in batches so a big table doesn't lock for long.
	 *
	 * @param int $now Current time.
	 * @return int Rows deleted.
	 */
	public static function prune( int $now ): int {
		global $wpdb;
		$table   = self::table();
		$days    = self::retention_days();
		$cutoff  = gmdate( 'Y-m-d H:i:s', $now - $days * DAY_IN_SECONDS );
		$deleted = 0;
		for ( $i = 0; $i < 50; $i++ ) {
			// The 5,000th old row, if there are that many; DELETE ... LIMIT isn't portable.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table.
			$upto = (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE created_at < %s ORDER BY id LIMIT 1 OFFSET 4999", $cutoff ) );
			if ( $upto > 0 ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table.
				$deleted += (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_at < %s AND id <= %d", $cutoff, $upto ) );
				continue;
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table.
			$deleted += (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_at < %s", $cutoff ) );
			break;
		}
		return $deleted + self::cap();
	}

	/**
	 * Delete the oldest rows beyond each lane's limit.
	 *
	 * @return int Rows deleted.
	 */
	public static function cap(): int {
		global $wpdb;
		$table   = self::table();
		$deleted = 0;
		self::sort_lanes();
		foreach ( self::LANES as $lane => $most ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table.
			$keep_from = (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE lane = %s ORDER BY id DESC LIMIT 1 OFFSET %d", $lane, $most - 1 ) );
			if ( $keep_from > 0 ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table.
				$deleted += (int) $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE lane = %s AND id < %d", $lane, $keep_from ) );
			}
		}
		return $deleted;
	}

	/**
	 * The deleted accounts an email address belonged to, while their deletion
	 * is still in the log. The address itself was never stored. There can be
	 * several: people are deleted and signed up again with the same address.
	 *
	 * @param string $email Email address.
	 * @param int    $site  Limit to one site (0 = all).
	 * @return array<int,array{id:int,login:string}>
	 */
	public static function deleted_accounts( string $email, int $site = 0 ): array {
		global $wpdb;
		if ( '' === $email ) {
			return array();
		}
		$table   = self::table();
		$in_site = $site > 0 ? $wpdb->prepare( ' AND site_id = %d', $site ) : '';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table; $in_site is prepared.
		$rows     = (array) $wpdb->get_results( $wpdb->prepare( "SELECT object_id, context FROM {$table} WHERE event = 'user.deleted' AND context LIKE %s{$in_site} ORDER BY id", '%' . $wpdb->esc_like( '"' . self::email_hash( $email ) . '"' ) . '%' ), ARRAY_A );
		$accounts = array();
		foreach ( $rows as $row ) {
			if ( (int) $row['object_id'] <= 0 ) {
				continue;
			}
			$row        = self::decode( $row );
			$accounts[] = array(
				'id'    => (int) $row['object_id'],
				'login' => (string) ( $row['context']['target'] ?? '' ),
			);
		}
		return $accounts;
	}

	/**
	 * A keyed one-way code for an email address.
	 *
	 * @param string $email Email address.
	 */
	public static function email_hash( string $email ): string {
		return substr( hash_hmac( 'sha256', strtolower( trim( $email ) ), wp_salt( 'auth' ) ), 0, 32 );
	}

	/**
	 * SQL that finds the content rows about what someone wrote or uploaded: a
	 * title can name them, whoever made the change.
	 *
	 * @param int $user_id User id.
	 */
	public static function authored( int $user_id ): string {
		global $wpdb;
		// Quotes in a stored title are escaped, so a title can't imitate this.
		return $user_id > 0 ? $wpdb->prepare( "( lane = 'content' AND context REGEXP %s )", '"author(_from|_to)?":' . $user_id . '[,}]' ) : '( 1 = 0 )';
	}

	/**
	 * Remove a person's name and address from their events, and their name
	 * from events about them, and the titles of what they wrote (privacy erasure). The events stay, so the
	 * site's history still adds up.
	 *
	 * @param int    $user_id User id, or 0.
	 * @param string $login   User login.
	 * @param int    $site    Limit to one site (0 = all).
	 * @return int Rows changed.
	 */
	public static function anonymise( int $user_id, string $login, int $site = 0 ): int {
		global $wpdb;
		if ( $user_id <= 0 && '' === $login ) {
			return 0;
		}
		$table   = self::table();
		$in_site = $site > 0 ? $wpdb->prepare( ' AND site_id = %d', $site ) : '';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table; $in_site is prepared.
		$changed = (int) $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET user_login = '', ip = '' WHERE ( ( user_id > 0 AND user_id = %d ) OR ( user_id = 0 AND user_login <> '' AND user_login = %s ) ){$in_site}", $user_id, $login ) );
		if ( $user_id > 0 ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table; $in_site is prepared.
			$about = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, event, context FROM {$table} WHERE ( ( object_type = 'user' AND object_id = %s ) OR ( user_id = %d AND event = 'login.app_password_used' ) ){$in_site}", (string) $user_id, $user_id ), ARRAY_A );
			foreach ( $about as $row ) {
				$context = json_decode( (string) $row['context'], true );
				// People name application passwords after themselves or their devices.
				$named = false !== strpos( (string) $row['event'], '.app_password_' ) && isset( $context['name'] );
				if ( ! is_array( $context ) || ( ! isset( $context['target'] ) && ! $named ) ) {
					continue;
				}
				unset( $context['target'], $context['email_hash'] );
				if ( $named ) {
					unset( $context['name'] );
				}
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Our own table.
				$changed += (int) $wpdb->update( $table, array( 'context' => (string) wp_json_encode( $context ) ), array( 'id' => (int) $row['id'] ), array( '%s' ), array( '%d' ) );
			}
			$changed += self::forget_titles( $user_id, $in_site );
		}
		return $changed;
	}

	/**
	 * Remove the titles, addresses and file names of what someone wrote.
	 *
	 * @param int    $user_id User id.
	 * @param string $in_site Prepared SQL that limits it to one site, or ''.
	 * @return int Rows changed.
	 */
	private static function forget_titles( int $user_id, string $in_site ): int {
		global $wpdb;
		$table   = self::table();
		$theirs  = self::authored( $user_id );
		$changed = 0;
		$last    = 0;
		do {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Our own table; $theirs and $in_site are prepared.
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, context FROM {$table} WHERE id > %d AND ", $last ) . "{$theirs}{$in_site} ORDER BY id LIMIT 1000", ARRAY_A );
			$more = 1000 === count( $rows );
			foreach ( $rows as $row ) {
				$last    = (int) $row['id'];
				$context = json_decode( (string) $row['context'], true );
				$kept    = is_array( $context ) ? array_diff_key( $context, array_flip( ContentWatch::TITLES ) ) : array();
				if ( $kept === $context ) {
					continue;
				}
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Our own table.
				$changed += (int) $wpdb->update( $table, array( 'context' => (string) wp_json_encode( $kept ) ), array( 'id' => $last ), array( '%s' ), array( '%d' ) );
			}
		} while ( $more );
		return $changed;
	}
}
