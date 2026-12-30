<?php
/**
 * Records security events from the rest of WordPress.
 *
 * @package SWPH
 */

namespace SWPH\Log;

use SWPH\Malware\Scan;
use SWPH\Module;
use SWPH\Request;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * What an intruder does once inside, and what an owner wants to trace later:
 * application passwords, edited files, role powers, the site's address and
 * sign-up settings, held accounts, scans and exports. Recorder covers logins,
 * accounts, plugins and this plugin's own settings.
 */
final class SiteWatch implements Module {

	/**
	 * WordPress settings that matter to security, recorded with their old and
	 * new value. Only these and EVERYDAY are: other settings may hold secrets.
	 */
	const WITH_VALUES = array( 'siteurl', 'home', 'users_can_register', 'default_role', 'registration' );

	/**
	 * WordPress settings recorded by name only. An email address is personal.
	 */
	const NAME_ONLY = array( 'admin_email' );

	/**
	 * Other settings from WordPress's own screens, with old and new value.
	 * They count as content (Events::lane()).
	 */
	const EVERYDAY = array( 'blogname', 'blogdescription', 'WPLANG', 'timezone_string', 'gmt_offset', 'date_format', 'time_format', 'start_of_week', 'default_category', 'show_on_front', 'page_on_front', 'page_for_posts', 'posts_per_page', 'blog_public', 'default_comment_status', 'default_ping_status', 'require_name_email', 'comment_registration', 'close_comments_for_old_posts', 'comment_moderation', 'comment_previously_approved', 'permalink_structure', 'category_base', 'tag_base', 'uploads_use_yearmonth_folders', 'wp_page_for_privacy_policy', 'site_icon', 'comments_notify', 'moderation_notify', 'comment_max_links', 'close_comments_days_old', 'default_pingback_flag', 'show_avatars', 'rss_use_excerpt', 'default_email_category', 'mailserver_port' );

	/**
	 * The same, by name only: they can hold addresses, logins or passwords.
	 */
	const EVERYDAY_NAMES = array( 'ping_sites', 'moderation_keys', 'disallowed_keys', 'mailserver_url', 'mailserver_login', 'mailserver_pass', 'upload_path', 'upload_url_path' );

	/**
	 * Role powers that let someone take over a site.
	 */
	const POWERS = array( 'manage_options', 'edit_users', 'create_users', 'promote_users', 'delete_users', 'install_plugins', 'activate_plugins', 'edit_plugins', 'update_plugins', 'install_themes', 'edit_themes', 'switch_themes', 'edit_files', 'unfiltered_html', 'unfiltered_upload', 'import', 'export' );

	/**
	 * Role definitions before this request changed them: option name => roles.
	 * Plugins add powers one at a time, so the difference is taken once.
	 *
	 * @var array<string,array{site:int,roles:array<string,mixed>,actor:array<string,mixed>}>
	 */
	private static $roles_before = array();

	/**
	 * Sites made in this request. Their first roles aren't a change.
	 *
	 * @var int[]
	 */
	private static $new_sites = array();

	/**
	 * Register hooks.
	 */
	public function register(): void {
		// Application passwords.
		add_action( 'wp_create_application_password', array( $this, 'app_password_created' ), 10, 2 );
		add_action( 'wp_delete_application_password', array( $this, 'app_password_removed' ), 10, 2 );
		add_action( 'application_password_did_authenticate', array( $this, 'app_password_used' ), 10, 2 );
		add_action( 'application_password_failed_authentication', array( $this, 'app_password_failed' ) );

		// Files and themes. WordPress has no hook for its file editor.
		// Not load-plugin-editor.php and the like: WordPress takes that name from the
		// address, and an odd address (plugin-editor.php/%0ax) runs the editor without it.
		add_action( 'admin_init', array( $this, 'editing' ), 0 );
		add_action( 'deleted_theme', array( $this, 'theme_deleted' ), 10, 2 );

		// WordPress settings and role powers.
		add_action( 'updated_option', array( $this, 'option_updated' ), 10, 3 );
		if ( is_multisite() ) {
			add_action( 'wp_initialize_site', array( $this, 'site_created' ), 0 );
			add_action( 'update_site_option', array( $this, 'network_option_updated' ), 10, 3 );
			add_action( 'delete_site_option_' . Settings::OPTION, array( $this, 'settings_deleted' ) );
		}
		add_action( 'delete_option_' . Settings::OPTION, array( $this, 'settings_deleted' ) );

		// Approvals, scans and exports.
		add_action( 'swph_gate_held', array( $this, 'held' ), 10, 2 );
		add_action( 'swph_malware_scan_done', array( $this, 'scanned' ), 10, 2 );
		add_action( 'export_wp', array( $this, 'content_exported' ) );
		add_action( 'wp_privacy_personal_data_export_file_created', array( $this, 'personal_exported' ), 10, 4 );

		// Before the approvals gate sends its email, which may be slow.
		add_action( 'shutdown', array( $this, 'finish' ), 5 );
	}

	/**
	 * An application password was made.
	 *
	 * @param int                 $user_id User it belongs to.
	 * @param array<string,mixed> $item    Its details, without the password.
	 */
	public function app_password_created( $user_id, $item = array() ): void {
		Recorder::record( 'user.app_password_created', 'warning', self::app_password( (int) $user_id, $item ) );
	}

	/**
	 * An application password was removed.
	 *
	 * @param int                 $user_id User it belonged to.
	 * @param array<string,mixed> $item    Its details.
	 */
	public function app_password_removed( $user_id, $item = array() ): void {
		Recorder::record( 'user.app_password_removed', 'warning', self::app_password( (int) $user_id, $item ) );
	}

	/**
	 * Fields for an application password event.
	 *
	 * @param int   $user_id User.
	 * @param mixed $item    Application password.
	 * @return array<string,mixed>
	 */
	private static function app_password( int $user_id, $item ): array {
		$fields                    = Recorder::about( $user_id );
		$fields['context']['name'] = is_array( $item ) ? (string) ( $item['name'] ?? '' ) : '';
		return $fields;
	}

	/**
	 * An application password was used: once a day for each password and
	 * address, because apps send it with every request.
	 *
	 * @param mixed $user User.
	 * @param mixed $item Application password.
	 */
	public function app_password_used( $user, $item = array() ): void {
		if ( ! $user instanceof \WP_User ) {
			return;
		}
		$item = is_array( $item ) ? $item : array();
		$ip   = Recorder::ip();
		$key  = 'swph_lu_' . md5( $user->ID . '|' . ( $item['uuid'] ?? '' ) . '|' . ( '' !== $ip ? Request::limit_key( $ip ) : '' ) );
		if ( get_site_transient( $key ) ) {
			return;
		}
		set_site_transient( $key, 1, DAY_IN_SECONDS );
		Recorder::record(
			'login.app_password_used',
			'info',
			array(
				'user_id'    => $user->ID,
				'user_login' => $user->user_login,
				'context'    => array( 'name' => (string) ( $item['name'] ?? '' ) ),
				'privileged' => Recorder::privileged( $user ),
			)
		);
	}

	/**
	 * An application password was refused. Over XML-RPC, wp_login_failed
	 * follows and covers it.
	 *
	 * @param mixed $error Why.
	 */
	public function app_password_failed( $error ): void {
		if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ! $error instanceof \WP_Error ) {
			return;
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Only looked up; stored only when an account has that name.
		$typed = isset( $_SERVER['PHP_AUTH_USER'] ) && is_string( $_SERVER['PHP_AUTH_USER'] ) ? wp_unslash( $_SERVER['PHP_AUTH_USER'] ) : '';
		if ( '' === $typed ) {
			// Not a request with an application password: code called wp_authenticate(),
			// and wp_login_failed follows.
			return;
		}
		Recorder::failure( 'login.app_password_failed', $typed, $error );
	}

	/**
	 * Someone is saving a file in the built-in editor. Recorded before
	 * WordPress writes it: the new code runs while WordPress tests the save, and
	 * can put the old file back or stop the request. Reads the request exactly
	 * as wp_edit_theme_plugin_file() does, or an odd one could go unrecorded. A
	 * save WordPress then refuses, such as a file type it won't edit, is
	 * recorded too.
	 */
	public function editing(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput -- The nonce is checked below, and each part before it is used.
		if ( ! isset( $_POST['newcontent'], $_POST['file'], $_POST['nonce'] ) || ! is_string( $_POST['file'] ) || ! is_string( $_POST['nonce'] ) ) {
			return;
		}
		$file   = wp_unslash( $_POST['file'] );
		$nonce  = wp_unslash( $_POST['nonce'] );
		$theme  = isset( $_POST['theme'] ) && is_string( $_POST['theme'] ) ? wp_unslash( $_POST['theme'] ) : '';
		$plugin = ! empty( $_POST['plugin'] );
		// phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput
		if ( 0 !== validate_file( $file ) || ! current_user_can( $plugin ? 'edit_plugins' : 'edit_themes' ) ) {
			return;
		}
		if ( $plugin ) {
			$type   = 'plugin';
			$path   = WP_PLUGIN_DIR . '/' . $file;
			$name   = $file;
			$action = 'edit-plugin_' . $file;
		} elseif ( '' !== $theme && 0 === validate_file( $theme ) ) {
			$type   = 'theme';
			$path   = wp_get_theme( $theme )->get_stylesheet_directory() . '/' . $file;
			$name   = $theme . '/' . $file;
			$action = 'edit-theme_' . $theme . '_' . $file;
		} else {
			return;
		}
		if ( wp_verify_nonce( $nonce, $action ) && is_file( $path ) && wp_is_writable( $path ) ) {
			Recorder::record(
				$type . '.file_edited',
				'critical',
				array(
					'object_type' => $type,
					// Extra slashes would push the end of the name out of the log.
					'object_id'   => implode( '/', array_diff( explode( '/', $name ), array( '', '.' ) ) ),
				)
			);
		}
	}

	/**
	 * A theme's files were deleted.
	 *
	 * @param string $stylesheet Theme folder.
	 * @param bool   $deleted    Whether it worked.
	 */
	public function theme_deleted( $stylesheet, $deleted = true ): void {
		if ( $deleted ) {
			Recorder::record(
				'theme.deleted',
				'warning',
				array(
					'object_type' => 'theme',
					'object_id'   => (string) $stylesheet,
				)
			);
		}
	}

	/**
	 * Who is signed in now, for an event recorded at the end of the request.
	 * Empty before WordPress has worked that out: asking then could start the
	 * sign-in over, so the event takes whoever is signed in at the end.
	 *
	 * @return array<string,mixed>
	 */
	private static function actor(): array {
		if ( ! did_action( 'init' ) ) {
			return array();
		}
		$user = wp_get_current_user();
		return array(
			'user_id'    => (int) $user->ID,
			'user_login' => (string) $user->user_login,
			'privileged' => $user->exists() && Recorder::privileged( $user ),
		);
	}

	/**
	 * A site is being added to the network.
	 *
	 * @param \WP_Site $site New site.
	 */
	public function site_created( $site ): void {
		self::$new_sites[] = (int) $site->blog_id;
	}

	/**
	 * An option was saved.
	 *
	 * @param string $option Option name.
	 * @param mixed  $before Old value.
	 * @param mixed  $after  New value.
	 */
	public function option_updated( $option, $before, $after ): void {
		global $wpdb;
		if ( $wpdb->prefix . 'user_roles' === $option ) {
			if ( ! isset( self::$roles_before[ $option ] ) && ! in_array( get_current_blog_id(), self::$new_sites, true ) ) {
				self::$roles_before[ $option ] = array(
					'site'  => get_current_blog_id(),
					'roles' => is_array( $before ) ? $before : array(),
					'actor' => self::actor(),
				);
			}
			return;
		}
		// 'registration' and the network's address live in the network's settings.
		if ( 'registration' !== $option ) {
			self::setting( (string) $option, $before, $after );
		}
	}

	/**
	 * A network setting was saved.
	 *
	 * @param string $option Option name.
	 * @param mixed  $after  New value.
	 * @param mixed  $before Old value.
	 */
	public function network_option_updated( $option, $after, $before ): void {
		self::setting( (string) $option, $before, $after, true );
	}

	/**
	 * Record a WordPress setting, if it is one that matters to security.
	 *
	 * @param string $option  Option name.
	 * @param mixed  $before  Old value.
	 * @param mixed  $after   New value.
	 * @param bool   $network Whether it is the network's.
	 */
	private static function setting( string $option, $before, $after, bool $network = false ): void {
		$everyday = in_array( $option, array_merge( self::EVERYDAY, self::EVERYDAY_NAMES ), true );
		$values   = in_array( $option, array_merge( self::WITH_VALUES, self::EVERYDAY ), true );
		if ( ! $everyday && ! $values && ! in_array( $option, self::NAME_ONLY, true ) ) {
			return;
		}
		$context = array( 'setting' => $option );
		if ( $network ) {
			$context['network'] = true;
		}
		if ( $values ) {
			$context['from'] = self::plain( $option, $before );
			$context['to']   = self::plain( $option, $after );
			if ( $context['from'] === $context['to'] ) {
				return;
			}
		}
		$role   = 'default_role' === $option ? get_role( is_scalar( $after ) ? (string) $after : '' ) : null;
		$urgent = in_array( $option, array( 'siteurl', 'home' ), true ) || ( $role && array() !== self::powers( (array) $role->capabilities ) );
		$fields = array(
			'object_type' => 'setting',
			'object_id'   => $option,
			'context'     => $context,
		);
		if ( $everyday ) {
			// They share the content rows' limits.
			ContentWatch::add( 'site.changed', 'info', $fields );
			return;
		}
		Recorder::record( 'site.changed', $urgent ? 'critical' : 'warning', $fields );
	}

	/**
	 * A setting's value as stored in the log. Addresses lose any user name,
	 * password and query.
	 *
	 * @param string $option Option name.
	 * @param mixed  $value  Value.
	 */
	private static function plain( string $option, $value ): string {
		$value = is_scalar( $value ) ? (string) $value : '';
		if ( 'siteurl' !== $option && 'home' !== $option ) {
			return $value;
		}
		$url = wp_parse_url( $value );
		if ( ! is_array( $url ) || empty( $url['host'] ) ) {
			return '';
		}
		return ( $url['scheme'] ?? 'http' ) . '://' . $url['host'] . ( isset( $url['port'] ) ? ':' . $url['port'] : '' ) . ( $url['path'] ?? '' );
	}

	/**
	 * This plugin's settings were deleted, which puts every default back.
	 */
	public function settings_deleted(): void {
		Recorder::record( 'settings.deleted', 'critical', array( 'object_type' => 'settings' ) );
	}

	/**
	 * Accounts are waiting for the owner's approval.
	 *
	 * @param mixed $roles Their roles.
	 * @param mixed $ids   Their account numbers.
	 */
	public function held( $roles, $ids = array() ): void {
		foreach ( array_slice( (array) $ids, 0, 50 ) as $user_id ) {
			$user                       = get_userdata( (int) $user_id );
			$fields                     = Recorder::about( (int) $user_id );
			$fields['context']['roles'] = $user ? $user->roles : array();
			Recorder::record( 'approval.held', 'critical', $fields );
		}
	}

	/**
	 * A malware scan finished.
	 *
	 * @param mixed $open  Findings in files not marked as safe.
	 * @param mixed $state The scan, with the findings in the database.
	 */
	public function scanned( $open, $state = array() ): void {
		$context = self::scan_context( is_array( $open ) ? $open : array(), is_array( $state ) ? $state : array() );
		Recorder::record( 'scan.finished', $context['found'] + $context['rows'] > 0 ? 'critical' : 'info', array( 'context' => $context ) );
	}

	/**
	 * What the log says about a scan, in numbers.
	 *
	 * @param array<int,array<string,mixed>> $open  Findings in files not marked as safe.
	 * @param array<string,mixed>            $state The scan.
	 * @return array<string,int|string>
	 */
	public static function scan_context( array $open, array $state ): array {
		$found = count( Scan::alarming( $open ) );
		$rows  = empty( $state['rows'] ) ? 0 : count( Scan::alarming_rows( $state ) );
		// Less certain findings, and those there was no room to list.
		$minor  = count( $open ) - $found;
		$minor += empty( $state['rows'] ) ? 0 : count( Scan::open_rows( $state ) ) - $rows;
		$minor += max( 0, (int) ( $state['total'] ?? 0 ) - count( (array) ( $state['found'] ?? array() ) ) );
		$minor += max( 0, (int) ( $state['db']['total'] ?? 0 ) - count( (array) ( $state['rows'] ?? array() ) ) );
		$missed = count( (array) ( $state['db']['gaps'] ?? array() ) ) + (int) ( $state['unreadable'] ?? 0 ) + (int) ( $state['dropped'] ?? 0 ) + array_sum( array_map( 'intval', (array) ( $state['errors'] ?? array() ) ) );
		return array(
			'found'   => $found,
			'rows'    => $rows,
			'minor'   => $minor,
			'gaps'    => $missed,
			'trigger' => (string) ( $state['trigger'] ?? '' ),
		);
	}

	/**
	 * The site's content is being downloaded (Tools > Export).
	 *
	 * @param mixed $args What was asked for.
	 */
	public function content_exported( $args = array() ): void {
		Recorder::record( 'export.content', 'warning', array( 'context' => array( 'name' => is_array( $args ) ? (string) ( $args['content'] ?? '' ) : '' ) ) );
	}

	/**
	 * A file with someone's personal data was made. The log says which request
	 * it was for, not whose data.
	 *
	 * @param string $path       File.
	 * @param string $url        Its address.
	 * @param string $report     Report inside it.
	 * @param int    $request_id Request.
	 */
	public function personal_exported( $path, $url = '', $report = '', $request_id = 0 ): void {
		unset( $path, $url, $report );
		Recorder::record(
			'export.personal',
			'warning',
			array(
				'object_type' => 'request',
				'object_id'   => (string) (int) $request_id,
			)
		);
	}

	/**
	 * At the end of the request: what changed in role powers.
	 */
	public function finish(): void {
		foreach ( self::$roles_before as $option => $before ) {
			$moved = is_multisite() && get_current_blog_id() !== $before['site'];
			if ( $moved ) {
				switch_to_blog( $before['site'] );
			}
			self::roles_changed( $before['roles'], (array) get_option( $option, array() ), $before['actor'] );
			if ( $moved ) {
				restore_current_blog();
			}
		}
		self::$roles_before = array();
	}

	/**
	 * Record each role that can do more or less than before.
	 *
	 * @param array<string,mixed> $before Roles before.
	 * @param array<string,mixed> $after  Roles after.
	 * @param array<string,mixed> $actor  Who made the first change.
	 */
	private static function roles_changed( array $before, array $after, array $actor ): void {
		foreach ( self::role_changes( $before, $after ) as $role => $change ) {
			Recorder::record(
				'user.role_powers_changed',
				array() !== self::powers( array_fill_keys( $change['added'], true ) ) && 'administrator' !== $role ? 'critical' : 'warning',
				$actor + array(
					'object_type' => 'role',
					'object_id'   => (string) $role,
					'context'     => array(
						'added'   => self::first( $change['added'] ),
						'removed' => self::first( $change['removed'] ),
					),
				)
			);
		}
	}

	/**
	 * The most telling powers first, because the log keeps only the start of a
	 * long list.
	 *
	 * @param string[] $caps Powers.
	 * @return string[]
	 */
	private static function first( array $caps ): array {
		return array_merge( array_values( array_intersect( $caps, self::POWERS ) ), array_values( array_diff( $caps, self::POWERS ) ) );
	}

	/**
	 * What each role gained and lost.
	 *
	 * @param array<string,mixed> $before Roles before.
	 * @param array<string,mixed> $after  Roles after.
	 * @return array<string,array{added:string[],removed:string[]}>
	 */
	public static function role_changes( array $before, array $after ): array {
		$caps    = static function ( array $roles, string $role ): array {
			$list = $roles[ $role ]['capabilities'] ?? array();
			return array_map( 'strval', array_keys( array_filter( is_array( $list ) ? $list : array() ) ) );
		};
		$changes = array();
		foreach ( array_keys( $before + $after ) as $role ) {
			$role    = (string) $role;
			$added   = array_values( array_diff( $caps( $after, $role ), $caps( $before, $role ) ) );
			$removed = array_values( array_diff( $caps( $before, $role ), $caps( $after, $role ) ) );
			if ( $added || $removed ) {
				$changes[ $role ] = array(
					'added'   => $added,
					'removed' => $removed,
				);
			}
		}
		return $changes;
	}

	/**
	 * The powers in a capability list that let someone take over a site.
	 *
	 * @param array<string,mixed> $caps Capability => granted.
	 * @return string[]
	 */
	private static function powers( array $caps ): array {
		return array_values( array_intersect( self::POWERS, array_keys( array_filter( $caps ) ) ) );
	}
}
