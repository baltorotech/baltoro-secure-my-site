<?php
/**
 * Names for activity log events.
 *
 * @package SWPH
 */

namespace SWPH\Log;

defined( 'ABSPATH' ) || exit;

/**
 * Turns stored event codes ("group.action") into words people read, and lists
 * the groups the log can be filtered by.
 */
final class Events {

	/**
	 * Events anyone can cause without an account.
	 */
	const NOISE = array( 'login.failed', 'login.app_password_failed', 'login.flood', 'login.lockout', 'login.device_bad_token' );

	/**
	 * Events stored under an account that someone else may have caused: the
	 * address on them can't be given to the account's owner as their own.
	 */
	const NOT_THEIRS = array( 'login.failed', 'login.app_password_failed', 'login.flood', 'login.lockout', 'login.device_bad_token', 'login.device_replay' );

	/**
	 * Groups of everyday content changes. They have their own share of the
	 * table, and are too many to send as alerts unless someone asks for them.
	 */
	const CONTENT = array( 'content', 'media', 'comment', 'menu' );

	/**
	 * Event groups, for the filter.
	 *
	 * @return array<string,string> Group code => label.
	 */
	public static function groups(): array {
		return array(
			'login'    => __( 'Logins', 'baltoro-secure-my-site' ),
			'2fa'      => __( 'Two-factor', 'baltoro-secure-my-site' ),
			'user'     => __( 'Users and roles', 'baltoro-secure-my-site' ),
			'approval' => __( 'Administrator approvals', 'baltoro-secure-my-site' ),
			'plugin'   => __( 'Plugins', 'baltoro-secure-my-site' ),
			'theme'    => __( 'Themes', 'baltoro-secure-my-site' ),
			'core'     => __( 'WordPress updates', 'baltoro-secure-my-site' ),
			'settings' => __( 'Security settings', 'baltoro-secure-my-site' ),
			'config'   => __( 'Server files', 'baltoro-secure-my-site' ),
			'site'     => __( 'WordPress settings', 'baltoro-secure-my-site' ),
			'scan'     => __( 'Malware scans', 'baltoro-secure-my-site' ),
			'export'   => __( 'Exports', 'baltoro-secure-my-site' ),
			'content'  => __( 'Posts, pages and categories', 'baltoro-secure-my-site' ),
			'media'    => __( 'Media', 'baltoro-secure-my-site' ),
			'comment'  => __( 'Comments', 'baltoro-secure-my-site' ),
			'menu'     => __( 'Menus and widgets', 'baltoro-secure-my-site' ),
			'log'      => __( 'Activity log', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * Severity labels.
	 *
	 * @return array<string,string> Severity => label.
	 */
	public static function severities(): array {
		return array(
			'info'     => __( 'Info', 'baltoro-secure-my-site' ),
			'warning'  => __( 'Warning', 'baltoro-secure-my-site' ),
			'critical' => __( 'Critical', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * Every known event and its label.
	 *
	 * @return array<string,string>
	 */
	public static function labels(): array {
		return array(
			'login.success'             => __( 'Logged in', 'baltoro-secure-my-site' ),
			'login.failed'              => __( 'Failed login', 'baltoro-secure-my-site' ),
			'login.logout'              => __( 'Logged out', 'baltoro-secure-my-site' ),
			'login.flood'               => __( 'Many failed logins from one address (not all logged)', 'baltoro-secure-my-site' ),
			'login.sudo'                => __( 'Confirmed password for an important change', 'baltoro-secure-my-site' ),
			'login.sudo_failed'         => __( 'Wrong password when confirming an important change', 'baltoro-secure-my-site' ),
			'login.device_trusted'      => __( 'Trusted a device for 30 days', 'baltoro-secure-my-site' ),
			'login.device_used'         => __( 'Skipped the code on a trusted device', 'baltoro-secure-my-site' ),
			'login.device_bad_token'    => __( 'Trusted-device cookie with an unknown token refused', 'baltoro-secure-my-site' ),
			'login.device_revoked'      => __( 'Trusted device forgotten', 'baltoro-secure-my-site' ),
			'login.device_replay'       => __( 'Copied trusted-device cookie used; device forgotten', 'baltoro-secure-my-site' ),
			'login.app_password_used'   => __( 'Application password used (once a day for each address)', 'baltoro-secure-my-site' ),
			'login.app_password_failed' => __( 'Application password refused', 'baltoro-secure-my-site' ),
			'login.lockout'             => __( 'Locked out after failed logins', 'baltoro-secure-my-site' ),
			'2fa.passed'                => __( 'Passed two-factor check', 'baltoro-secure-my-site' ),
			'2fa.changed'               => __( 'Authenticator app changed', 'baltoro-secure-my-site' ),
			'2fa.reset'                 => __( 'Two-factor reset by an administrator', 'baltoro-secure-my-site' ),
			'user.created'              => __( 'User created', 'baltoro-secure-my-site' ),
			'user.deleted'              => __( 'User deleted', 'baltoro-secure-my-site' ),
			'user.role_changed'         => __( 'Role changed', 'baltoro-secure-my-site' ),
			'user.role_added'           => __( 'Extra role given', 'baltoro-secure-my-site' ),
			'user.role_removed'         => __( 'Role taken away', 'baltoro-secure-my-site' ),
			'user.super_added'          => __( 'Made a network administrator', 'baltoro-secure-my-site' ),
			'user.super_removed'        => __( 'No longer a network administrator', 'baltoro-secure-my-site' ),
			'user.role_powers_changed'  => __( 'What a role may do changed', 'baltoro-secure-my-site' ),
			'user.app_password_created' => __( 'Application password created', 'baltoro-secure-my-site' ),
			'user.app_password_removed' => __( 'Application password removed', 'baltoro-secure-my-site' ),
			'user.password_changed'     => __( 'Password changed', 'baltoro-secure-my-site' ),
			'user.password_reset'       => __( 'Password reset by email link', 'baltoro-secure-my-site' ),
			'user.email_changed'        => __( 'Email address changed', 'baltoro-secure-my-site' ),
			'approval.armed'            => __( 'Administrator approvals turned on', 'baltoro-secure-my-site' ),
			'approval.held'             => __( 'Account held until the owner approves it', 'baltoro-secure-my-site' ),
			'approval.decision'         => __( 'Administrator approved or refused', 'baltoro-secure-my-site' ),
			'plugin.installed'          => __( 'Plugin installed', 'baltoro-secure-my-site' ),
			'plugin.updated'            => __( 'Plugin updated', 'baltoro-secure-my-site' ),
			'plugin.activated'          => __( 'Plugin activated', 'baltoro-secure-my-site' ),
			'plugin.deactivated'        => __( 'Plugin deactivated', 'baltoro-secure-my-site' ),
			'plugin.file_edited'        => __( 'Plugin file edited in WordPress', 'baltoro-secure-my-site' ),
			'plugin.deleted'            => __( 'Plugin deleted', 'baltoro-secure-my-site' ),
			'theme.installed'           => __( 'Theme installed', 'baltoro-secure-my-site' ),
			'theme.updated'             => __( 'Theme updated', 'baltoro-secure-my-site' ),
			'theme.deleted'             => __( 'Theme deleted', 'baltoro-secure-my-site' ),
			'theme.file_edited'         => __( 'Theme file edited in WordPress', 'baltoro-secure-my-site' ),
			'theme.switched'            => __( 'Theme switched', 'baltoro-secure-my-site' ),
			'core.updated'              => __( 'WordPress updated', 'baltoro-secure-my-site' ),
			'settings.changed'          => __( 'Security settings changed', 'baltoro-secure-my-site' ),
			'settings.devices_changed'  => __( 'Trusted devices turned on or off', 'baltoro-secure-my-site' ),
			'settings.sudo_changed'     => __( 'Sudo mode turned on or off', 'baltoro-secure-my-site' ),
			'settings.alerts_changed'   => __( 'Alert settings changed', 'baltoro-secure-my-site' ),
			'settings.reset'            => __( 'Security settings reset to defaults', 'baltoro-secure-my-site' ),
			'settings.deleted'          => __( 'Security settings deleted: everything is back to its default', 'baltoro-secure-my-site' ),
			'site.changed'              => __( 'WordPress setting changed', 'baltoro-secure-my-site' ),
			'scan.finished'             => __( 'Malware scan finished', 'baltoro-secure-my-site' ),
			'export.content'            => __( 'Site content exported', 'baltoro-secure-my-site' ),
			'export.personal'           => __( 'Personal data export made', 'baltoro-secure-my-site' ),
			'content.created'           => __( 'Content added', 'baltoro-secure-my-site' ),
			'content.changed'           => __( 'Content changed', 'baltoro-secure-my-site' ),
			'content.published'         => __( 'Content published', 'baltoro-secure-my-site' ),
			'content.trashed'           => __( 'Content moved to the trash', 'baltoro-secure-my-site' ),
			'content.restored'          => __( 'Content taken out of the trash', 'baltoro-secure-my-site' ),
			'content.deleted'           => __( 'Content deleted for good', 'baltoro-secure-my-site' ),
			'content.flood'             => __( 'Many content changes by one person (not all logged)', 'baltoro-secure-my-site' ),
			'content.term_created'      => __( 'Category or tag added', 'baltoro-secure-my-site' ),
			'content.term_changed'      => __( 'Category or tag changed', 'baltoro-secure-my-site' ),
			'content.term_deleted'      => __( 'Category or tag deleted', 'baltoro-secure-my-site' ),
			'media.added'               => __( 'File added to the media library', 'baltoro-secure-my-site' ),
			'media.changed'             => __( 'Media details changed', 'baltoro-secure-my-site' ),
			'media.deleted'             => __( 'File deleted from the media library', 'baltoro-secure-my-site' ),
			'comment.added'             => __( 'Comment written by staff', 'baltoro-secure-my-site' ),
			'comment.changed'           => __( 'Comment edited', 'baltoro-secure-my-site' ),
			'comment.moderated'         => __( 'Comment moderated', 'baltoro-secure-my-site' ),
			'comment.deleted'           => __( 'Comment deleted for good', 'baltoro-secure-my-site' ),
			'menu.created'              => __( 'Menu added', 'baltoro-secure-my-site' ),
			'menu.changed'              => __( 'Menu changed', 'baltoro-secure-my-site' ),
			'menu.deleted'              => __( 'Menu deleted', 'baltoro-secure-my-site' ),
			'menu.widget_changed'       => __( 'Widget changed', 'baltoro-secure-my-site' ),
			'menu.widgets_arranged'     => __( 'Widgets added, moved or removed', 'baltoro-secure-my-site' ),
			'menu.theme_changed'        => __( 'Theme options changed (such as its logo, colours or menu places)', 'baltoro-secure-my-site' ),
			'config.changed'            => __( 'Server file updated by the plugin', 'baltoro-secure-my-site' ),
			'log.exported'              => __( 'Activity log exported', 'baltoro-secure-my-site' ),
			'log.erased'                => __( 'Personal data removed from the activity log', 'baltoro-secure-my-site' ),
		);
	}

	/**
	 * Label for one event. Unknown codes (from a newer version) show as stored.
	 *
	 * @param string $event Event code.
	 */
	public static function label( string $event ): string {
		$labels = self::labels();
		return $labels[ $event ] ?? $event;
	}

	/**
	 * Which share of the table an event counts towards. Each share has its own
	 * limit (Store::LANES), so events an outsider can cause at will never push
	 * out the ones that matter in an investigation.
	 *
	 * @param array<string,mixed> $row Event fields; see Recorder::record().
	 * @return string noise, account, main, critical or content.
	 */
	public static function lane( array $row ): string {
		$event = (string) ( $row['event'] ?? '' );
		if ( in_array( $event, self::NOISE, true ) ) {
			return 'noise';
		}
		if ( 'critical' === ( $row['severity'] ?? '' ) ) {
			return 'critical';
		}
		// The WordPress settings that matter to security are warnings or worse.
		if ( in_array( strtok( $event, '.' ), self::CONTENT, true ) || ( 'site.changed' === $event && 'info' === ( $row['severity'] ?? '' ) ) ) {
			return 'content';
		}
		// An administrator's login is what an investigation looks for first.
		if ( in_array( $event, array( 'login.success', 'login.app_password_used' ), true ) && ! empty( $row['privileged'] ) ) {
			return 'main';
		}
		// Open registration: an account that nobody signed in made. It stays out
		// of the noise, because it can be the first sign of a break-in.
		$signup = 'user.created' === $event && 0 === (int) ( $row['user_id'] ?? 0 );
		// Any small account can repeat these. An administrator's own belong with
		// the evidence: a new application password is a way to stay inside.
		$own = empty( $row['privileged'] ) && 'user' === ( $row['object_type'] ?? '' ) && (int) ( $row['user_id'] ?? 0 ) > 0 && (int) ( $row['object_id'] ?? 0 ) === (int) $row['user_id'];
		// On a network with open sign-up, anyone can own a site and export it.
		$export = 0 === strpos( $event, 'export.' ) && empty( $row['privileged'] ) && (int) ( $row['user_id'] ?? 0 ) > 0;
		if ( $signup || $export || 0 === strpos( $event, 'login.' ) || '2fa.passed' === $event || ( $own && ( 0 === strpos( $event, 'user.' ) || '2fa.changed' === $event ) ) ) {
			return 'account';
		}
		return 'main';
	}

	/**
	 * A WordPress setting's name as its own screens call it.
	 *
	 * @param string $option Option name.
	 */
	private static function setting( string $option ): string {
		$names = array(
			'siteurl'                       => __( 'WordPress address', 'baltoro-secure-my-site' ),
			'home'                          => __( 'Site address', 'baltoro-secure-my-site' ),
			'admin_email'                   => __( 'Administration email address', 'baltoro-secure-my-site' ),
			'users_can_register'            => __( 'Anyone can register', 'baltoro-secure-my-site' ),
			'default_role'                  => __( 'New user default role', 'baltoro-secure-my-site' ),
			'registration'                  => __( 'Network registration', 'baltoro-secure-my-site' ),
			'blogname'                      => __( 'Site title', 'baltoro-secure-my-site' ),
			'blogdescription'               => __( 'Tagline', 'baltoro-secure-my-site' ),
			'WPLANG'                        => __( 'Site language', 'baltoro-secure-my-site' ),
			'timezone_string'               => __( 'Timezone', 'baltoro-secure-my-site' ),
			'gmt_offset'                    => __( 'Timezone offset', 'baltoro-secure-my-site' ),
			'date_format'                   => __( 'Date format', 'baltoro-secure-my-site' ),
			'time_format'                   => __( 'Time format', 'baltoro-secure-my-site' ),
			'start_of_week'                 => __( 'Week starts on', 'baltoro-secure-my-site' ),
			'default_category'              => __( 'Default post category', 'baltoro-secure-my-site' ),
			'show_on_front'                 => __( 'Home page shows', 'baltoro-secure-my-site' ),
			'page_on_front'                 => __( 'Home page', 'baltoro-secure-my-site' ),
			'page_for_posts'                => __( 'Posts page', 'baltoro-secure-my-site' ),
			'posts_per_page'                => __( 'Posts per page', 'baltoro-secure-my-site' ),
			'blog_public'                   => __( 'Search engines may index the site', 'baltoro-secure-my-site' ),
			'default_comment_status'        => __( 'Allow comments on new posts', 'baltoro-secure-my-site' ),
			'default_ping_status'           => __( 'Allow pingbacks on new posts', 'baltoro-secure-my-site' ),
			'require_name_email'            => __( 'Comment authors must give name and email', 'baltoro-secure-my-site' ),
			'comment_registration'          => __( 'Must be logged in to comment', 'baltoro-secure-my-site' ),
			'close_comments_for_old_posts'  => __( 'Close comments on old posts', 'baltoro-secure-my-site' ),
			'comment_moderation'            => __( 'Comments must be approved', 'baltoro-secure-my-site' ),
			'comment_previously_approved'   => __( 'Comment authors must have an approved comment', 'baltoro-secure-my-site' ),
			'permalink_structure'           => __( 'Permalinks', 'baltoro-secure-my-site' ),
			'category_base'                 => __( 'Category base', 'baltoro-secure-my-site' ),
			'tag_base'                      => __( 'Tag base', 'baltoro-secure-my-site' ),
			'uploads_use_yearmonth_folders' => __( 'Uploads in month folders', 'baltoro-secure-my-site' ),
			'wp_page_for_privacy_policy'    => __( 'Privacy policy page', 'baltoro-secure-my-site' ),
			'site_icon'                     => __( 'Site icon', 'baltoro-secure-my-site' ),
			'comments_notify'               => __( 'Email when anyone posts a comment', 'baltoro-secure-my-site' ),
			'moderation_notify'             => __( 'Email when a comment is held', 'baltoro-secure-my-site' ),
			'comment_max_links'             => __( 'Links that hold a comment', 'baltoro-secure-my-site' ),
			'close_comments_days_old'       => __( 'Days until comments close', 'baltoro-secure-my-site' ),
			'default_pingback_flag'         => __( 'Notify linked blogs', 'baltoro-secure-my-site' ),
			'show_avatars'                  => __( 'Show avatars', 'baltoro-secure-my-site' ),
			'rss_use_excerpt'               => __( 'Feed shows excerpts', 'baltoro-secure-my-site' ),
			'default_email_category'        => __( 'Post by email: category', 'baltoro-secure-my-site' ),
			'mailserver_port'               => __( 'Post by email: port', 'baltoro-secure-my-site' ),
			'ping_sites'                    => __( 'Update services', 'baltoro-secure-my-site' ),
			'moderation_keys'               => __( 'Comment moderation words', 'baltoro-secure-my-site' ),
			'disallowed_keys'               => __( 'Disallowed comment words', 'baltoro-secure-my-site' ),
			'mailserver_url'                => __( 'Post by email: mail server', 'baltoro-secure-my-site' ),
			'mailserver_login'              => __( 'Post by email: login name', 'baltoro-secure-my-site' ),
			'mailserver_pass'               => __( 'Post by email: password', 'baltoro-secure-my-site' ),
			'upload_path'                   => __( 'Uploads folder', 'baltoro-secure-my-site' ),
			'upload_url_path'               => __( 'Uploads address', 'baltoro-secure-my-site' ),
		);
		return $names[ $option ] ?? $option;
	}

	/**
	 * The parts of a summary only content events have. Titles go in quotes, and
	 * lose their own: anyone who can write a post picks them, and one like
	 * 'Home · via WP-Cron' would pass for part of the summary.
	 *
	 * @param array<string,mixed> $row     Stored row.
	 * @param array<string,mixed> $context Stored context.
	 * @return string[]
	 */
	private static function content_detail( array $row, array $context ): array {
		$quote = static function ( $title ): string {
			return '"' . str_replace( '"', "'", (string) $title ) . '"';
		};
		$parts = array();
		$name  = '' !== (string) ( $context['name'] ?? '' ) ? $quote( $context['name'] ) : '';
		$id    = (string) ( $row['object_id'] ?? '' );
		if ( ctype_digit( $id ) ) {
			$name = trim( $name . ' (#' . $id . ')' );
		}
		if ( '' !== $name ) {
			$parts[] = $name;
		}
		if ( '' !== (string) ( $context['post_type'] ?? '' ) && 'attachment' !== $context['post_type'] ) {
			$type    = get_post_type_object( (string) $context['post_type'] );
			$parts[] = $type ? (string) $type->labels->singular_name : (string) $context['post_type'];
		}
		if ( '' !== (string) ( $context['taxonomy'] ?? '' ) ) {
			$taxonomy = get_taxonomy( (string) $context['taxonomy'] );
			$parts[]  = $taxonomy ? (string) $taxonomy->labels->singular_name : (string) $context['taxonomy'];
		}
		if ( '' !== (string) ( $context['file'] ?? '' ) ) {
			$parts[] = $quote( $context['file'] );
		}
		if ( '' !== (string) ( $context['on'] ?? '' ) ) {
			/* translators: %s: title of a post. */
			$parts[] = sprintf( __( 'on %s', 'baltoro-secure-my-site' ), $quote( $context['on'] ) );
		}
		if ( '' !== (string) ( $context['status'] ?? '' ) ) {
			/* translators: %s: status, such as draft or publish. */
			$parts[] = sprintf( __( 'Status: %s', 'baltoro-secure-my-site' ), (string) $context['status'] );
		}
		if ( isset( $context['old_name'] ) ) {
			/* translators: %s: old title. */
			$parts[] = sprintf( __( 'was called %s', 'baltoro-secure-my-site' ), $quote( $context['old_name'] ) );
		}
		if ( isset( $context['address_from'], $context['address_to'] ) ) {
			/* translators: 1: old address, 2: new address. */
			$parts[] = sprintf( __( 'address from %1$s to %2$s', 'baltoro-secure-my-site' ), $quote( $context['address_from'] ), $quote( $context['address_to'] ) );
		}
		if ( isset( $context['author_from'], $context['author_to'] ) ) {
			/* translators: 1: old author, 2: new author. */
			$parts[] = sprintf( __( 'author from %1$s to %2$s', 'baltoro-secure-my-site' ), self::person( (int) $context['author_from'] ), self::person( (int) $context['author_to'] ) );
		}
		if ( '' !== (string) ( $context['old_type'] ?? '' ) ) {
			$type = get_post_type_object( (string) $context['old_type'] );
			/* translators: %s: kind of content, such as Page. */
			$parts[] = sprintf( __( 'was a: %s', 'baltoro-secure-my-site' ), $type ? (string) $type->labels->singular_name : (string) $context['old_type'] );
		}
		$words = array(
			'text'        => __( 'text edited', 'baltoro-secure-my-site' ),
			'password'    => __( 'page password set, changed or removed', 'baltoro-secure-my-site' ),
			'parent'      => __( 'parent changed', 'baltoro-secure-my-site' ),
			'order'       => __( 'order changed', 'baltoro-secure-my-site' ),
			'comments'    => __( 'comments opened or closed', 'baltoro-secure-my-site' ),
			'date'        => __( 'date changed', 'baltoro-secure-my-site' ),
			'description' => __( 'description edited', 'baltoro-secure-my-site' ),
		);
		$parts = array_merge( $parts, array_values( array_intersect_key( $words, array_flip( explode( ', ', (string) ( $context['changed'] ?? '' ) ) ) ) ) );
		return $parts;
	}

	/**
	 * Someone's user name, or their account number once the account is gone.
	 *
	 * @param int $user_id Account.
	 */
	private static function person( int $user_id ): string {
		if ( 0 === $user_id ) {
			return __( 'nobody', 'baltoro-secure-my-site' );
		}
		$user = get_userdata( $user_id );
		return $user ? $user->user_login : '#' . $user_id;
	}

	/**
	 * A one-line summary of what the event was about, from its stored fields.
	 *
	 * @param array<string,mixed> $row Stored row (context decoded).
	 */
	public static function detail( array $row ): string {
		$context = (array) ( $row['context'] ?? array() );
		$parts   = array();
		if ( isset( $context['known_user'] ) && ! $context['known_user'] ) {
			$parts[] = __( 'No account with that name', 'baltoro-secure-my-site' );
		}
		if ( '' !== (string) ( $context['target'] ?? '' ) ) {
			/* translators: %s: user name. */
			$parts[] = sprintf( __( 'User: %s', 'baltoro-secure-my-site' ), (string) $context['target'] );
		}
		$content = in_array( strtok( (string) ( $row['event'] ?? '' ), '.' ), self::CONTENT, true );
		if ( $content ) {
			$parts = self::content_detail( $row, $context );
		} elseif ( '' !== (string) ( $context['name'] ?? '' ) ) {
			$parts[] = (string) $context['name'];
		} elseif ( in_array( (string) ( $row['object_type'] ?? '' ), array( 'plugin', 'theme', 'core', 'file' ), true ) && '' !== (string) ( $row['object_id'] ?? '' ) ) {
			$parts[] = (string) $row['object_id'];
		}
		if ( '' !== (string) ( $context['role'] ?? '' ) ) {
			/* translators: %s: role. */
			$parts[] = sprintf( __( 'New role: %s', 'baltoro-secure-my-site' ), (string) $context['role'] );
		}
		if ( '' !== (string) ( $context['removed_role'] ?? '' ) ) {
			/* translators: %s: role. */
			$parts[] = sprintf( __( 'Role: %s', 'baltoro-secure-my-site' ), (string) $context['removed_role'] );
		}
		if ( (int) ( $context['entries'] ?? 0 ) > 0 ) {
			/* translators: %d: number of log entries. */
			$parts[] = sprintf( _n( '%d entry', '%d entries', (int) $context['entries'], 'baltoro-secure-my-site' ), (int) $context['entries'] );
		}
		if ( '' !== (string) ( $context['decision'] ?? '' ) ) {
			$parts[] = (string) $context['decision'];
		}
		if ( '' !== (string) ( $context['setting'] ?? '' ) ) {
			$parts[] = self::setting( (string) $context['setting'] );
		}
		if ( isset( $context['from'], $context['to'] ) ) {
			/* translators: 1: old value, 2: new value. */
			$parts[] = sprintf( __( 'from "%1$s" to "%2$s"', 'baltoro-secure-my-site' ), (string) $context['from'], (string) $context['to'] );
		}
		if ( 'role' === ( $row['object_type'] ?? '' ) ) {
			/* translators: %s: role. */
			$parts[] = sprintf( __( 'Role: %s', 'baltoro-secure-my-site' ), (string) ( $row['object_id'] ?? '' ) );
		}
		if ( '' !== (string) ( $context['added'] ?? '' ) ) {
			/* translators: %s: list of capabilities. */
			$parts[] = sprintf( __( 'can now: %s', 'baltoro-secure-my-site' ), (string) $context['added'] );
		}
		if ( '' !== (string) ( $context['removed'] ?? '' ) ) {
			/* translators: %s: list of capabilities. */
			$parts[] = sprintf( __( 'can no longer: %s', 'baltoro-secure-my-site' ), (string) $context['removed'] );
		}
		if ( isset( $context['found'] ) ) {
			$found = (int) $context['found'];
			$rows  = (int) ( $context['rows'] ?? 0 );
			$minor = (int) ( $context['minor'] ?? 0 );
			if ( $found > 0 ) {
				/* translators: %d: number of files. */
				$parts[] = sprintf( _n( '%d suspicious file', '%d suspicious files', $found, 'baltoro-secure-my-site' ), $found );
			}
			if ( $rows > 0 ) {
				/* translators: %d: number of places. */
				$parts[] = sprintf( _n( '%d suspicious place in the database', '%d suspicious places in the database', $rows, 'baltoro-secure-my-site' ), $rows );
			}
			if ( $minor > 0 ) {
				/* translators: %d: number of findings that are less certain or that there was no room to list. */
				$parts[] = sprintf( _n( '%d other finding to review', '%d other findings to review', $minor, 'baltoro-secure-my-site' ), $minor );
			}
			if ( 0 === $found + $rows + $minor ) {
				$parts[] = __( 'Nothing found', 'baltoro-secure-my-site' );
			}
			if ( (int) ( $context['gaps'] ?? 0 ) > 0 ) {
				$parts[] = __( 'Not everything could be checked', 'baltoro-secure-my-site' );
			}
		}
		if ( (int) ( $context['more'] ?? 0 ) > 0 ) {
			/* translators: %d: number of changes. */
			$parts[] = sprintf( _n( '%d more in the same go', '%d more in the same go', (int) $context['more'], 'baltoro-secure-my-site' ), (int) $context['more'] );
		}
		if ( '' !== (string) ( $context['weakened'] ?? '' ) ) {
			/* translators: %s: list of settings. */
			$parts[] = sprintf( __( 'Protection weakened: %s', 'baltoro-secure-my-site' ), (string) $context['weakened'] );
		}
		if ( '' !== (string) ( $context['keys'] ?? '' ) ) {
			$parts[] = (string) $context['keys'];
		}
		if ( '' !== (string) ( $context['reason'] ?? '' ) ) {
			$parts[] = (string) $context['reason'];
		}
		if ( '' !== (string) ( $context['browser'] ?? '' ) ) {
			$parts[] = (string) $context['browser'];
		}
		if ( '' !== (string) ( $context['method'] ?? '' ) ) {
			$parts[] = (string) $context['method'];
		}
		if ( ! empty( $context['via'] ) ) {
			/* translators: %s: cron or cli. */
			$parts[] = sprintf( __( 'via %s', 'baltoro-secure-my-site' ), 'cli' === $context['via'] ? 'WP-CLI' : 'WP-Cron' );
		}
		return implode( ' · ', $parts );
	}
}
