<?php
/**
 * The site's Connect account: the key BaltoroTech gave it and who opted in.
 *
 * @package SWPH
 */

namespace SWPH\Connect;

use SWPH\Playground;

defined( 'ABSPATH' ) || exit;

/**
 * One network option, not autoloaded, holds the account. Nothing in it is
 * ever shown, logged or put in the support report except the name, email and
 * verification state shown to the admin who opted in.
 *
 * The one gate is is_connected(): no request goes to any BaltoroTech host
 * unless it says yes.
 */
final class Account {

	/**
	 * Network option.
	 */
	const OPTION = 'swph_connect';

	/**
	 * Every key the option may hold, with its empty value.
	 */
	const FIELDS = array(
		'site_id'      => '',
		'secret'       => '',
		'name'         => '',
		'email'        => '',
		'verified'     => false,
		'channel'      => '',
		'ses_verified' => false,
		'connected_at' => 0,
		'consent'      => '',
		'extensions'   => true,
		'last_beat'    => 0,
		'state'        => '',
		// Name and email as last sent, so the heartbeat sends them only when they change.
		'sent_name'    => '',
		'sent_email'   => '',
		// Set while the plugin is deactivated, so activation can say "reactivated".
		'deactivated'  => false,
		// The pending email check: see EmailCheck.
		'code'         => array(),
	);

	/**
	 * Whether Connect is switched off with SWPH_DISABLE_CONNECT, or can't
	 * work here (the Playground demo runs in a browser and must send nothing).
	 */
	public static function disabled(): bool {
		return ( defined( 'SWPH_DISABLE_CONNECT' ) && SWPH_DISABLE_CONNECT ) || Playground::is();
	}

	/**
	 * Whether the site may talk to BaltoroTech: the admin allowed it, the key
	 * is well formed, and the server hasn't asked for a reconnect.
	 */
	public static function is_connected(): bool {
		if ( self::disabled() ) {
			return false;
		}
		$account = self::get();
		return self::valid_site_id( (string) $account['site_id'] )
			&& self::valid_secret( (string) $account['secret'] )
			&& 'reconnect' !== $account['state'];
	}

	/**
	 * Whether a site ID looks like one the Worker makes: 22 letters and digits.
	 *
	 * @param string $site_id Site ID.
	 */
	public static function valid_site_id( string $site_id ): bool {
		return 1 === preg_match( '/^[A-Za-z0-9]{22}$/', $site_id );
	}

	/**
	 * Whether a secret is base64 of exactly 32 bytes.
	 *
	 * @param string $secret Base64 text.
	 */
	public static function valid_secret( string $secret ): bool {
		$bytes = base64_decode( $secret, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- The key arrives base64 encoded.
		return false !== $bytes && 32 === strlen( $bytes );
	}

	/**
	 * The stored account, with every field present.
	 *
	 * @return array<string,mixed>
	 */
	public static function get(): array {
		$stored = get_site_option( self::OPTION, array() );
		$stored = is_array( $stored ) ? $stored : array();
		return array_merge( self::FIELDS, array_intersect_key( $stored, self::FIELDS ) );
	}

	/**
	 * Change some fields. A new email address has to be checked again.
	 *
	 * @param array<string,mixed> $changes Field to value. Unknown keys are ignored.
	 */
	public static function save( array $changes ): void {
		$account = self::get();
		$changes = array_intersect_key( $changes, self::FIELDS );
		if ( isset( $changes['email'] ) && strtolower( (string) $changes['email'] ) !== strtolower( (string) $account['email'] ) ) {
			$changes += array(
				'verified'     => false,
				'ses_verified' => false,
				'channel'      => '',
				'code'         => array(),
			);
		}
		self::put( array_merge( $account, $changes ) );
	}

	/**
	 * Forget the account here. Settings and protections are not touched.
	 */
	public static function forget(): void {
		delete_site_option( self::OPTION );
	}

	/**
	 * Where alerts go: '' (nowhere yet), 'site' (this site's own mail) or 'ses' (BaltoroTech's mail service).
	 */
	public static function channel(): string {
		$channel = (string) self::get()['channel'];
		return in_array( $channel, array( 'site', 'ses' ), true ) ? $channel : '';
	}

	/**
	 * Set where alerts go.
	 *
	 * @param string $channel 'site', 'ses' or ''.
	 */
	public static function set_channel( string $channel ): void {
		self::save( array( 'channel' => in_array( $channel, array( 'site', 'ses' ), true ) ? $channel : '' ) );
	}

	/**
	 * The email address that opted in.
	 */
	public static function email(): string {
		return (string) self::get()['email'];
	}

	/**
	 * The name that opted in.
	 */
	public static function name(): string {
		return (string) self::get()['name'];
	}

	/**
	 * Whether the email address was confirmed with a code.
	 */
	public static function verified(): bool {
		return (bool) self::get()['verified'];
	}

	/**
	 * Whether the email address was confirmed through BaltoroTech's mail service.
	 */
	public static function ses_verified(): bool {
		return (bool) self::get()['ses_verified'];
	}

	/**
	 * Save without autoload. A network option on multisite, so a network
	 * connects once.
	 *
	 * @param array<string,mixed> $value Account.
	 */
	private static function put( array $value ): void {
		if ( is_multisite() ) {
			update_site_option( self::OPTION, $value );
			return;
		}
		if ( false === get_option( self::OPTION ) ) {
			add_option( self::OPTION, $value, '', false );
			return;
		}
		update_option( self::OPTION, $value, false );
	}
}
