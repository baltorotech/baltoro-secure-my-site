<?php
/**
 * "Check for updates" in the plugin's row on the Plugins screen.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Module;

defined( 'ABSPATH' ) || exit;

/**
 * WordPress looks for plugin updates about twice a day. This link makes it look
 * now, with its own update check, and says what it found. This plugin adds no
 * update source of its own: its new versions come from WordPress.org only.
 *
 * A newer version is installed by WordPress's own updater, the way the Updates
 * screen does it: the plugin stays active throughout. (Without JavaScript, the
 * row's "update now" link switches a plugin off and relies on the next page to
 * switch it back on, which a security plugin shouldn't.)
 */
final class UpdateCheck implements Module {

	/**
	 * Action and nonce name.
	 */
	const ACTION = 'swph_check_updates';

	/**
	 * Query argument that carries the outcome back to the Plugins screen.
	 */
	const RESULT = 'swph_update_check';

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_filter( 'plugin_row_meta', array( __CLASS__, 'row_meta' ), 10, 2 );
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'handle' ) );
		add_action( 'admin_notices', array( __CLASS__, 'render' ) );
		add_action( 'network_admin_notices', array( __CLASS__, 'render' ) );
		add_filter( 'removable_query_args', array( __CLASS__, 'removable' ) );
	}

	/**
	 * Whether this user can install plugin updates here. WordPress says no when
	 * DISALLOW_FILE_MODS is set, and on a network to all but super admins.
	 */
	public static function allowed(): bool {
		return current_user_can( 'update_plugins' );
	}

	/**
	 * Add the link after "View details".
	 *
	 * @param mixed $meta Links in the row.
	 * @param mixed $file Plugin basename.
	 * @return mixed
	 */
	public static function row_meta( $meta, $file ) {
		if ( ! is_array( $meta ) || plugin_basename( SWPH_FILE ) !== $file || ! self::allowed() ) {
			return $meta;
		}
		$url    = wp_nonce_url( add_query_arg( 'action', self::ACTION, admin_url( 'admin-post.php' ) ), self::ACTION );
		$meta[] = sprintf(
			'<a href="%1$s" data-testid="swph-check-updates" aria-label="%2$s">%3$s</a>',
			esc_url( $url ),
			/* translators: %s: plugin name. */
			esc_attr( sprintf( __( 'Check for updates to %s', 'baltoro-secure-my-site' ), Brand::NAME ) ),
			esc_html__( 'Check for updates', 'baltoro-secure-my-site' )
		);
		return $meta;
	}

	/**
	 * Run the check, then go back to the Plugins screen.
	 */
	public static function handle(): void {
		check_admin_referer( self::ACTION );
		if ( ! self::allowed() ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'baltoro-secure-my-site' ), 403 );
		}
		$result = self::check() ? 'done' : 'failed';
		wp_safe_redirect( add_query_arg( self::RESULT, $result, self::back( (string) wp_get_referer() ) ) );
		exit;
	}

	/**
	 * Ask WordPress.org for updates now, past WordPress's own wait between checks.
	 *
	 * @return bool Whether WordPress.org answered. If not, what WordPress knew
	 *              about updates before is put back.
	 */
	public static function check(): bool {
		if ( ! function_exists( 'wp_clean_plugins_cache' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$before = get_site_transient( 'update_plugins' );
		wp_clean_plugins_cache( true );
		wp_update_plugins();

		// WordPress.org lists every plugin it knows, up to date or not, so an
		// answer always names this one. Add-ons with their own updater only
		// add themselves.
		$answered = 'unknown' !== self::status()['state'];
		if ( ! $answered && is_object( $before ) ) {
			set_site_transient( 'update_plugins', $before );
		}
		return $answered;
	}

	/**
	 * The Plugins screen to go back to: the one the link was on, with its filter,
	 * search and page, but without messages from earlier actions.
	 *
	 * @param string $referer Where the click came from.
	 */
	public static function back( string $referer ): string {
		if ( 'plugins.php' !== basename( (string) wp_parse_url( $referer, PHP_URL_PATH ) ) ) {
			return is_multisite() ? network_admin_url( 'plugins.php' ) : admin_url( 'plugins.php' );
		}
		return remove_query_arg( wp_removable_query_args(), $referer );
	}

	/**
	 * What WordPress knows about this plugin's latest version.
	 *
	 * @return array{state:string,version:string,slug:string,installable:bool} State is "new", "current" or "unknown".
	 */
	public static function status(): array {
		$file    = plugin_basename( SWPH_FILE );
		$updates = get_site_transient( 'update_plugins' );
		$out     = array(
			'state'       => 'unknown',
			'version'     => '',
			'slug'        => '',
			'installable' => false,
		);
		if ( ! is_object( $updates ) ) {
			return $out;
		}
		$new = isset( $updates->response[ $file ] ) ? (object) $updates->response[ $file ] : null;
		if ( $new && version_compare( (string) ( $new->new_version ?? '' ), SWPH_VERSION, '>' ) ) {
			$out['state']   = 'new';
			$out['version'] = (string) $new->new_version;
			$out['slug']    = (string) ( $new->slug ?? '' );
			// The same conditions as WordPress's own "update now" link.
			$out['installable'] = ! empty( $new->package ) && is_php_version_compatible( (string) ( $new->requires_php ?? '' ) );
		} elseif ( $new || isset( $updates->no_update[ $file ] ) ) {
			$out['state'] = 'current';
		}
		return $out;
	}

	/**
	 * Say what the check found.
	 */
	public static function render(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only picks which fixed message to show.
		$result = isset( $_GET[ self::RESULT ] ) ? sanitize_key( wp_unslash( $_GET[ self::RESULT ] ) ) : '';
		$screen = get_current_screen();
		if ( '' === $result || ! $screen || ! in_array( $screen->id, array( 'plugins', 'plugins-network' ), true ) || ! self::allowed() ) {
			return;
		}
		$status = self::status();
		if ( 'done' !== $result || 'unknown' === $status['state'] ) {
			self::notice( 'error', __( 'WordPress could not check for updates to Baltoro Secure My Site. WordPress.org may be unreachable from your site, or update checks may be switched off. Try again in a few minutes.', 'baltoro-secure-my-site' ) );
			return;
		}
		if ( 'current' === $status['state'] ) {
			/* translators: %s: version number. */
			self::notice( 'success', sprintf( __( 'You have the latest version of Baltoro Secure My Site (%s).', 'baltoro-secure-my-site' ), SWPH_VERSION ) );
			return;
		}

		$links = array();
		if ( $status['installable'] ) {
			$url     = wp_nonce_url( add_query_arg( 'plugins', rawurlencode( plugin_basename( SWPH_FILE ) ), network_admin_url( 'update-core.php?action=do-plugin-upgrade' ) ), 'upgrade-core' );
			$links[] = '<a class="button button-primary" data-testid="swph-update-now" href="' . esc_url( $url ) . '">' . esc_html__( 'Update now', 'baltoro-secure-my-site' ) . '</a>';
		}
		if ( '' !== $status['slug'] ) {
			$details = network_admin_url( 'plugin-install.php?tab=plugin-information&section=changelog&TB_iframe=true&width=600&height=800&plugin=' . rawurlencode( $status['slug'] ) );
			$links[] = '<a class="thickbox open-plugin-details-modal" href="' . esc_url( $details ) . '">' . esc_html__( 'See what changed', 'baltoro-secure-my-site' ) . '</a>';
		}
		/* translators: 1: new version number, 2: installed version number. */
		$text = sprintf( __( 'Baltoro Secure My Site %1$s is available. You have %2$s.', 'baltoro-secure-my-site' ), $status['version'], SWPH_VERSION );
		if ( ! $status['installable'] ) {
			$text .= ' ' . __( 'WordPress can\'t install it on this site by itself, usually because it needs a newer PHP version.', 'baltoro-secure-my-site' );
		}
		self::notice( 'warning', $text, $links );
	}

	/**
	 * Print one notice.
	 *
	 * @param string   $type  success, warning or error.
	 * @param string   $text  Message, not escaped.
	 * @param string[] $links Escaped links.
	 */
	private static function notice( string $type, string $text, array $links = array() ): void {
		echo '<div class="notice notice-' . esc_attr( $type ) . ' is-dismissible" data-testid="swph-update-result"><p>' . esc_html( $text ) . '</p>';
		if ( $links ) {
			echo '<p style="display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px">' . implode( '', $links ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Links are escaped above.
		}
		echo '</div>';
	}

	/**
	 * Let WordPress drop the outcome from the address bar, so a reload or a
	 * bookmark doesn't repeat the message.
	 *
	 * @param mixed $args Arguments WordPress removes.
	 * @return mixed
	 */
	public static function removable( $args ) {
		if ( is_array( $args ) ) {
			$args[] = self::RESULT;
		}
		return $args;
	}
}
