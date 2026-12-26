<?php
/**
 * The few places the free plugin mentions Pro: one dismissible line in the
 * dashboard widget and an information page under the Security menu.
 *
 * WordPress.org guideline 11: upgrade prompts stay small, rare and dismissible.
 * Nothing here locks or limits a free feature, nothing is sent anywhere, and
 * both go away once the Pro add-on is active (Pro shows its own licence state).
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Module;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Pro widget line and Pro page for sites without the Pro add-on.
 */
final class ProPromo implements Module {

	/**
	 * Menu slug. The same slug the Pro add-on uses, so bookmarks keep working after an upgrade.
	 */
	const SLUG = 'swph-pro';

	/**
	 * Network-wide option holding the time the plugin was first seen.
	 */
	const INSTALLED = 'swph_installed_at';

	/**
	 * User meta set when the user dismisses the widget line.
	 */
	const DISMISSED = 'swph_pro_note_dismissed';

	/**
	 * Days after install before the widget line can show.
	 */
	const QUIET_DAYS = 14;

	/**
	 * Where every Pro link goes.
	 */
	const URL = 'https://baltorotech.com/plugins/baltoro-secure-my-site-pro/';

	/**
	 * Register hooks.
	 */
	public function register(): void {
		if ( self::pro_active() ) {
			return;
		}
		add_action( Settings::is_network() ? 'network_admin_menu' : 'admin_menu', array( $this, 'menu' ), 100 );
		add_action( 'swph_dashboard_widget_footer', array( $this, 'widget_note' ) );
		add_action( 'admin_post_swph_pro_dismiss', array( $this, 'handle_dismiss' ) );
	}

	/**
	 * Whether the Pro add-on is loaded.
	 */
	public static function pro_active(): bool {
		return defined( 'BSMSP_VERSION' );
	}

	/**
	 * Link to the Pro page on baltorotech.com, tagged with where it was clicked.
	 *
	 * Only the link carries the tag; the site itself sends nothing.
	 *
	 * @param string $where Touchpoint name, such as 'widget' or 'page'.
	 */
	public static function link( string $where ): string {
		return add_query_arg(
			array(
				'utm_source'  => 'plugin',
				'utm_medium'  => 'free',
				'utm_content' => sanitize_key( $where ),
			),
			self::URL
		);
	}

	/**
	 * Time the plugin was first seen on this site or network. Set on first call.
	 */
	public static function installed_at(): int {
		$time = (int) get_site_option( self::INSTALLED, 0 );
		if ( $time <= 0 ) {
			$time = time();
			add_site_option( self::INSTALLED, $time );
		}
		return $time;
	}

	/**
	 * Whether the widget line may show to this user now.
	 *
	 * @param int $installed Install time.
	 * @param int $now       Current time.
	 * @param int $user_id   User ID.
	 */
	public static function note_due( int $installed, int $now, int $user_id ): bool {
		if ( $now - $installed < self::QUIET_DAYS * DAY_IN_SECONDS ) {
			return false;
		}
		return ! get_user_meta( $user_id, self::DISMISSED, true );
	}

	/**
	 * Add the Pro page as the last item of the Security menu.
	 */
	public function menu(): void {
		add_submenu_page(
			Page::SLUG,
			__( 'Baltoro Secure My Site Pro', 'baltoro-secure-my-site' ),
			__( 'Pro', 'baltoro-secure-my-site' ),
			Page::capability(),
			self::SLUG,
			array( $this, 'render' )
		);
	}

	/**
	 * One line at the bottom of the dashboard widget.
	 */
	public function widget_note(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			return;
		}
		if ( ! self::note_due( self::installed_at(), time(), get_current_user_id() ) ) {
			return;
		}
		$dismiss = wp_nonce_url( admin_url( 'admin-post.php?action=swph_pro_dismiss' ), 'swph_pro_dismiss' );

		echo '<p class="swph-widget__pro" data-testid="swph-pro-note">';
		echo '<span>' . esc_html__( 'Want alerts in Slack and a full year of activity history?', 'baltoro-secure-my-site' ) . ' ';
		printf( '<a href="%1$s">%2$s</a></span>', esc_url( Page::url( self::SLUG ) ), esc_html__( 'See Pro', 'baltoro-secure-my-site' ) );
		printf(
			'<a class="swph-widget__dismiss" href="%1$s" data-testid="swph-pro-dismiss"><span aria-hidden="true">%2$s</span><span class="screen-reader-text">%3$s</span></a>',
			esc_url( $dismiss ),
			esc_html__( 'Hide', 'baltoro-secure-my-site' ),
			esc_html__( 'Hide this Pro note for good', 'baltoro-secure-my-site' )
		);
		echo '</p>';
	}

	/**
	 * Hide the widget line for this user, for good.
	 */
	public function handle_dismiss(): void {
		Page::guard();
		check_admin_referer( 'swph_pro_dismiss' );
		update_user_meta( get_current_user_id(), self::DISMISSED, time() );
		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url() );
		exit;
	}

	/**
	 * What Pro adds, as outcomes. Must list only what the released Pro zip does.
	 *
	 * @return array<int,array{title:string,text:string}>
	 */
	public static function features(): array {
		return array(
			array(
				'title' => __( 'Hear about trouble where you already are', 'baltoro-secure-my-site' ),
				'text'  => __( 'Alerts in Slack or any webhook for the events you choose, such as a new admin, a lockout or a plugin install.', 'baltoro-secure-my-site' ),
			),
			array(
				'title' => __( 'A stolen password is not enough', 'baltoro-secure-my-site' ),
				'text'  => __( 'Sudo mode asks for your password and 2FA code again before risky changes such as new plugins or new admins. Trusted devices can skip the login code for 30 days.', 'baltoro-secure-my-site' ),
			),
			array(
				'title' => __( 'See who changed what, for a full year', 'baltoro-secure-my-site' ),
				'text'  => __( 'The activity log keeps 12 months instead of 30 days, ready to export as a CSV for your records or a client.', 'baltoro-secure-my-site' ),
			),
			array(
				'title' => __( 'Upload SVG images safely', 'baltoro-secure-my-site' ),
				'text'  => __( 'SVG files are cleaned of scripts and outside links before they reach the media library.', 'baltoro-secure-my-site' ),
			),
		);
	}

	/**
	 * Render the Pro page.
	 */
	public function render(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			return;
		}
		echo '<div class="wrap swph swph-pro" data-testid="swph-pro-page">';
		echo '<h1>' . esc_html__( 'Baltoro Secure My Site Pro', 'baltoro-secure-my-site' ) . '</h1>';
		echo '<p class="swph-pro__lead">' . esc_html__( 'The free plugin locks the doors. Pro watches them for you, so you hear about trouble early and can prove what happened.', 'baltoro-secure-my-site' ) . '</p>';

		echo '<ul class="swph-pro__list">';
		foreach ( self::features() as $feature ) {
			printf( '<li><strong>%1$s</strong><span>%2$s</span></li>', esc_html( $feature['title'] ), esc_html( $feature['text'] ) );
		}
		echo '</ul>';

		echo '<div class="swph-pro__buy">';
		echo '<p class="swph-pro__price">' . esc_html__( 'From $48 a year, or $5.99 a month, for one site. Try it free for 14 days, no card needed. Yearly plans come with a full refund within 60 days.', 'baltoro-secure-my-site' ) . '</p>';
		printf(
			'<p><a class="button button-primary" href="%1$s" target="_blank" rel="noopener" data-testid="swph-pro-cta">%2$s<span class="screen-reader-text"> %3$s</span></a></p>',
			esc_url( self::link( 'page' ) ),
			esc_html__( 'See plans and start a trial', 'baltoro-secure-my-site' ),
			esc_html__( '(opens baltorotech.com in a new tab)', 'baltoro-secure-my-site' )
		);
		echo '</div>';

		echo '<p class="swph-pro__note">' . esc_html(
			sprintf(
				/* translators: %d: number of protections in the free plugin. */
				__( 'All %d protections in the free plugin stay free, with no limits or time-outs. Pro is a separate add-on you install next to it.', 'baltoro-secure-my-site' ),
				Brand::PROTECTIONS
			)
		) . '</p>';
		echo '</div>';
	}
}
