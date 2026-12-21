<?php
/**
 * The "Email & push alerts" page.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Module;
use SWPH\Push\Push;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Free alerts page under Security. Other features add their sections with
 * the swph_notifications_sections action; browser alerts come last.
 */
final class NotificationsPage implements Module {

	/**
	 * Menu slug.
	 */
	const SLUG = 'swph-notifications';

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_action( Settings::is_network() ? 'network_admin_menu' : 'admin_menu', array( $this, 'menu' ), 20 );
	}

	/**
	 * Add the page under Security.
	 */
	public function menu(): void {
		add_submenu_page(
			Page::SLUG,
			__( 'Email & push alerts', 'baltoro-secure-my-site' ),
			__( 'Email & push alerts', 'baltoro-secure-my-site' ),
			Page::capability(),
			self::SLUG,
			array( $this, 'render' ),
			25
		);
	}

	/**
	 * Render the page.
	 */
	public function render(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			return;
		}
		echo '<div class="wrap swph"><h1>' . esc_html__( 'Email & push alerts', 'baltoro-secure-my-site' ) . '</h1>';
		Page::render_flash();

		/**
		 * Fires at the top of the alerts page, for sections such as email alerts.
		 */
		do_action( 'swph_notifications_sections' );

		Push::render_section();
		echo '</div>';
	}
}
