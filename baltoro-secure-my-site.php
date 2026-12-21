<?php
/**
 * Plugin Name:       Baltoro Secure My Site – Security Hardening, 2FA & Login Protection
 * Plugin URI:        https://baltorotech.com/plugins/baltoro-secure-my-site/
 * Description:       Hardens your site against common attacks, and makes every new admin or role upgrade wait for your 2FA-confirmed approval.
 * Version:           1.2.0
 * Requires at least: 6.5
 * Requires PHP:      7.4
 * Author:            BaltoroTech
 * Author URI:        https://baltorotech.com
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       baltoro-secure-my-site
 *
 * @package SWPH
 */

defined( 'ABSPATH' ) || exit;

define( 'SWPH_VERSION', '1.2.0' );
define( 'SWPH_FILE', __FILE__ );
define( 'SWPH_DIR', plugin_dir_path( __FILE__ ) );
define( 'SWPH_URL', plugin_dir_url( __FILE__ ) );
define( 'SWPH_MIN_PHP', '7.4' );
define( 'SWPH_MIN_WP', '6.5' );

if ( version_compare( PHP_VERSION, SWPH_MIN_PHP, '<' ) || version_compare( get_bloginfo( 'version' ), SWPH_MIN_WP, '<' ) ) {
	add_action(
		'admin_notices',
		static function () {
			printf(
				'<div class="notice notice-error"><p>%s</p></div>',
				esc_html(
					sprintf(
						/* translators: 1: minimum PHP version, 2: minimum WordPress version. */
						__( 'Baltoro Secure My Site needs PHP %1$s and WordPress %2$s or later. It has not been loaded.', 'baltoro-secure-my-site' ),
						SWPH_MIN_PHP,
						SWPH_MIN_WP
					)
				)
			);
		}
	);
	return;
}

require_once SWPH_DIR . 'src/Autoloader.php';
\SWPH\Autoloader::register();

register_activation_hook( __FILE__, array( '\SWPH\Activator', 'activate' ) );
register_deactivation_hook( __FILE__, array( '\SWPH\Activator', 'deactivate' ) );

add_action( 'plugins_loaded', array( '\SWPH\Plugin', 'boot' ) );

// The firewall checks the request now, while WordPress is still loading
// plugins, before most of them run.
\SWPH\Firewall\Firewall::run();
