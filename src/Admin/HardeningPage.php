<?php
/**
 * Baltoro Security > Hardening: every hardening switch on one screen.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Hardening\Accounts;
use SWPH\Hardening\Config;
use SWPH\Hardening\Exposure;
use SWPH\Hardening\Htaccess;
use SWPH\Hardening\LoginUrl;
use SWPH\Login\LeakedPasswords;
use SWPH\Scan\CoreFiles;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * One form, saved by one handler. Switches that only filter WordPress are saved
 * straight away. The .htaccess rules and the debug switch change files, so they
 * are saved only if the write succeeded, and the file stays the record of what is on.
 */
final class HardeningPage {

	/**
	 * Simple on/off switches that are only settings.
	 */
	const TOGGLES = array( 'hide_rest_users', 'rest_login_only', 'block_author_scans', 'disable_pingbacks', 'disable_file_editor', 'force_ssl_admin', 'header_nosniff', 'header_referrer', 'header_frames', 'header_powered_by', 'header_hsts', 'header_hsts_subdomains', 'core_scan_daily', 'leaked_passwords' );

	/**
	 * Register form handlers.
	 */
	public function register(): void {
		add_action( 'admin_post_swph_hardening', array( $this, 'save' ) );
		add_action( 'admin_post_swph_core_scan', array( $this, 'core_scan' ) );
	}

	/**
	 * A checkbox row.
	 *
	 * @param string $key   Setting key.
	 * @param string $label Label.
	 * @param string $help  Description.
	 * @param bool   $ok    Whether it can be used here.
	 * @param string $topic Help page for this setting on baltorotech.com. Optional.
	 */
	private function toggle( string $key, string $label, string $help = '', bool $ok = true, string $topic = '' ): void {
		printf(
			'<label><input type="checkbox" name="swph[%1$s]" value="1" %2$s %3$s /> %4$s</label>%5$s',
			esc_attr( $key ),
			checked( (bool) Settings::get( $key, false ), true, false ),
			disabled( $ok, false, false ),
			esc_html( $label ),
			'' === $topic ? '' : ' ' . Help::icon( $topic, $label, '', 'hardening' ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		);
		if ( '' !== $help ) {
			echo '<p class="description">' . esc_html( $help ) . '</p>';
		}
		echo '<br />';
	}

	/**
	 * Open a settings row.
	 *
	 * @param string $title Row heading.
	 * @param string $id    Optional anchor.
	 * @param string $topic Help page for this row on baltorotech.com. Optional.
	 */
	private function row( string $title, string $id = '', string $topic = '' ): void {
		$help = '' === $topic ? '' : ' ' . Help::icon( $topic, $title, '', 'hardening' );
		echo '<tr' . ( '' === $id ? '' : ' id="' . esc_attr( $id ) . '"' ) . '><th scope="row">' . esc_html( $title ) . $help . '</th><td><fieldset><legend class="screen-reader-text">' . esc_html( $title ) . '</legend>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $help is escaped in Help::icon().
	}

	/**
	 * Close a settings row.
	 */
	private function end_row(): void {
		echo '</fieldset></td></tr>';
	}

	/**
	 * Render the page.
	 */
	public function render(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			return;
		}
		$https  = Config::https_ready();
		$server = Htaccess::available() ? __( 'Server rules (.htaccess)', 'baltoro-secure-my-site' ) : __( 'Server rules', 'baltoro-secure-my-site' );
		echo '<div class="wrap swph"><h1>' . esc_html__( 'Hardening', 'baltoro-secure-my-site' ) . '</h1>';
		Page::render_flash();
		printf(
			'<p class="swph-lede">%s <a href="%s">%s</a></p>',
			esc_html__( 'Every hardening switch, on one page. The dashboard shows which ones change your score.', 'baltoro-secure-my-site' ),
			esc_url( Page::url( Page::SLUG ) ),
			esc_html__( 'Back to the security score', 'baltoro-secure-my-site' )
		);
		$sections = array(
			'swph-xmlrpc'    => __( 'XML-RPC', 'baltoro-secure-my-site' ),
			'swph-usernames' => __( 'Usernames', 'baltoro-secure-my-site' ),
			'swph-wp'        => __( 'WordPress settings', 'baltoro-secure-my-site' ),
			'swph-htaccess'  => $server,
			'swph-headers'   => __( 'Security headers', 'baltoro-secure-my-site' ),
			'swph-accounts'  => __( 'Accounts', 'baltoro-secure-my-site' ),
			'swph-login-url' => __( 'Custom login address', 'baltoro-secure-my-site' ),
			'swph-core'      => __( 'Core file check', 'baltoro-secure-my-site' ),
		);
		echo '<nav aria-label="' . esc_attr__( 'Hardening sections', 'baltoro-secure-my-site' ) . '"><ul class="swph-jump">';
		foreach ( $sections as $anchor => $label ) {
			echo '<li><a href="#' . esc_attr( $anchor ) . '">' . esc_html( $label ) . '</a></li>';
		}
		echo '</ul></nav>';
		if ( ! Settings::module_enabled( 'hardening' ) ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Hardening is switched off by SWPH_DISABLE_HARDENING in wp-config.php, so these settings have no effect.', 'baltoro-secure-my-site' ) . '</p></div>';
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-testid="swph-hardening-form">';
		echo '<input type="hidden" name="action" value="swph_hardening" />';
		wp_nonce_field( 'swph_hardening' );
		echo '<table class="form-table" role="presentation">';

		$this->row( __( 'XML-RPC', 'baltoro-secure-my-site' ), 'swph-xmlrpc', 'disable-xml-rpc' );
		$choices = array(
			'on'      => __( 'On (WordPress default)', 'baltoro-secure-my-site' ),
			'limited' => __( 'Limited: block multicall, method lists and pingbacks. Jetpack and the WordPress app keep working.', 'baltoro-secure-my-site' ),
			'off'     => __( 'Off: refuse every XML-RPC request. Only if no app or service needs it.', 'baltoro-secure-my-site' ),
		);
		foreach ( $choices as $value => $label ) {
			printf( '<label><input type="radio" name="swph[xmlrpc_mode]" value="%1$s" %2$s /> %3$s</label><br />', esc_attr( $value ), checked( Exposure::xmlrpc_mode(), $value, false ), esc_html( $label ) );
		}
		$this->end_row();

		$this->row( __( 'Usernames', 'baltoro-secure-my-site' ), 'swph-usernames', 'hide-wordpress-usernames' );
		$this->toggle( 'hide_rest_users', __( 'Hide the REST API user list from visitors', 'baltoro-secure-my-site' ) );
		$this->toggle( 'block_author_scans', __( 'Block ?author= scans, author sitemaps and author names in embeds', 'baltoro-secure-my-site' ) );
		$this->toggle( 'rest_login_only', __( 'Close the whole REST API to visitors who are not logged in', 'baltoro-secure-my-site' ), __( 'Stricter. Some themes and plugins need the REST API for visitors; contact forms, WooCommerce checkout, payment confirmations from PayPal and WooPayments, Jetpack and embeds stay open.', 'baltoro-secure-my-site' ) );
		$this->end_row();

		$this->row( __( 'Pingbacks', 'baltoro-secure-my-site' ), '', 'disable-pingbacks' );
		$this->toggle( 'disable_pingbacks', __( 'Turn off pingbacks and trackbacks', 'baltoro-secure-my-site' ) );
		$this->end_row();

		$this->row( __( 'WordPress settings', 'baltoro-secure-my-site' ), 'swph-wp' );
		$this->toggle( 'disable_file_editor', __( 'Turn off the theme and plugin file editor', 'baltoro-secure-my-site' ), '', true, 'disable-file-editor' );
		$this->toggle( 'force_ssl_admin', __( 'Use HTTPS for logins and the admin area', 'baltoro-secure-my-site' ), $https ? '' : __( 'Your site addresses don\'t start with https:// yet, so this is not available.', 'baltoro-secure-my-site' ), $https, 'force-https-admin' );
		$debug_on = Config::debug_block_present();
		printf( '<label><input type="checkbox" name="swph[hide_errors]" value="1" %s /> %s</label> %s', checked( $debug_on, true, false ), esc_html__( 'Hide PHP errors from visitors (adds WP_DEBUG_DISPLAY false to wp-config.php)', 'baltoro-secure-my-site' ), Help::icon( 'hide-php-errors', __( 'Hide PHP errors from visitors', 'baltoro-secure-my-site' ), '', 'hardening' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		echo '<p class="description">' . esc_html( Config::errors_shown() ? __( 'Errors can show on your pages right now.', 'baltoro-secure-my-site' ) : __( 'Errors are not shown on your pages right now.', 'baltoro-secure-my-site' ) ) . '</p>';
		$this->end_row();

		$this->row( $server, 'swph-htaccess', 'htaccess-security-rules' );
		if ( Htaccess::available() ) {
			$active = Htaccess::active();
			foreach ( Htaccess::labels() as $rule => $label ) {
				printf( '<label><input type="checkbox" name="swph[htaccess][]" value="%1$s" %2$s /> %3$s</label><br />', esc_attr( $rule ), checked( in_array( $rule, $active, true ), true, false ), esc_html( $label ) );
			}
			echo '<p class="description">' . esc_html__( 'Saved in a marked block at the top of .htaccess. The site is checked after each change and the file is put back if it stops loading.', 'baltoro-secure-my-site' ) . '</p>';
			if ( Htaccess::litespeed() ) {
				echo '<p class="description">' . esc_html( Htaccess::restart_note() ) . '</p>';
			}
		} else {
			echo '<p id="swph-nginx-help">' . esc_html__( 'This server does not use .htaccess files. If it runs nginx, your host can add rules like these:', 'baltoro-secure-my-site' ) . '</p>';
			echo '<textarea class="large-text code" rows="7" readonly aria-labelledby="swph-nginx-help">' . esc_textarea( Htaccess::nginx() ) . '</textarea>';
		}
		$this->end_row();

		$this->row( __( 'Security headers', 'baltoro-secure-my-site' ), 'swph-headers', 'security-headers' );
		$this->toggle( 'header_nosniff', __( 'X-Content-Type-Options: nosniff', 'baltoro-secure-my-site' ) );
		$this->toggle( 'header_referrer', __( 'Referrer-Policy: strict-origin-when-cross-origin', 'baltoro-secure-my-site' ) );
		$this->toggle( 'header_frames', __( 'Stop other sites showing yours in a frame (X-Frame-Options and frame-ancestors)', 'baltoro-secure-my-site' ), __( 'Turn off if another site you own embeds this one.', 'baltoro-secure-my-site' ) );
		$this->toggle( 'header_powered_by', __( 'Hide X-Powered-By and turn off old browser XSS filters', 'baltoro-secure-my-site' ) );
		$this->toggle( 'header_hsts', __( 'HSTS: tell browsers to always use HTTPS for a year', 'baltoro-secure-my-site' ), $https ? __( 'Browsers remember this for a year, even if you switch it off. Only turn it on if your whole site works over HTTPS.', 'baltoro-secure-my-site' ) : __( 'Needs HTTPS first.', 'baltoro-secure-my-site' ), $https );
		$this->toggle( 'header_hsts_subdomains', __( 'Include subdomains in HSTS', 'baltoro-secure-my-site' ), __( 'Only if every subdomain, such as shop. or mail., has a certificate.', 'baltoro-secure-my-site' ), $https );
		$this->end_row();

		$this->row( __( 'Accounts', 'baltoro-secure-my-site' ), 'swph-accounts' );
		$this->toggle( 'lock_registration', __( 'Lock Membership and New User Default Role at their current values', 'baltoro-secure-my-site' ), __( 'Stops a plugin bug from opening sign-ups to new administrators. Unlock here before changing them under Settings > General.', 'baltoro-secure-my-site' ), true, 'lock-registration-settings' );
		$this->toggle( 'leaked_passwords', __( 'Refuse passwords that have leaked in a data breach', 'baltoro-secure-my-site' ), __( 'Applies to every new password. Someone who can edit the site and already has a leaked password must use two-factor or reset it to log in on a new device. Asks Have I Been Pwned (api.pwnedpasswords.com) and sends only the first 5 characters of a hash, never the password, username or site address.', 'baltoro-secure-my-site' ), Settings::module_enabled( 'leaked_passwords' ) );
		echo '<fieldset><legend><strong>' . esc_html__( 'Application passwords', 'baltoro-secure-my-site' ) . '</strong> ' . Help::icon( 'application-passwords', __( 'Application passwords', 'baltoro-secure-my-site' ), '', 'hardening' ) . '</legend>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		$modes   = array(
			'all'   => __( 'Every account (WordPress default)', 'baltoro-secure-my-site' ),
			'roles' => __( 'Only these roles:', 'baltoro-secure-my-site' ),
			'off'   => __( 'Off for everyone', 'baltoro-secure-my-site' ),
		);
		$allowed = (array) Settings::get( 'app_passwords_roles', array() );
		foreach ( $modes as $value => $label ) {
			printf( '<label><input type="radio" name="swph[app_passwords]" value="%1$s" %2$s /> %3$s</label><br />', esc_attr( $value ), checked( Accounts::app_password_mode(), $value, false ), esc_html( $label ) );
			if ( 'roles' === $value ) {
				// The roles sit under the choice they belong to.
				echo '<fieldset class="swph-subopts"><legend class="screen-reader-text">' . esc_html__( 'Roles that may use application passwords', 'baltoro-secure-my-site' ) . '</legend>';
				foreach ( wp_roles()->get_names() as $role => $name ) {
					printf( '<label><input type="checkbox" name="swph[app_passwords_roles][]" value="%1$s" %2$s /> %3$s</label>', esc_attr( $role ), checked( in_array( $role, $allowed, true ), true, false ), esc_html( translate_user_role( $name ) ) );
				}
				echo '</fieldset>';
			}
		}
		echo '</fieldset>';
		$this->end_row();

		$this->row( __( 'Custom login address', 'baltoro-secure-my-site' ), 'swph-login-url', 'custom-login-url' );
		if ( is_multisite() ) {
			echo '<p>' . esc_html__( 'Not available on multisite networks yet.', 'baltoro-secure-my-site' ) . '</p>';
		} else {
			$slug = LoginUrl::slug();
			$base = trailingslashit( '' === (string) get_option( 'permalink_structure' ) ? site_url( '/?' ) : site_url( '/' ) );
			printf( '<label for="swph_login_slug">%s</label> <code>%s</code><input type="text" id="swph_login_slug" name="swph[login_slug]" value="%s" class="regular-text code" autocomplete="off" />', esc_html__( 'Address:', 'baltoro-secure-my-site' ), esc_html( rtrim( $base, '/' ) . ( '' === (string) get_option( 'permalink_structure' ) ? '' : '/' ) ), esc_attr( $slug ) );
			echo '<p class="description">' . esc_html__( 'Leave empty to keep wp-login.php. This is obscurity, not protection: it cuts bot noise and adds no points to your score. Bookmark the new address; you will also get it by email. If you forget it, add define( \'SWPH_DISABLE_LOGINURL\', true ); to wp-config.php.', 'baltoro-secure-my-site' ) . '</p>';
			if ( '' !== $slug ) {
				/* translators: %s: login address. */
				echo '<p><strong>' . esc_html( sprintf( __( 'Your login page is now %s', 'baltoro-secure-my-site' ), LoginUrl::url() ) ) . '</strong></p>';
			}
		}
		$this->end_row();

		$this->row( __( 'Core file check', 'baltoro-secure-my-site' ), 'swph-core', 'wordpress-core-file-check' );
		$this->toggle( 'core_scan_daily', __( 'Check core files against WordPress.org once a day', 'baltoro-secure-my-site' ), __( 'Sends your WordPress version and language to api.wordpress.org, the same service WordPress uses for updates. Like every WordPress request, it also carries your site address.', 'baltoro-secure-my-site' ) );
		$this->end_row();

		echo '</table>';
		submit_button( __( 'Save changes', 'baltoro-secure-my-site' ), 'primary', 'submit', true, array( 'data-testid' => 'swph-hardening-save' ) );
		echo '</form>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="swph_core_scan" />';
		wp_nonce_field( 'swph_core_scan' );
		$last = CoreFiles::last();
		if ( null !== $last && isset( $last['time'] ) ) {
			/* translators: %s: date and time. */
			echo '<p class="description">' . esc_html( sprintf( __( 'Core files last checked %s.', 'baltoro-secure-my-site' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $last['time'] ) ) ) . '</p>';
		}
		submit_button( __( 'Check core files now', 'baltoro-secure-my-site' ), 'secondary', 'submit', false );
		echo '</form></div>';
	}

	/**
	 * Save the form.
	 */
	public function save(): void {
		Page::guard();
		check_admin_referer( 'swph_hardening' );
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Each field is sanitised below.
		$input  = isset( $_POST['swph'] ) && is_array( $_POST['swph'] ) ? wp_unslash( $_POST['swph'] ) : array();
		$errors = array();
		$https  = Config::https_ready();

		// Before the loop below saves it, so it can tell when the check goes from off to on.
		if ( ! empty( $input['leaked_passwords'] ) ) {
			LeakedPasswords::turn_on();
		}
		foreach ( self::TOGGLES as $key ) {
			$on = ! empty( $input[ $key ] );
			if ( $on && ! $https && in_array( $key, array( 'force_ssl_admin', 'header_hsts', 'header_hsts_subdomains' ), true ) ) {
				$on = false;
			}
			Settings::set( $key, $on );
		}

		$mode = isset( $input['xmlrpc_mode'] ) ? sanitize_key( $input['xmlrpc_mode'] ) : 'on';
		Settings::set( 'xmlrpc_mode', in_array( $mode, array( 'on', 'limited', 'off' ), true ) ? $mode : 'on' );

		// Lock at the values the site has now, or unlock.
		if ( ! empty( $input['lock_registration'] ) ) {
			if ( ! Settings::get( 'lock_registration', false ) ) {
				Accounts::lock();
			}
		} else {
			Accounts::unlock();
		}

		$app  = isset( $input['app_passwords'] ) ? sanitize_key( $input['app_passwords'] ) : 'all';
		$app  = in_array( $app, array( 'all', 'roles', 'off' ), true ) ? $app : 'all';
		$keep = array_intersect( array_map( 'sanitize_key', (array) ( $input['app_passwords_roles'] ?? array() ) ), array_keys( wp_roles()->get_names() ) );
		Settings::set( 'app_passwords', $app );
		Settings::set( 'app_passwords_roles', array_values( $keep ) );

		$errors = array_merge( $errors, $this->save_files( $input ) );
		$errors = array_merge( $errors, $this->save_login_slug( $input ) );

		Page::flash( array() === $errors ? array( 'success' => __( 'Settings saved.', 'baltoro-secure-my-site' ) ) : array( 'error' => implode( ' ', $errors ) ) );
		wp_safe_redirect( Page::url( Page::HARDENING ) );
		exit;
	}

	/**
	 * Save the switches that change files.
	 *
	 * @param array $input Form input.
	 * @return string[] Error messages.
	 */
	private function save_files( array $input ): array {
		$errors = array();
		if ( Htaccess::available() ) {
			$wanted = array_values( array_intersect( Htaccess::RULES, array_map( 'sanitize_key', (array) ( $input['htaccess'] ?? array() ) ) ) );
			$active = Htaccess::active();
			sort( $wanted );
			sort( $active );
			if ( $wanted !== $active ) {
				$result = Htaccess::apply( $wanted );
				if ( is_wp_error( $result ) ) {
					$errors[] = $result->get_error_message();
				}
			}
		}
		$hide = ! empty( $input['hide_errors'] );
		if ( Config::debug_block_present() !== $hide ) {
			$result = $hide ? Config::hide_errors() : Config::show_errors();
			if ( is_wp_error( $result ) ) {
				$errors[] = $result->get_error_message();
			}
		}
		return $errors;
	}

	/**
	 * Save the custom login address, and email it to the owner when it changes.
	 *
	 * @param array $input Form input.
	 * @return string[] Error messages.
	 */
	private function save_login_slug( array $input ): array {
		if ( is_multisite() || ! isset( $input['login_slug'] ) ) {
			return array();
		}
		$slug = strtolower( trim( sanitize_text_field( (string) $input['login_slug'] ), " \t/" ) );
		if ( (string) Settings::get( 'login_slug', '' ) === $slug ) {
			return array();
		}
		if ( '' !== $slug ) {
			$valid = LoginUrl::valid_slug( $slug );
			if ( is_wp_error( $valid ) ) {
				return array( $valid->get_error_message() );
			}
			if ( ! LoginUrl::slug_free( $slug ) ) {
				return array( __( 'A page or post already uses that address. Choose another.', 'baltoro-secure-my-site' ) );
			}
		}
		Settings::set( 'login_slug', $slug );
		if ( '' !== $slug ) {
			$me = wp_get_current_user();
			wp_mail(
				$me->user_email,
				/* translators: %s: site name. */
				sprintf( __( '[%s] Your new login address', 'baltoro-secure-my-site' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
				sprintf(
					/* translators: 1: login address, 2: wp-config.php line. */
					__( "Your site's login page is now:\n\n%1\$s\n\nwp-login.php no longer works for visitors. Keep this email. If you lose the address, add this line to wp-config.php to switch it off:\n\n%2\$s", 'baltoro-secure-my-site' ),
					LoginUrl::url(),
					"define( 'SWPH_DISABLE_LOGINURL', true );"
				)
			);
		}
		return array();
	}

	/**
	 * Run the core file check now.
	 */
	public function core_scan(): void {
		Page::guard();
		check_admin_referer( 'swph_core_scan' );
		$result = CoreFiles::run();
		if ( isset( $result['error'] ) ) {
			Page::flash( array( 'error' => (string) $result['error'] ) );
		} elseif ( (int) $result['modified_count'] + (int) $result['extra_count'] > 0 ) {
			Page::flash( array( 'error' => __( 'Some core files differ from WordPress.org. See the details on the dashboard.', 'baltoro-secure-my-site' ) ) );
		} else {
			Page::flash( array( 'success' => __( 'All core files match WordPress.org.', 'baltoro-secure-my-site' ) ) );
		}
		wp_safe_redirect( Page::url( Page::SLUG ) );
		exit;
	}
}
