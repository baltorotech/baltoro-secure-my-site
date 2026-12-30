<?php
/**
 * Baltoro Security > Firewall.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\ConfigWriter;
use SWPH\Connect\Account;
use SWPH\Connect\Connect;
use SWPH\Firewall\Extended;
use SWPH\Firewall\Firewall;
use SWPH\Firewall\Log;
use SWPH\Firewall\RuleSet;
use SWPH\Firewall\SelfCheck;
use SWPH\Module;
use SWPH\Plugin;
use SWPH\Request;
use SWPH\Rules\Keys;
use SWPH\Rules\Updates;
use SWPH\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * One page for the firewall: what it is doing, the switches, what it
 * blocked lately and every rule, each with its own off switch so a false
 * positive takes one click to undo.
 */
final class FirewallPage implements Module {

	const SAVE = 'swph_firewall_save';
	const RULE = 'swph_firewall_rule';

	/**
	 * Most blocked requests listed.
	 */
	const SHOW_ENTRIES = 25;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		add_action( Settings::is_network() ? 'network_admin_menu' : 'admin_menu', array( $this, 'menu' ), 11 );
		add_action( 'admin_post_' . self::SAVE, array( $this, 'save' ) );
		add_action( 'admin_post_' . self::RULE, array( $this, 'toggle_rule' ) );
	}

	/**
	 * Add the submenu, after Hardening.
	 */
	public function menu(): void {
		add_submenu_page( Page::SLUG, __( 'Firewall', 'baltoro-secure-my-site' ), __( 'Firewall', 'baltoro-secure-my-site' ), Page::capability(), Page::FIREWALL, array( $this, 'render' ), 2 );
	}

	/**
	 * A rule's title in the admin's language. Built-in titles are translated
	 * here; feed titles are shown as sent.
	 *
	 * @param array<string,mixed> $rule Compiled rule.
	 */
	private static function title( array $rule ): string {
		$base = array(
			'base-sqli-union'     => __( 'SQL injection: UNION SELECT', 'baltoro-secure-my-site' ),
			'base-sqli-comment'   => __( 'SQL injection: hidden in a comment that MySQL runs', 'baltoro-secure-my-site' ),
			'base-sqli-versions'  => __( 'SQL injection: written around a comment that MySQL runs', 'baltoro-secure-my-site' ),
			'base-sqli-functions' => __( 'SQL injection: time delays and file reads', 'baltoro-secure-my-site' ),
			'base-sqli-form'      => __( 'SQL injection: time delays and file reads in forms', 'baltoro-secure-my-site' ),
			'base-sqli-schema'    => __( 'SQL injection: reading the database layout', 'baltoro-secure-my-site' ),
			'base-sqli-tautology' => __( 'SQL injection: always-true conditions', 'baltoro-secure-my-site' ),
			'base-xss-tags'       => __( 'Cross-site scripting: script tags and event handlers in links', 'baltoro-secure-my-site' ),
			'base-xss-body'       => __( 'Cross-site scripting: script tags in forms', 'baltoro-secure-my-site' ),
			'base-traversal'      => __( 'Path traversal: reaching files outside the site', 'baltoro-secure-my-site' ),
			'base-wrappers'       => __( 'File inclusion: PHP stream wrappers', 'baltoro-secure-my-site' ),
			'base-php-code'       => __( 'Code injection: PHP code in a link or cookie', 'baltoro-secure-my-site' ),
			'base-shellshock'     => __( 'Shellshock and Log4Shell probes', 'baltoro-secure-my-site' ),
			'base-null-crlf'      => __( 'Null bytes and header injection', 'baltoro-secure-my-site' ),
			'base-scanners'       => __( 'Known attack tools', 'baltoro-secure-my-site' ),
			'base-probe-files'    => __( 'Probes for config, backup and shell files', 'baltoro-secure-my-site' ),
			'base-wp-roles'       => __( 'Changing a user\'s role through a form', 'baltoro-secure-my-site' ),
			'base-wp-meta-key'    => __( 'Naming the setting that holds a user\'s role', 'baltoro-secure-my-site' ),
			'base-wp-admin-role'  => __( 'Asking for the administrator role in a form', 'baltoro-secure-my-site' ),
			'base-wp-options'     => __( 'Changing risky WordPress settings through a form', 'baltoro-secure-my-site' ),
			'base-php-object'     => __( 'PHP objects in a form, link or cookie', 'baltoro-secure-my-site' ),
			'base-php-form'       => __( 'Code injection: PHP code in a form', 'baltoro-secure-my-site' ),
			'base-config-path'    => __( 'Reading wp-config.php by its path', 'baltoro-secure-my-site' ),
			'base-config-form'    => __( 'Reading wp-config.php by its path, in a form', 'baltoro-secure-my-site' ),
			'base-config-name'    => __( 'Reading wp-config.php by its name', 'baltoro-secure-my-site' ),
			'base-cloud-metadata' => __( 'Reaching the server\'s private cloud address', 'baltoro-secure-my-site' ),
			'base-upgrade-folder' => __( 'Running files from the WordPress upgrade folder', 'baltoro-secure-my-site' ),
			'base-upload-code'    => __( 'Uploading a file the server could run', 'baltoro-secure-my-site' ),
			'base-upload-double'  => __( 'Uploading a file with a hidden PHP ending', 'baltoro-secure-my-site' ),
			'base-upload-rename'  => __( 'Naming an upload so the server could run it', 'baltoro-secure-my-site' ),
			'base-upload-hidden'  => __( 'PHP code hidden inside an uploaded file', 'baltoro-secure-my-site' ),
			'base-limits'         => __( 'Oversized requests that hide their contents', 'baltoro-secure-my-site' ),
			'base-methods'        => __( 'Request methods used only for probing (TRACE, TRACK, DEBUG)', 'baltoro-secure-my-site' ),
		);
		$id   = (string) $rule['id'];
		if ( isset( $base[ $id ] ) ) {
			return $base[ $id ];
		}
		return '' !== (string) ( $rule['title'] ?? '' ) ? (string) $rule['title'] : $id;
	}

	/**
	 * Render the page.
	 */
	public function render(): void {
		if ( ! current_user_can( Page::capability() ) ) {
			return;
		}
		$mode    = Firewall::mode();
		$active  = Firewall::active();
		$now     = time();
		$rules   = RuleSet::all();
		$off     = RuleSet::disabled();
		$by_id   = array_column( $rules, null, 'id' );
		$blocked = array(
			'today' => Log::blocked_since( 1, $now ),
			'week'  => Log::blocked_since( 7, $now ),
		);

		echo '<div class="wrap swph swph-firewall">' . Help::heading( 'h1', __( 'Firewall', 'baltoro-secure-my-site' ), 'firewall', '', 'firewall' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		Page::render_flash();
		echo '<p class="swph-lede">' . esc_html__( 'The firewall checks every request before WordPress and your other plugins act on it, and stops ones that look like attacks. It never blocks administrators, and people who can write posts, such as editors, are only checked against rules for specific flaws.', 'baltoro-secure-my-site' ) . '</p>';
		Overlap::render( 'firewall' );

		$this->render_status( $mode, $active, $blocked, count( $rules ) - count( array_intersect( $off, array_keys( $by_id ) ) ) );

		echo '<nav aria-label="' . esc_attr__( 'Firewall sections', 'baltoro-secure-my-site' ) . '"><ul class="swph-jump">';
		foreach ( array(
			'swph-fw-settings' => __( 'Settings', 'baltoro-secure-my-site' ),
			'swph-fw-blocked'  => __( 'Recently blocked', 'baltoro-secure-my-site' ),
			'swph-fw-rules'    => __( 'Rules', 'baltoro-secure-my-site' ),
		) as $anchor => $label ) {
			echo '<li><a href="#' . esc_attr( $anchor ) . '">' . esc_html( $label ) . '</a></li>';
		}
		echo '</ul></nav>';

		$this->render_settings( $mode );
		if ( Extended::offered() ) {
			$this->render_extended( $mode );
		}
		$this->render_blocked( $by_id, $off );
		$this->render_rules( $rules, $off, $now );
		echo '</div>';
	}

	/**
	 * The summary at the top.
	 *
	 * @param string            $mode    Mode.
	 * @param bool              $active  Whether requests are checked.
	 * @param array<string,int> $blocked Blocks today and this week.
	 * @param int               $count   Rules on.
	 */
	private function render_status( string $mode, bool $active, array $blocked, int $count ): void {
		if ( ! Settings::module_enabled( 'firewall' ) ) {
			$state    = 'off';
			$headline = __( 'The firewall is switched off in wp-config.php', 'baltoro-secure-my-site' );
			$text     = __( 'SWPH_DISABLE_FIREWALL is set, so no request is checked. Remove it from wp-config.php to use the settings below.', 'baltoro-secure-my-site' );
		} elseif ( Plugin::in_recovery_mode() ) {
			$state    = 'off';
			$headline = __( 'The firewall is paused by recovery mode', 'baltoro-secure-my-site' );
			$text     = __( 'SWPH_RECOVERY_MODE is set in wp-config.php. Remove it when you have finished.', 'baltoro-secure-my-site' );
		} elseif ( 'on' === $mode ) {
			$state    = 'on';
			$headline = __( 'Blocking attacks', 'baltoro-secure-my-site' );
			/* translators: %d: number of rules. */
			$text = sprintf( _n( '%d rule is checking every request.', '%d rules are checking every request.', $count, 'baltoro-secure-my-site' ), $count );
		} elseif ( 'log' === $mode ) {
			$state    = 'log';
			$headline = __( 'Watching, not blocking', 'baltoro-secure-my-site' );
			$text     = __( 'Requests that match a rule are listed below but still allowed. Switch to blocking once you have checked the list for anything you expect.', 'baltoro-secure-my-site' );
		} else {
			$state    = 'off';
			$headline = __( 'The firewall is off', 'baltoro-secure-my-site' );
			$text     = __( 'No request is checked. Turn it on to block attacks. It first tests that your own pages still open.', 'baltoro-secure-my-site' );
		}

		echo '<div class="swph-summary swph-fw-status swph-fw-status--' . esc_attr( $state ) . '" data-testid="swph-firewall-status" data-state="' . esc_attr( $active ? $mode : 'off' ) . '">';
		echo '<div class="swph-summary__body"><p class="swph-summary__headline">' . esc_html( $headline ) . '</p>';
		echo '<p class="swph-summary__text">' . esc_html( $text ) . '</p>';
		if ( $active ? 'on' !== $mode : ( Settings::module_enabled( 'firewall' ) && ! Plugin::in_recovery_mode() ) ) {
			echo '<div class="swph-summary__actions">';
			SelfCheck::button( 'on', __( 'Turn on the firewall', 'baltoro-secure-my-site' ), 'button-primary' );
			echo '</div>';
		}
		echo '</div>';
		// Zeros on a firewall that is off would read as "nothing attacked you", so
		// the counts only show once it runs or has blocked something.
		if ( 'off' !== $state || $blocked['week'] > 0 ) {
			echo '<dl class="swph-fw-counts">';
			printf( '<div><dt>%s</dt><dd>%s</dd></div>', esc_html__( 'Blocked today', 'baltoro-secure-my-site' ), esc_html( number_format_i18n( $blocked['today'] ) ) );
			printf( '<div><dt>%s</dt><dd>%s</dd></div>', esc_html__( 'Last 7 days', 'baltoro-secure-my-site' ), esc_html( number_format_i18n( $blocked['week'] ) ) );
			echo '</dl>';
		}
		echo '</div>';
	}

	/**
	 * Mode, rule updates and the allow list.
	 *
	 * @param string $mode Mode.
	 */
	private function render_settings( string $mode ): void {
		echo '<h2 id="swph-fw-settings">' . esc_html__( 'Settings', 'baltoro-secure-my-site' ) . '</h2>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-testid="swph-firewall-form">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::SAVE ) . '" />';
		wp_nonce_field( self::SAVE );
		echo '<table class="form-table" role="presentation">';

		echo '<tr><th scope="row">' . esc_html__( 'Firewall', 'baltoro-secure-my-site' ) . '</th><td><fieldset><legend class="screen-reader-text">' . esc_html__( 'Firewall', 'baltoro-secure-my-site' ) . '</legend>';
		$modes = array(
			'on'  => array( __( 'Block attacks', 'baltoro-secure-my-site' ), __( 'Recommended. Matching requests get a short "blocked" page.', 'baltoro-secure-my-site' ) ),
			'log' => array( __( 'Watch only', 'baltoro-secure-my-site' ), __( 'List matching requests without blocking them. Useful for a few days on a busy shop or membership site.', 'baltoro-secure-my-site' ) ),
			'off' => array( __( 'Off', 'baltoro-secure-my-site' ), '' ),
		);
		foreach ( $modes as $value => $label ) {
			printf(
				'<label class="swph-choice"><input type="radio" name="firewall_mode" value="%1$s" %2$s data-testid="swph-firewall-mode-%1$s" /> <span><strong>%3$s</strong>%4$s</span></label>',
				esc_attr( $value ),
				checked( $mode, $value, false ),
				esc_html( $label[0] ),
				'' === $label[1] ? '' : '<span class="description">' . esc_html( $label[1] ) . '</span>'
			);
		}
		echo '</fieldset></td></tr>';

		echo '<tr><th scope="row">' . esc_html__( 'Rule updates', 'baltoro-secure-my-site' ) . '</th><td>';
		printf(
			'<label><input type="checkbox" name="rules_updates" value="1" %1$s data-testid="swph-rules-updates" /> %2$s</label>',
			checked( Updates::enabled(), true, false ),
			esc_html__( 'Get new firewall rules and malware signatures from BaltoroTech', 'baltoro-secure-my-site' )
		);
		echo '<p class="description">' . esc_html__( 'For connected sites: twice a day the site downloads a signed rules file from rules.baltorotech.com. The request carries your site\'s Connect key, so we know a connected site asked, and no other details about it. Rules for flaws that are being attacked right now are sent at once. Files without our signature are ignored. The built-in rules always run.', 'baltoro-secure-my-site' ) . '</p>';
		if ( ! Updates::connected() ) {
			echo '<div class="swph-fw-connect" data-testid="swph-rules-connect">';
			if ( Account::disabled() ) {
				echo '<p>' . esc_html__( 'Rule updates need Connect, which is switched off on this site (SWPH_DISABLE_CONNECT in wp-config.php, or the Live Preview demo).', 'baltoro-secure-my-site' ) . '</p>';
			} else {
				echo '<p>' . esc_html__( 'Connect your site to get rule and signature updates', 'baltoro-secure-my-site' ) . '</p>';
				printf( '<p><a class="button" href="%1$s" data-testid="swph-rules-connect-button">%2$s</a></p>', esc_url( Connect::page_url( Page::FIREWALL ) ), esc_html__( 'Connect your site', 'baltoro-secure-my-site' ) );
			}
			echo '</div>';
		}
		echo '</td></tr>';

		$ips = implode( "\n", (array) Settings::get( 'firewall_allow_ips', array() ) );
		echo '<tr><th scope="row"><label for="swph-fw-allow">' . esc_html__( 'Never check these addresses', 'baltoro-secure-my-site' ) . '</label></th><td>';
		echo '<textarea id="swph-fw-allow" name="firewall_allow_ips" rows="4" class="large-text code" aria-describedby="swph-fw-allow-help" data-testid="swph-firewall-allow">' . esc_textarea( $ips ) . '</textarea>';
		/* translators: %s: the visitor's IP address. */
		echo '<p class="description" id="swph-fw-allow-help">' . esc_html( sprintf( __( 'One IP address or range (like 203.0.113.0/24) per line, for example an uptime monitor or your office. Your address right now is %s.', 'baltoro-secure-my-site' ), Request::ip() ) ) . '</p>';
		echo '</td></tr></table>';
		submit_button( __( 'Save changes', 'baltoro-secure-my-site' ), 'primary', 'submit', true, array( 'data-testid' => 'swph-firewall-save' ) );
		echo '</form>';

		if ( Updates::active() ) {
			$this->render_updates();
		}
		if ( '' !== Keys::test_key() ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'A test signing key is trusted on this site (SWPH_RULES_TEST_PUBLIC_KEY). Remove it from wp-config.php unless this is a test site.', 'baltoro-secure-my-site' ) . '</p></div>';
		}
	}

	/**
	 * Extended protection: run before WordPress.
	 *
	 * @param string $mode Firewall mode.
	 */
	private function render_extended( string $mode ): void {
		$status = Extended::status();
		$file   = ConfigWriter::USER_INI === ( Extended::state()['method'] ?? Extended::method() ) ? '.user.ini' : '.htaccess';
		echo Help::heading( 'h2', __( 'Extended protection', 'baltoro-secure-my-site' ), 'firewall', 'extended-protection', 'firewall', 'swph-fw-extended' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		echo '<div class="swph-fw-extended" data-testid="swph-extended" data-state="' . esc_attr( $status ) . '">';
		echo '<p class="swph-fw-extended__lede">' . esc_html__( 'Normally the firewall starts when WordPress loads this plugin. Extended protection starts it before WordPress and every other plugin, so it also covers PHP files that skip WordPress, such as a plugin\'s own scripts. Logged-in users are still checked once WordPress knows who they are.', 'baltoro-secure-my-site' ) . '</p>';

		$button = '';
		switch ( $status ) {
			case 'on':
				/* translators: %s: .htaccess or .user.ini. */
				echo '<p><span class="swph-pill swph-pill--pass">' . esc_html__( 'On', 'baltoro-secure-my-site' ) . '</span> ' . esc_html( sprintf( __( 'Visitors are checked before WordPress loads. Set up in %s.', 'baltoro-secure-my-site' ), $file ) ) . '</p>';
				$button = 'off';
				break;
			case 'pending':
				echo '<p><span class="swph-pill swph-pill--warn">' . esc_html__( 'Starting', 'baltoro-secure-my-site' ) . '</span> ';
				if ( '.user.ini' === $file ) {
					echo esc_html__( 'Set up in .user.ini. PHP re-reads it every few minutes, so this changes to On within five minutes. Reload the page to check.', 'baltoro-secure-my-site' );
				} elseif ( 'litespeed' === PHP_SAPI ) {
					echo esc_html__( 'Set up in .htaccess and .user.ini, but PHP has not picked it up yet. On OpenLiteSpeed, restart the web server. If this still says Starting after a restart, your server\'s PHP is set to ignore these files: add this line to your PHP settings (php.ini, or the PHP settings in your hosting panel), or ask your host to.', 'baltoro-secure-my-site' );
				} else {
					echo esc_html__( 'Set up in .htaccess, but PHP has not picked it up yet. If this still says Starting in a few minutes, your server doesn\'t read PHP settings from .htaccess: add this line to your PHP settings (php.ini, or the PHP settings in your hosting panel), or ask your host to.', 'baltoro-secure-my-site' );
				}
				echo '</p>';
				if ( '.user.ini' !== $file ) {
					echo '<pre class="swph-fw-line" data-testid="swph-extended-line">' . esc_html( Extended::manual_line( ConfigWriter::USER_INI ) ) . '</pre>';
				}
				$button = 'off';
				break;
			case 'replaced':
				/* translators: %s: file path. */
				echo '<div class="notice notice-info inline" data-testid="swph-extended-replaced"><p>' . esc_html( sprintf( __( 'Another file now runs before WordPress instead of this plugin\'s: %s. It probably belongs to another security plugin, such as Wordfence\'s extended protection. The firewall still checks every request once WordPress loads. To run this plugin\'s early check again, remove the other plugin\'s extended protection first.', 'baltoro-secure-my-site' ), Extended::other() ) ) . '</p></div>';
				$button = 'off';
				break;
			case 'disabled':
				/* translators: %s: .htaccess or .user.ini. */
				echo '<div class="notice notice-warning inline" data-testid="swph-extended-disabled"><p>' . esc_html( sprintf( __( 'The extended protection line in %s was commented out, probably by another security plugin when it set up or removed its own. The firewall still checks every request once WordPress loads. Turn it on again to restore the line.', 'baltoro-secure-my-site' ), count( Extended::files() ) > 1 ? '.htaccess / .user.ini' : $file ) ) . '</p></div>';
				$button = 'on';
				break;
			case 'stuck':
				echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Extended protection is off, but its line could not be taken out of your PHP settings. Remove the block between the "BEGIN SWPH firewall" and "END SWPH firewall" lines from .htaccess and .user.ini in your site\'s main folder. Until then, keep the file baltoro-firewall.php: PHP still loads it, and it does nothing.', 'baltoro-secure-my-site' ) . '</p></div>';
				$button = 'off';
				break;
			case 'moved':
				/* translators: %s: file path. */
				echo '<div class="notice notice-warning inline"><p>' . esc_html( sprintf( __( 'PHP still runs %s, from the site this one was moved or copied from. Turn extended protection on again to point it at this site.', 'baltoro-secure-my-site' ), Extended::other() ) ) . '</p></div>';
				$button = 'on';
				break;
			case 'other':
				/* translators: %s: file path. */
				echo '<div class="notice notice-info inline"><p>' . esc_html( sprintf( __( 'Another file already runs before WordPress on this site: %s. It probably belongs to another security plugin. Extended protection can\'t run alongside it, and this plugin will not replace it. The firewall still checks every request once WordPress loads.', 'baltoro-secure-my-site' ), Extended::other() ) ) . '</p></div>';
				break;
			case 'unsupported':
				echo '<p>' . esc_html__( 'This server doesn\'t let plugins set this up. Add this line to your PHP settings (php.ini, or the PHP settings in your hosting panel), or ask your host to:', 'baltoro-secure-my-site' ) . '</p>';
				echo '<pre class="swph-fw-line" data-testid="swph-extended-line">' . esc_html( Extended::manual_line() ) . '</pre>';
				echo '<p class="description">' . esc_html__( 'On nginx with PHP-FPM, the same setting can go in the pool file as php_admin_value[auto_prepend_file].', 'baltoro-secure-my-site' ) . '</p>';
				break;
			default:
				/* translators: %s: .htaccess or .user.ini. */
				if ( '.user.ini' === $file ) {
					echo '<p>' . esc_html__( 'Off. Turning it on adds a small file, baltoro-firewall.php, to your site\'s main folder, tests it on its own, and then adds one line to .user.ini. PHP re-reads .user.ini every few minutes, so turning it on or off takes up to five minutes.', 'baltoro-secure-my-site' ) . '</p>';
				} else {
					echo '<p>' . esc_html__( 'Off. Turning it on adds a small file, baltoro-firewall.php, to your site\'s main folder, tests it on its own, and then adds a few lines to .htaccess. If the site stops loading, the change is undone automatically.', 'baltoro-secure-my-site' ) . '</p>';
				}
				$button = 'on';
		}
		if ( 'off' === $mode && 'on' === $button ) {
			echo '<p class="description">' . esc_html__( 'The firewall is off, so extended protection would have nothing to do until you turn the firewall on above.', 'baltoro-secure-my-site' ) . '</p>';
		}
		if ( '' !== $button ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="' . esc_attr( Extended::ACTION ) . '" />';
			echo '<input type="hidden" name="on" value="' . ( 'on' === $button ? '1' : '' ) . '" />';
			wp_nonce_field( Extended::ACTION );
			submit_button( 'on' === $button ? __( 'Turn on extended protection', 'baltoro-secure-my-site' ) : __( 'Turn off extended protection', 'baltoro-secure-my-site' ), 'secondary', 'submit', false, array( 'data-testid' => 'swph-extended-toggle' ) );
			echo '</form>';
		}
		echo '</div>';
	}

	/**
	 * Where the rule updates stand, with "Check now".
	 */
	private function render_updates(): void {
		$state = Updates::state();
		$age   = Updates::age_days();
		$wrong = Updates::problem();
		echo '<div class="swph-fw-updates" data-testid="swph-rules-status">';
		if ( null === $age ) {
			echo '<p>' . esc_html__( 'No rules have been downloaded yet. The first download happens within the hour, or now:', 'baltoro-secure-my-site' ) . '</p>';
		} else {
			$when = wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $state['accepted_at'] );
			/* translators: %s: date and time. */
			echo '<p>' . esc_html( sprintf( __( 'Rules last updated %s.', 'baltoro-secure-my-site' ), $when ) ) . '</p>';
		}
		if ( '' !== $wrong ) {
			echo '<p class="swph-fw-error">' . esc_html( $wrong ) . '</p>';
		}
		if ( (int) ( $state['refused'] ?? 0 ) > 0 ) {
			/* translators: %d: number of rules. */
			echo '<p class="description">' . esc_html( sprintf( _n( '%d downloaded rule needs a newer version of the plugin and was skipped.', '%d downloaded rules need a newer version of the plugin and were skipped.', (int) $state['refused'], 'baltoro-secure-my-site' ), (int) $state['refused'] ) ) . '</p>';
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( Updates::ACTION ) . '" />';
		wp_nonce_field( Updates::ACTION );
		submit_button( __( 'Check for new rules now', 'baltoro-secure-my-site' ), 'secondary', 'submit', false, array( 'data-testid' => 'swph-rules-check' ) );
		echo '</form></div>';
	}

	/**
	 * The recently blocked requests.
	 *
	 * @param array<string,array<string,mixed>> $by_id Rules by id.
	 * @param string[]                          $off   Rules turned off.
	 */
	private function render_blocked( array $by_id, array $off ): void {
		echo '<h2 id="swph-fw-blocked">' . esc_html__( 'Recently blocked', 'baltoro-secure-my-site' ) . '</h2>';
		$entries = array_slice( Log::get()['entries'], 0, self::SHOW_ENTRIES );
		if ( array() === $entries ) {
			echo '<p class="swph-fw-empty" data-testid="swph-firewall-empty">' . esc_html__( 'Nothing blocked yet. When the firewall stops a request it is listed here, with a button to turn the rule off if it was a mistake.', 'baltoro-secure-my-site' ) . '</p>';
			return;
		}
		echo '<p class="description">' . esc_html__( 'The newest 25. If a request you expected is here, turn its rule off. The matched text itself is never stored.', 'baltoro-secure-my-site' ) . '</p>';
		echo '<table class="widefat striped swph-fw-table" data-testid="swph-firewall-log"><thead><tr>';
		foreach ( array( __( 'When', 'baltoro-secure-my-site' ), __( 'Rule', 'baltoro-secure-my-site' ), __( 'Request', 'baltoro-secure-my-site' ), __( 'IP address', 'baltoro-secure-my-site' ), __( 'Result', 'baltoro-secure-my-site' ) ) as $head ) {
			echo '<th scope="col">' . esc_html( $head ) . '</th>';
		}
		echo '<td></td></tr></thead><tbody>';
		$format = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
		foreach ( $entries as $entry ) {
			$id    = (string) ( $entry['rule'] ?? '' );
			$rule  = $by_id[ $id ] ?? null;
			$title = null === $rule ? $id : self::title( $rule );
			echo '<tr>';
			echo '<td class="swph-fw-when">' . esc_html( wp_date( $format, (int) ( $entry['t'] ?? 0 ) ) ) . '</td>';
			echo '<td>' . esc_html( $title ) . '<br /><code>' . esc_html( $id ) . '</code></td>';
			echo '<td><code>' . esc_html( (string) ( $entry['method'] ?? '' ) ) . ' ' . esc_html( (string) ( $entry['path'] ?? '' ) ) . '</code>';
			if ( '' !== (string) ( $entry['where'] ?? '' ) ) {
				/* translators: %s: where in the request the rule matched, such as query:id. */
				echo '<br /><span class="description">' . esc_html( sprintf( __( 'Matched in %s', 'baltoro-secure-my-site' ), (string) $entry['where'] ) ) . '</span>';
			}
			echo '</td>';
			echo '<td><code class="swph-fw-ip">' . esc_html( (string) ( $entry['ip'] ?? '' ) ) . '</code></td>';
			$blocked = 'blocked' === ( $entry['action'] ?? '' );
			echo '<td><span class="swph-pill ' . ( $blocked ? 'swph-pill--fail' : 'swph-pill--warn' ) . '">' . esc_html( $blocked ? __( 'Blocked', 'baltoro-secure-my-site' ) : __( 'Allowed, logged', 'baltoro-secure-my-site' ) ) . '</span></td>';
			echo '<td class="swph-fw-action">';
			if ( null !== $rule && ! in_array( $id, $off, true ) ) {
				/* translators: %s: rule name. */
				$this->rule_button( $id, true, __( 'Turn rule off', 'baltoro-secure-my-site' ), sprintf( __( 'Turn off the rule "%s"', 'baltoro-secure-my-site' ), $title ) );
			} elseif ( null !== $rule ) {
				echo '<span class="description">' . esc_html__( 'Rule is off', 'baltoro-secure-my-site' ) . '</span>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * Every rule with its status and switch.
	 *
	 * @param array<int,array<string,mixed>> $rules Rules.
	 * @param string[]                       $off   Rules turned off.
	 * @param int                            $now   Unix time.
	 */
	private function render_rules( array $rules, array $off, int $now ): void {
		echo Help::heading( 'h2', __( 'Rules', 'baltoro-secure-my-site' ), 'firewall', 'rules', 'firewall', 'swph-fw-rules' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		echo '<p class="description">' . esc_html__( 'Built-in rules check visitors and accounts that can\'t write posts, such as subscribers and customers. A few that could match an unusual form watch for 7 days on your site before they block. Updated rules target specific flaws in plugins and themes, and only watch for their first 7 days unless the flaw is being attacked.', 'baltoro-secure-my-site' ) . '</p>';
		if ( RuleSet::feeds_off() ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Downloaded rules are switched off in wp-config.php (SWPH_DISABLE_REMOTE_RULES). Only built-in rules run.', 'baltoro-secure-my-site' ) . '</p></div>';
		}
		echo '<table class="widefat striped swph-fw-table" data-testid="swph-firewall-rules"><thead><tr>';
		foreach ( array( __( 'Rule', 'baltoro-secure-my-site' ), __( 'From', 'baltoro-secure-my-site' ), __( 'Status', 'baltoro-secure-my-site' ) ) as $head ) {
			echo '<th scope="col">' . esc_html( $head ) . '</th>';
		}
		echo '<td></td></tr></thead><tbody>';
		$format = get_option( 'date_format' );
		foreach ( $rules as $rule ) {
			$id    = (string) $rule['id'];
			$title = self::title( $rule );
			$is_on = ! in_array( $id, $off, true );
			if ( ! $is_on ) {
				$status = array( '', __( 'Off', 'baltoro-secure-my-site' ) );
			} elseif ( 'log' === $rule['action'] ) {
				$status = array( 'swph-pill--warn', __( 'Watch only', 'baltoro-secure-my-site' ) );
			} elseif ( PHP_INT_MAX === (int) $rule['log_until'] ) {
				$status = array( 'swph-pill--warn', __( 'Watches for 7 days once the firewall is on', 'baltoro-secure-my-site' ) );
			} elseif ( \SWPH\Firewall\Rule::learning( $rule, $now ) ) {
				/* translators: %s: date. */
				$status = array( 'swph-pill--warn', sprintf( __( 'Watching until %s', 'baltoro-secure-my-site' ), wp_date( $format, (int) $rule['log_until'] ) ) );
			} else {
				$status = array( 'swph-pill--pass', __( 'On', 'baltoro-secure-my-site' ) );
			}
			echo '<tr data-rule="' . esc_attr( $id ) . '">';
			echo '<td>' . esc_html( $title ) . '<br /><code>' . esc_html( $id ) . '</code></td>';
			echo '<td>' . esc_html( 'base' === $rule['source'] ? __( 'Built in', 'baltoro-secure-my-site' ) : __( 'Rule update', 'baltoro-secure-my-site' ) ) . '</td>';
			echo '<td><span class="swph-pill ' . esc_attr( $status[0] ) . '">' . esc_html( $status[1] ) . '</span></td>';
			echo '<td class="swph-fw-action">';
			$this->rule_button(
				$id,
				$is_on,
				$is_on ? __( 'Turn off', 'baltoro-secure-my-site' ) : __( 'Turn on', 'baltoro-secure-my-site' ),
				/* translators: %s: rule name. */
				sprintf( $is_on ? __( 'Turn off the rule "%s"', 'baltoro-secure-my-site' ) : __( 'Turn on the rule "%s"', 'baltoro-secure-my-site' ), $title )
			);
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * A small form that turns one rule off or on.
	 *
	 * @param string $id    Rule id.
	 * @param bool   $off   True to turn it off.
	 * @param string $label Button text.
	 * @param string $about Accessible name.
	 */
	private function rule_button( string $id, bool $off, string $label, string $about ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::RULE ) . '" />';
		echo '<input type="hidden" name="rule" value="' . esc_attr( $id ) . '" />';
		echo '<input type="hidden" name="off" value="' . ( $off ? '1' : '0' ) . '" />';
		wp_nonce_field( self::RULE . '_' . $id );
		printf( '<button type="submit" class="button button-small" aria-label="%1$s" data-testid="swph-rule-toggle">%2$s</button>', esc_attr( $about ), esc_html( $label ) );
		echo '</form>';
	}

	/**
	 * Save the settings form.
	 */
	public function save(): void {
		Page::guard();
		check_admin_referer( self::SAVE );
		$mode   = isset( $_POST['firewall_mode'] ) ? sanitize_key( wp_unslash( $_POST['firewall_mode'] ) ) : 'off';
		$mode   = in_array( $mode, Firewall::MODES, true ) ? $mode : 'off';
		$ranges = isset( $_POST['firewall_allow_ips'] ) ? Page::ranges( sanitize_textarea_field( wp_unslash( $_POST['firewall_allow_ips'] ) ) ) : array();
		Settings::set( 'firewall_allow_ips', $ranges );

		Updates::set_enabled( ! empty( $_POST['rules_updates'] ) );
		Updates::sync_schedule();

		$saved = __( 'Firewall settings saved.', 'baltoro-secure-my-site' );
		if ( 'on' !== $mode ) {
			Settings::set( 'firewall_mode', $mode );
			SelfCheck::clear();
		} elseif ( 'on' !== Firewall::mode() && SelfCheck::turn_on() && Firewall::active() ) {
			// If the check fails, its own notice says why.
			$saved .= ' ' . SelfCheck::success();
		}
		Page::flash( array( 'success' => $saved ) );
		wp_safe_redirect( Page::url( Page::FIREWALL ) );
		exit;
	}

	/**
	 * Turn one rule off or on.
	 */
	public function toggle_rule(): void {
		Page::guard();
		$id = isset( $_POST['rule'] ) ? sanitize_key( wp_unslash( $_POST['rule'] ) ) : '';
		check_admin_referer( self::RULE . '_' . $id );
		$known = array_column( RuleSet::all(), 'id' );
		if ( in_array( $id, $known, true ) ) {
			$ids = array_values( array_diff( RuleSet::disabled(), array( $id ) ) );
			if ( ! empty( $_POST['off'] ) ) {
				$ids[] = $id;
			}
			Settings::set( 'firewall_rules_off', $ids );
			Page::flash( array( 'success' => ! empty( $_POST['off'] ) ? __( 'The rule is off. Requests it matched are allowed now.', 'baltoro-secure-my-site' ) : __( 'The rule is on again.', 'baltoro-secure-my-site' ) ) );
		}
		wp_safe_redirect( Page::url( Page::FIREWALL ) . '#swph-fw-rules' );
		exit;
	}
}
