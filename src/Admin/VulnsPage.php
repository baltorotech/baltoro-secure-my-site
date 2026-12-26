<?php
/**
 * Baltoro Security > Vulnerabilities, and the notes on the Plugins screen.
 *
 * @package SWPH
 */

namespace SWPH\Admin;

use SWPH\Connect\Account;
use SWPH\Connect\Connect;
use SWPH\Module;
use SWPH\Settings;
use SWPH\Vulns\Entry;
use SWPH\Vulns\Monitor;

defined( 'ABSPATH' ) || exit;

/**
 * Lists installed plugins and themes that may be affected by a known security
 * flaw, and says what to do about each. The wording stays at "may be
 * affected": the list knows version numbers, not how a site is set up.
 */
final class VulnsPage implements Module {

	/**
	 * Flaws shown for one plugin before the rest fold away.
	 */
	const SHOWN = 3;

	/**
	 * Register hooks.
	 */
	public function register(): void {
		// Plugins and themes are shared by a whole network, so on multisite the
		// page is in the network admin, or on the main site when the plugin is
		// activated per site.
		if ( is_multisite() && ! Settings::is_network() && ! is_main_site() ) {
			return;
		}
		add_action( Settings::is_network() ? 'network_admin_menu' : 'admin_menu', array( $this, 'menu' ), 12 );
		add_action( 'after_plugin_row', array( $this, 'plugin_row' ), 20, 1 );
	}

	/**
	 * Add the submenu, after Malware scan.
	 */
	public function menu(): void {
		add_submenu_page( Page::SLUG, __( 'Vulnerabilities', 'baltoro-secure-my-site' ), __( 'Vulnerabilities', 'baltoro-secure-my-site' ), Monitor::capability(), Page::VULNS, array( $this, 'render' ), 4 );
	}

	/**
	 * A line under an affected plugin on the Plugins screen.
	 *
	 * @param string $file Plugin file.
	 */
	public function plugin_row( $file ): void {
		if ( ! current_user_can( Monitor::capability() ) || ( is_multisite() && Settings::is_network() && ! is_network_admin() ) ) {
			return;
		}
		$item = Monitor::open()[ 'plugin/' . (string) $file ] ?? null;
		if ( null === $item ) {
			return;
		}
		$count = count( $item['flaws'] );
		$text  = sprintf(
			/* translators: 1: plugin version, 2: number of flaws. */
			_n( 'Version %1$s may be affected by %2$d known security flaw.', 'Version %1$s may be affected by %2$d known security flaws.', $count, 'baltoro-secure-my-site' ),
			$item['version'],
			$count
		);
		printf(
			'<tr class="plugin-update-tr%1$s" data-testid="swph-vulns-row"><td colspan="%2$d" class="plugin-update colspanchange"><div class="update-message notice inline notice-error notice-alt"><p>%3$s <a href="%4$s">%5$s</a></p></div></td></tr>',
			$item['active'] ? ' active' : '',
			(int) $this->columns(),
			esc_html( $text . ' ' . self::advice( $item ) ),
			esc_url( Page::url( Page::VULNS ) ),
			esc_html__( 'See the details', 'baltoro-secure-my-site' )
		);
	}

	/**
	 * Columns in the plugins table.
	 */
	private function columns(): int {
		global $wp_list_table;
		return is_object( $wp_list_table ) && method_exists( $wp_list_table, 'get_column_count' ) ? (int) $wp_list_table->get_column_count() : 4;
	}

	/**
	 * What to do about a plugin or theme, in one or two sentences.
	 *
	 * @param array<string,mixed> $item Item from Monitor::open().
	 */
	public static function advice( array $item ): string {
		if ( '' !== $item['update'] && $item['safe'] ) {
			/* translators: %s: version number. */
			return sprintf( __( 'Update to %s, which is not on the list.', 'baltoro-secure-my-site' ), $item['update'] );
		}
		if ( '' !== $item['update'] ) {
			/* translators: %s: version number. */
			return sprintf( __( 'Version %s is available but may be affected too. Update, then ask its developer about a fix, or switch to an alternative.', 'baltoro-secure-my-site' ), $item['update'] );
		}
		$fixed = self::fixed_in( $item['flaws'] );
		if ( '' !== $fixed ) {
			/* translators: %s: version number. */
			return sprintf( __( 'Fixed in version %s, but WordPress isn\'t offering an update yet. Get the new version from its developer.', 'baltoro-secure-my-site' ), $fixed );
		}
		return $item['active']
			? __( 'No update is offered. Ask its developer about a fix, or switch to an alternative.', 'baltoro-secure-my-site' )
			: __( 'No update is offered, and it isn\'t in use here. Delete it if you don\'t need it.', 'baltoro-secure-my-site' );
	}

	/**
	 * The first version known to be free of every listed flaw, or ''.
	 *
	 * @param array<int,array<string,mixed>> $flaws Flaws.
	 */
	private static function fixed_in( array $flaws ): string {
		$fixed = '';
		foreach ( $flaws as $flaw ) {
			if ( '' !== $flaw['fixed'] && ( '' === $fixed || version_compare( $flaw['fixed'], $fixed, '>' ) ) ) {
				$fixed = $flaw['fixed'];
			}
		}
		foreach ( $flaws as $flaw ) {
			if ( '' !== $fixed && Entry::affects( $flaw, $fixed ) ) {
				return '';
			}
		}
		return $fixed;
	}

	/**
	 * Render the page.
	 */
	public function render(): void {
		if ( ! current_user_can( Monitor::capability() ) ) {
			return;
		}
		echo '<div class="wrap swph swph-vulns">' . Help::heading( 'h1', __( 'Vulnerabilities', 'baltoro-secure-my-site' ), 'vulnerable-plugin-alerts', '', 'vulns' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in Help::icon().
		Page::render_flash();
		echo '<p class="swph-lede">' . esc_html__( 'Attackers look for sites that still run a plugin with a flaw that is already public. This page compares the plugins and themes on this site, active or not, with the public CVE List of known flaws, and tells you which ones to update.', 'baltoro-secure-my-site' ) . '</p>';

		$open   = Monitor::open();
		$status = Monitor::status();
		$this->render_summary( $status, $open );
		if ( 'off' !== $status ) {
			$this->render_gaps();
			$this->render_items( $open );
			$this->render_hidden();
		}
		$this->render_about( 'off' !== $status );
		echo '</div>';
	}

	/**
	 * The summary at the top.
	 *
	 * @param string              $status Status from Monitor::status().
	 * @param array<string,array> $open   Affected plugins and themes.
	 */
	private function render_summary( string $status, array $open ): void {
		$connected = Account::is_connected();
		$last      = (int) ( Monitor::state()['accepted_at'] ?? 0 );
		$when      = $last > 0 ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $last ) : '';
		$class     = 'never';
		if ( 'off' === $status ) {
			$headline = __( 'Alerts for known flaws are off', 'baltoro-secure-my-site' );
			if ( ! Monitor::allowed() ) {
				$text = __( 'They are switched off in wp-config.php (SWPH_DISABLE_VULNS or SWPH_DISABLE_REMOTE_RULES).', 'baltoro-secure-my-site' );
			} elseif ( Account::disabled() ) {
				$text = __( 'They need Connect, which is switched off on this site (SWPH_DISABLE_CONNECT in wp-config.php, or the Live Preview demo).', 'baltoro-secure-my-site' );
			} elseif ( $connected ) {
				$text = __( 'Turn them on to download the list once a day and compare it here, on your own site.', 'baltoro-secure-my-site' );
			} else {
				$text = __( 'The list is sent to connected sites. Connect your site, then turn alerts on here.', 'baltoro-secure-my-site' );
			}
		} elseif ( 'waiting' === $status ) {
			$headline = __( 'The list has not been downloaded yet', 'baltoro-secure-my-site' );
			$text     = __( 'It is downloaded once a day. Press Check now to get it straight away.', 'baltoro-secure-my-site' );
		} elseif ( 'found' === $status ) {
			$class = 'found';
			$count = count( $open );
			/* translators: %d: number of plugins and themes. */
			$headline = sprintf( _n( '%d plugin or theme may be affected', '%d plugins and themes may be affected', $count, 'baltoro-secure-my-site' ), $count );
			/* translators: %s: date and time. */
			$text = sprintf( __( 'Compared with the list on %s. Start at the top: the most serious are first.', 'baltoro-secure-my-site' ), $when );
		} elseif ( 'stale' === $status ) {
			$headline = __( 'Nothing found, but the list is old', 'baltoro-secure-my-site' );
			/* translators: %s: date and time. */
			$text = sprintf( __( 'The last list arrived on %s, so newer flaws are missing from it.', 'baltoro-secure-my-site' ), $when );
		} elseif ( 'partial' === $status ) {
			$headline = __( 'Nothing found so far, but not everything was compared', 'baltoro-secure-my-site' );
			$text     = __( 'Something was installed after the last check. Press Check now to compare it too.', 'baltoro-secure-my-site' );
		} else {
			$class  = 'clean';
			$hidden = self::count_flaws( Monitor::open( true ) );
			/* translators: %d: number of flaws. */
			$headline = $hidden > 0 ? sprintf( _n( 'No known flaws besides %d you have hidden', 'No known flaws besides %d you have hidden', $hidden, 'baltoro-secure-my-site' ), $hidden ) : __( 'No known flaws in your plugins and themes', 'baltoro-secure-my-site' );
			/* translators: 1: number of plugins and themes, 2: date and time. */
			$text = sprintf( __( '%1$s plugins and themes compared with the list on %2$s.', 'baltoro-secure-my-site' ), number_format_i18n( Monitor::compared() ), $when );
		}

		echo '<div class="swph-summary swph-mw-status swph-mw-status--' . esc_attr( $class ) . '" data-testid="swph-vulns-status" data-state="' . esc_attr( $status ) . '">';
		echo '<div class="swph-summary__body"><p class="swph-summary__headline">' . esc_html( $headline ) . '</p>';
		echo '<p class="swph-summary__text">' . esc_html( $text ) . '</p></div>';
		echo '<div class="swph-summary__actions">';
		if ( 'off' === $status && Monitor::allowed() && ! Account::disabled() ) {
			if ( $connected ) {
				$this->button( Monitor::SWITCH_ACTION, array( 'on' => '1' ), __( 'Turn on alerts', 'baltoro-secure-my-site' ), 'button button-primary', 'swph-vulns-on' );
			} else {
				printf( '<a class="button button-primary" href="%1$s" data-testid="swph-vulns-connect">%2$s</a>', esc_url( Connect::page_url( Page::VULNS ) ), esc_html__( 'Connect your site', 'baltoro-secure-my-site' ) );
			}
		} elseif ( 'off' !== $status && $connected ) {
			$this->button( Monitor::CHECK_ACTION, array(), __( 'Check now', 'baltoro-secure-my-site' ), 'waiting' === $status ? 'button button-primary' : 'button', 'swph-vulns-check' );
		}
		echo '</div></div>';
	}

	/**
	 * What the page can't vouch for.
	 */
	private function render_gaps(): void {
		$notes = array();
		if ( ! Account::is_connected() ) {
			$notes[] = __( 'This site is not connected any more, so the list is no longer updated. Connect it again on Baltoro Security > Settings.', 'baltoro-secure-my-site' );
		}
		$error = (string) ( Monitor::state()['error'] ?? '' );
		if ( '' !== $error ) {
			$notes[] = Monitor::describe( $error );
		}
		if ( array() !== Monitor::kept() ) {
			$new = Monitor::not_checked();
			if ( array() !== $new ) {
				/* translators: %s: names of plugins and themes. */
				$notes[] = sprintf( __( 'Installed since the last check, so not compared yet: %s.', 'baltoro-secure-my-site' ), self::names( $new ) );
			}
		}
		if ( array() === $notes ) {
			return;
		}
		echo '<div class="notice notice-warning inline swph-mw-gaps" data-testid="swph-vulns-gaps">';
		foreach ( $notes as $note ) {
			echo '<p>' . esc_html( $note ) . '</p>';
		}
		echo '</div>';
	}

	/**
	 * Up to five names, and how many more.
	 *
	 * @param string[] $names Names.
	 */
	private static function names( array $names ): string {
		$shown = implode( ', ', array_slice( $names, 0, 5 ) );
		if ( count( $names ) > 5 ) {
			/* translators: 1: plugin names, 2: number of other plugins. */
			$shown = sprintf( __( '%1$s and %2$d more', 'baltoro-secure-my-site' ), $shown, count( $names ) - 5 );
		}
		return $shown;
	}

	/**
	 * Flaws in a list from Monitor::open().
	 *
	 * @param array<string,array> $items Items.
	 */
	private static function count_flaws( array $items ): int {
		return (int) array_sum( array_map( 'count', array_column( $items, 'flaws' ) ) );
	}

	/**
	 * The affected plugins and themes.
	 *
	 * @param array<string,array> $open Affected plugins and themes.
	 */
	private function render_items( array $open ): void {
		if ( array() === $open ) {
			return;
		}
		echo '<h2>' . esc_html__( 'What to update', 'baltoro-secure-my-site' ) . '</h2>';
		echo '<table class="widefat striped swph-fw-table swph-vulns-table" data-testid="swph-vulns-list"><thead><tr>';
		foreach ( array( __( 'Plugin or theme', 'baltoro-secure-my-site' ), __( 'Known flaws', 'baltoro-secure-my-site' ), __( 'What to do', 'baltoro-secure-my-site' ) ) as $head ) {
			echo '<th scope="col">' . esc_html( $head ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $open as $id => $item ) {
			echo '<tr data-item="' . esc_attr( $id ) . '"><td><strong>' . esc_html( $item['name'] ) . '</strong><br /><span class="description">';
			/* translators: %s: version number. */
			echo esc_html( sprintf( 'theme' === $item['type'] ? __( 'Theme, version %s', 'baltoro-secure-my-site' ) : __( 'Plugin, version %s', 'baltoro-secure-my-site' ), $item['version'] ) );
			echo $item['active'] ? '' : '<br />' . esc_html__( 'Not active', 'baltoro-secure-my-site' );
			echo '</span></td><td>';
			$this->render_flaws( (string) $id, $item, array_slice( $item['flaws'], 0, self::SHOWN ), true );
			$rest = array_slice( $item['flaws'], self::SHOWN );
			if ( array() !== $rest ) {
				/* translators: %d: number of flaws. */
				echo '<details><summary>' . esc_html( sprintf( _n( '%d more', '%d more', count( $rest ), 'baltoro-secure-my-site' ), count( $rest ) ) ) . '</summary>';
				$this->render_flaws( (string) $id, $item, $rest, true );
				echo '</details>';
			}
			echo '</td><td><p>' . esc_html( self::advice( $item ) ) . '</p>';
			if ( '' !== $item['update'] && current_user_can( 'theme' === $item['type'] ? 'update_themes' : 'update_plugins' ) ) {
				/* translators: %s: plugin or theme name. */
				printf( '<a class="button" href="%1$s" aria-label="%2$s">%3$s</a>', esc_url( self_admin_url( 'update-core.php' ) ), esc_attr( sprintf( __( 'Open Updates to update %s', 'baltoro-secure-my-site' ), $item['name'] ) ), esc_html__( 'Open Updates', 'baltoro-secure-my-site' ) );
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * A list of flaws.
	 *
	 * @param string                         $id    Item id.
	 * @param array<string,mixed>            $item  Item.
	 * @param array<int,array<string,mixed>> $flaws Flaws.
	 * @param bool                           $hide  Offer to hide (true) or to list again (false).
	 */
	private function render_flaws( string $id, array $item, array $flaws, bool $hide ): void {
		$levels = array(
			'critical' => array( 'swph-pill--fail', __( 'Critical', 'baltoro-secure-my-site' ) ),
			'high'     => array( 'swph-pill--fail', __( 'High', 'baltoro-secure-my-site' ) ),
			'medium'   => array( 'swph-pill--warn', __( 'Medium', 'baltoro-secure-my-site' ) ),
			'low'      => array( '', __( 'Low', 'baltoro-secure-my-site' ) ),
			'unknown'  => array( '', __( 'Not rated', 'baltoro-secure-my-site' ) ),
		);
		echo '<ul class="swph-vulns-flaws">';
		foreach ( $flaws as $flaw ) {
			$level = $levels[ Entry::severity( $flaw ) ];
			echo '<li data-cve="' . esc_attr( $flaw['cve'] ) . '"><span class="swph-pill ' . esc_attr( $level[0] ) . '">' . esc_html( $level[1] ) . '</span> ';
			if ( $flaw['exploited'] ) {
				echo '<span class="swph-pill swph-pill--fail">' . esc_html__( 'Used in attacks', 'baltoro-secure-my-site' ) . '</span> ';
			}
			echo esc_html( Entry::label( $flaw['kind'] ) );
			echo '<div class="swph-vulns-meta">';
			// Request forgery needs a logged-in victim, so "no account" would mislead.
			if ( $flaw['no_login'] && 'csrf' !== $flaw['kind'] ) {
				echo '<span>' . esc_html__( 'No account needed', 'baltoro-secure-my-site' ) . '</span>';
			}
			if ( '' === $flaw['to'] ) {
				/* translators: %s: version number. */
				echo '<span>' . esc_html( '' === $flaw['from'] ? __( 'Affects every version', 'baltoro-secure-my-site' ) : sprintf( __( 'Affects version %s and later', 'baltoro-secure-my-site' ), $flaw['from'] ) ) . '</span>';
			} elseif ( '' !== $flaw['fixed'] ) {
				/* translators: %s: version number. */
				echo '<span>' . esc_html( sprintf( __( 'Fixed in %s', 'baltoro-secure-my-site' ), $flaw['fixed'] ) ) . '</span>';
			} else {
				/* translators: %s: version number. */
				echo '<span>' . esc_html( sprintf( __( 'Affects versions up to %s', 'baltoro-secure-my-site' ), $flaw['to'] ) ) . '</span>';
			}
			/* translators: %s: CVE number. */
			printf( '<a href="%1$s" target="_blank" rel="noopener noreferrer" aria-label="%2$s">%3$s</a>', esc_url( 'https://www.cve.org/CVERecord?id=' . rawurlencode( $flaw['cve'] ) ), esc_attr( sprintf( __( '%s, details on cve.org (opens in a new tab)', 'baltoro-secure-my-site' ), $flaw['cve'] ) ), esc_html( $flaw['cve'] ) );
			$fields = array(
				'item' => $id,
				'cve'  => $flaw['cve'],
				'hide' => $hide ? '1' : '',
			);
			if ( $hide ) {
				/* translators: 1: CVE number, 2: plugin or theme name. */
				$this->button( Monitor::HIDE_ACTION, $fields, __( 'Hide', 'baltoro-secure-my-site' ), 'button-link', 'swph-vulns-hide', sprintf( __( 'Hide %1$s for %2$s', 'baltoro-secure-my-site' ), $flaw['cve'], $item['name'] ) );
			} else {
				/* translators: 1: CVE number, 2: plugin or theme name. */
				$this->button( Monitor::HIDE_ACTION, $fields, __( 'List it again', 'baltoro-secure-my-site' ), 'button-link', 'swph-vulns-unhide', sprintf( __( 'List %1$s for %2$s again', 'baltoro-secure-my-site' ), $flaw['cve'], $item['name'] ) );
			}
			echo '</div></li>';
		}
		echo '</ul>';
	}

	/**
	 * Flaws the owner hid.
	 */
	private function render_hidden(): void {
		$hidden = Monitor::open( true );
		if ( array() === $hidden ) {
			return;
		}
		$count = self::count_flaws( $hidden );
		/* translators: %d: number of flaws. */
		echo '<details class="swph-done swph-vulns-hidden" data-testid="swph-vulns-hidden"><summary>' . esc_html( sprintf( _n( '%d hidden flaw', '%d hidden flaws', $count, 'baltoro-secure-my-site' ), $count ) ) . '</summary>';
		foreach ( $hidden as $id => $item ) {
			echo '<div class="swph-vulns-hidden__item"><strong>' . esc_html( $item['name'] . ' ' . $item['version'] ) . '</strong>';
			$this->render_flaws( (string) $id, $item, $item['flaws'], false );
			echo '</div>';
		}
		echo '</details>';
	}

	/**
	 * Where the list comes from, what is sent, and the off switch.
	 *
	 * @param bool $on Whether alerts are on.
	 */
	private function render_about( bool $on ): void {
		echo '<h2>' . esc_html__( 'About the list', 'baltoro-secure-my-site' ) . '</h2>';
		echo '<div class="swph-vulns-about"><p>' . esc_html__( 'It is made from the public CVE List and signed by BaltoroTech. It goes by version numbers, so a flaw can be listed that doesn\'t apply to how you use a plugin, and flaws without a CVE number or a clear plugin name are missing. A clean result is good news, not a guarantee.', 'baltoro-secure-my-site' ) . '</p>';
		echo '<p>' . esc_html__( 'Once a day the site downloads the whole list from rules.baltorotech.com and compares it here. The request is signed with your site\'s Connect key and says nothing about your plugins.', 'baltoro-secure-my-site' ) . '</p>';
		$skipped = $on ? Monitor::not_comparable() : array();
		if ( array() !== $skipped ) {
			/* translators: %s: names of plugins and themes. */
			echo '<p data-testid="swph-vulns-skipped">' . esc_html( sprintf( __( 'Can\'t be compared, because they have no version number or no name to look up: %s.', 'baltoro-secure-my-site' ), self::names( $skipped ) ) ) . '</p>';
		}
		echo '<p class="description">' . esc_html__( 'CVE is a registered trademark of The MITRE Corporation. Contains CVE data, copyright The MITRE Corporation; its license is in assets/cve-license.txt in this plugin.', 'baltoro-secure-my-site' ) . '</p>';
		if ( $on ) {
			$this->button( Monitor::SWITCH_ACTION, array( 'on' => '' ), __( 'Turn off alerts', 'baltoro-secure-my-site' ), 'button', 'swph-vulns-off' );
		}
		echo '</div>';
	}

	/**
	 * A one-button form posting to admin-post.php.
	 *
	 * @param string               $action  Action and nonce action.
	 * @param array<string,string> $fields  Hidden fields.
	 * @param string               $label   Button text.
	 * @param string               $classes Button classes.
	 * @param string               $testid  Test id.
	 * @param string               $about   Accessible name, if the text alone is not enough.
	 */
	private function button( string $action, array $fields, string $label, string $classes, string $testid, string $about = '' ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( $action ) . '" />';
		foreach ( $fields as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '" />';
		}
		// No id: the page has many of these forms.
		echo '<input type="hidden" name="_wpnonce" value="' . esc_attr( wp_create_nonce( $action ) ) . '" />';
		printf( '<button type="submit" class="%1$s" data-testid="%2$s"%3$s>%4$s</button></form>', esc_attr( $classes ), esc_attr( $testid ), '' === $about ? '' : ' aria-label="' . esc_attr( $about ) . '"', esc_html( $label ) );
	}
}
