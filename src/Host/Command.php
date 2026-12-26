<?php
/**
 * WP-CLI commands for web hosts.
 *
 * @package SWPH
 */

namespace SWPH\Host;

defined( 'ABSPATH' ) || exit;

/**
 * Sets up Baltoro Secure My Site from the command line.
 */
final class Command {

	/**
	 * What each result means.
	 */
	const TEXT = array(
		'done'                  => 'This site is set up.',
		'waiting'               => 'This site is set up, except for the parts listed as waiting. Run the command again later to finish them.',
		'already'               => 'This site was already set up. Nothing was changed.',
		'planned'               => 'Dry run: nothing was changed.',
		'skipped'               => 'Skipped. Nothing was changed.',
		'undone'                => 'The setup was undone.',
		'failed'                => 'The setup did not finish.',
		'not_set_up'            => 'This site was not set up with this command.',
		'multisite'             => 'This is a multisite network. Set it up from the network admin area.',
		'recovery_mode'         => 'Recovery mode is on in wp-config.php.',
		'other_security_plugin' => 'Another security plugin is active.',
		'in_use'                => 'Someone has already set up this plugin on this site.',
		'owner_uses_it'         => 'The site owner uses the plugin now, so its protections stay on. They can change them in wp-admin.',
		'site_not_working'      => 'The home page or login page shows a server error, so nothing was changed.',
		'site_got_worse'        => 'The home page or login page stopped working after the setup.',
	);

	/**
	 * Register the commands.
	 */
	public static function register(): void {
		\WP_CLI::add_command( 'baltoro', self::class );
	}

	/**
	 * Sets up this site with settings that are safe for a customer's site.
	 *
	 * Turns on the firewall, a weekly malware scan, XML-RPC limits, hidden
	 * usernames, security headers and .htaccess rules, and turns off the file
	 * editor. Loads the site before and after, and undoes everything if a page
	 * stopped working. Skips sites that someone has already set up, multisite
	 * networks, and sites with another security plugin. Sends nothing about the
	 * site to anyone.
	 *
	 * Run it as the user who owns the site's files, not as root.
	 *
	 * ## OPTIONS
	 *
	 * [--server=<server>]
	 * : The web server, which decides whether .htaccess rules are added. "auto" reads it from the site's own answer.
	 * ---
	 * default: auto
	 * options:
	 *   - auto
	 *   - apache
	 *   - litespeed
	 *   - none
	 * ---
	 *
	 * [--require-2fa]
	 * : Make two-factor login compulsory for administrators after 7 days. Only for sites that can send email.
	 *
	 * [--dry-run]
	 * : Show what would be turned on, and change nothing.
	 *
	 * [--format=<format>]
	 * : How to print the result.
	 * ---
	 * default: text
	 * options:
	 *   - text
	 *   - json
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp baltoro setup --dry-run
	 *     wp baltoro setup --server=litespeed
	 *
	 * @param string[]             $args  Not used.
	 * @param array<string,string> $assoc Options.
	 */
	public function setup( $args, $assoc ): void {
		$this->not_root();
		$this->show(
			Setup::run(
				array(
					'server'      => (string) ( $assoc['server'] ?? 'auto' ),
					'require_2fa' => ! empty( $assoc['require-2fa'] ),
					'dry_run'     => ! empty( $assoc['dry-run'] ),
				)
			),
			$assoc
		);
	}

	/**
	 * Undoes the setup on this site, unless the owner has started using the plugin.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : How to print the result.
	 * ---
	 * default: text
	 * options:
	 *   - text
	 *   - json
	 * ---
	 *
	 * @param string[]             $args  Not used.
	 * @param array<string,string> $assoc Options.
	 */
	public function undo( $args, $assoc ): void {
		$this->not_root();
		$this->show( Setup::undo(), $assoc );
	}

	/**
	 * Shows whether this site was set up with this command, and what still waits.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : How to print the result.
	 * ---
	 * default: text
	 * options:
	 *   - text
	 *   - json
	 * ---
	 *
	 * @param string[]             $args  Not used.
	 * @param array<string,string> $assoc Options.
	 */
	public function status( $args, $assoc ): void {
		$this->show( Setup::status(), $assoc );
	}

	/**
	 * Refuse to run as root: files written by root would be out of the owner's
	 * reach, and a customer's site must not run its code with root's powers.
	 */
	private function not_root(): void {
		if ( function_exists( 'posix_geteuid' ) && 0 === posix_geteuid() ) {
			\WP_CLI::error( 'Run this as the user who owns the site\'s files, not as root.' );
		}
	}

	/**
	 * Print a result, and end with 1 if the setup failed or was undone because a page broke.
	 *
	 * @param array<string,mixed>  $result Result from Setup.
	 * @param array<string,string> $assoc  Options.
	 */
	private function show( array $result, array $assoc ): void {
		$bad = 'failed' === $result['status'] || 'site_got_worse' === $result['reason'];
		if ( 'json' === ( $assoc['format'] ?? 'text' ) ) {
			// One line with a fixed start, so a script can find it among other plugins' output.
			\WP_CLI::line( 'BALTORO ' . wp_json_encode( $result ) );
		} else {
			\WP_CLI::line( self::TEXT[ $result['status'] ] ?? $result['status'] );
			if ( '' !== $result['reason'] ) {
				\WP_CLI::line( self::TEXT[ $result['reason'] ] ?? 'Reason: ' . $result['reason'] );
			}
			foreach ( array(
				'applied' => 'planned' === $result['status'] ? 'Would turn on' : 'Turned on',
				'waiting' => 'Waiting',
			) as $key => $label ) {
				if ( array() !== $result[ $key ] ) {
					\WP_CLI::line( $label . ': ' . implode( ', ', $result[ $key ] ) );
				}
			}
			if ( in_array( 'firewall', $result['waiting'], true ) ) {
				\WP_CLI::line( 'The firewall is watching, not blocking: the site could not load its own pages to test it, or one was blocked. This is normal until the domain points to this server.' );
			}
			if ( in_array( 'files', $result['waiting'], true ) ) {
				\WP_CLI::line( 'The .htaccess rules were not added. If this server reads .htaccess, run the command again with --server=apache or --server=litespeed once the site loads.' );
			}
		}
		if ( $bad ) {
			\WP_CLI::halt( 1 );
		}
	}
}
