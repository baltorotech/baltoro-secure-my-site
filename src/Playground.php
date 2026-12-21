<?php
/**
 * Detects the WordPress Playground demo used by the Live Preview button.
 *
 * @package SWPH
 */

namespace SWPH;

defined( 'ABSPATH' ) || exit;

/**
 * WordPress Playground runs PHP in the visitor's browser. It has no web server
 * rules, sends no email, and ships a modified copy of WordPress with open file
 * permissions. Those are facts about the sandbox, not about a real site, so a
 * few score checks are shown as "not checked in this demo" instead of as
 * problems. Only what is displayed changes: every protection still runs.
 */
final class Playground {

	/**
	 * Whether this request runs in WordPress Playground.
	 */
	public static function is(): bool {
		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '';

		// No filter on purpose: a hook here would let any plugin hide the core file
		// and permission checks on a real site.
		return 'PHP.wasm' === $software;
	}
}
