<?php
/**
 * One line of the list of known flaws.
 *
 * @package SWPH
 */

namespace SWPH\Vulns;

defined( 'ABSPATH' ) || exit;

/**
 * An entry is "cve|from|to|inclusive|fixed|score|kind|flags", such as
 * "2026-12345|1.2|2.4.1|1|2.4.2|88|sql|n". An empty "to" means every version
 * from "from" on. It holds no text from the outside:
 * only numbers and codes, each checked here, so nothing in the list can put
 * words or markup on an admin screen.
 */
final class Entry {

	const PATTERN = '/^(?<cve>\d{4}-\d{4,7})\|(?<from>V?)\|(?<to>V?)\|(?<inclusive>[01])\|(?<fixed>V?)\|(?<score>\d{0,3})\|(?<kind>[a-z]{0,10})\|(?<flags>[nx]{0,2})$/D';
	const VERSION = '(?:[0-9][0-9A-Za-z.+_-]{0,29})';

	/**
	 * CVSS scores, times ten, from which a flaw is high or critical.
	 */
	const HIGH     = 70;
	const CRITICAL = 90;

	/**
	 * Read an entry.
	 *
	 * @param mixed $line Line from the list.
	 * @return array{cve:string,from:string,to:string,inclusive:bool,fixed:string,score:int,kind:string,no_login:bool,exploited:bool}|null
	 */
	public static function parse( $line ): ?array {
		if ( ! is_string( $line ) || strlen( $line ) > 160 || 1 !== preg_match( str_replace( 'V', self::VERSION, self::PATTERN ), $line, $m ) ) {
			return null;
		}
		return array(
			'cve'       => 'CVE-' . $m['cve'],
			'from'      => $m['from'],
			'to'        => $m['to'],
			'inclusive' => '1' === $m['inclusive'],
			'fixed'     => $m['fixed'],
			'score'     => min( 100, (int) $m['score'] ),
			'kind'      => $m['kind'],
			'no_login'  => false !== strpos( $m['flags'], 'n' ),
			'exploited' => false !== strpos( $m['flags'], 'x' ),
		);
	}

	/**
	 * Whether a version is in the entry's range.
	 *
	 * @param array<string,mixed> $entry   Entry from parse().
	 * @param string              $version Installed version.
	 */
	public static function affects( array $entry, string $version ): bool {
		$version = self::normal( $version );
		if ( '' === $version || 1 !== preg_match( '/^\d/', $version ) ) {
			return false;
		}
		if ( '' !== $entry['from'] && version_compare( $version, self::normal( $entry['from'] ), '<' ) ) {
			return false;
		}
		if ( '' === $entry['to'] ) {
			return true;
		}
		return version_compare( $version, self::normal( $entry['to'] ), $entry['inclusive'] ? '<=' : '<' );
	}

	/**
	 * A version without a leading "v" or ending zeros, so 2.0 and 2.0.0 are
	 * the same (version_compare() says 2.0 is older). Also before a suffix, as in
	 * 2.0-beta1.
	 *
	 * @param string $version Version.
	 */
	public static function normal( string $version ): string {
		$version = (string) preg_replace( '/^v\.?\s*/i', '', trim( $version ) );
		return (string) preg_replace( '/^(\d+(?:\.\d+)*?)(?:\.0+)+(?=$|[^\d.])/D', '$1', $version );
	}

	/**
	 * Whether an owner should hear about it at once: high or critical, or
	 * known to be used in attacks.
	 *
	 * @param array<string,mixed> $entry Entry.
	 */
	public static function serious( array $entry ): bool {
		return $entry['exploited'] || $entry['score'] >= self::HIGH;
	}

	/**
	 * Severity: critical, high, medium, low or unknown.
	 *
	 * @param array<string,mixed> $entry Entry.
	 */
	public static function severity( array $entry ): string {
		$score = (int) $entry['score'];
		if ( $score >= self::CRITICAL ) {
			return 'critical';
		}
		if ( $score >= self::HIGH ) {
			return 'high';
		}
		if ( $score >= 40 ) {
			return 'medium';
		}
		return $score > 0 ? 'low' : 'unknown';
	}

	/**
	 * What the flaw lets an attacker do, in plain words.
	 *
	 * @param string $kind Kind code (tools/vulns/lib.php has the same list).
	 */
	public static function label( string $kind ): string {
		$labels = array(
			'xss'      => __( 'Can put harmful scripts on your pages (cross-site scripting)', 'baltoro-secure-my-site' ),
			'sql'      => __( 'Can read or change your database (SQL injection)', 'baltoro-secure-my-site' ),
			'csrf'     => __( 'Can trick a logged-in user into changing something (request forgery)', 'baltoro-secure-my-site' ),
			'access'   => __( 'Lets people do or see things they shouldn\'t (missing permission check)', 'baltoro-secure-my-site' ),
			'admin'    => __( 'Can give an account more powers than it should have', 'baltoro-secure-my-site' ),
			'login'    => __( 'Can get past a login or identity check', 'baltoro-secure-my-site' ),
			'upload'   => __( 'Can upload harmful files', 'baltoro-secure-my-site' ),
			'code'     => __( 'Can run code on your server', 'baltoro-secure-my-site' ),
			'object'   => __( 'Can load harmful PHP objects (object injection)', 'baltoro-secure-my-site' ),
			'file'     => __( 'Can reach files it shouldn\'t', 'baltoro-secure-my-site' ),
			'info'     => __( 'Can reveal private information', 'baltoro-secure-my-site' ),
			'ssrf'     => __( 'Can make your server send requests elsewhere (request forgery)', 'baltoro-secure-my-site' ),
			'redirect' => __( 'Can send visitors to another site', 'baltoro-secure-my-site' ),
		);
		return $labels[ $kind ] ?? __( 'Security flaw', 'baltoro-secure-my-site' );
	}
}
