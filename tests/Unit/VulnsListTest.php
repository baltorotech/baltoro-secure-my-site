<?php
namespace SWPH\Tests\Unit;

use SWPH\Tests\TestCase;
use SWPH\Vulns\Entry;
use SWPH\Vulns\ListFile;

class VulnsListTest extends TestCase {

	const NOW = 1800000000;

	/** @var string */
	private $secret;

	/** @var array<string,string> */
	private $keys;

	protected function set_up() {
		parent::set_up();
		$pair         = sodium_crypto_sign_seed_keypair( str_repeat( 'a', 32 ) );
		$this->secret = sodium_crypto_sign_secretkey( $pair );
		$this->keys   = array( 'k1' => sodium_crypto_sign_publickey( $pair ) );
	}

	/** A signed list, with parts replaced. */
	private function file( array $change = array(), string $prefix = ListFile::PREFIX, ?string $packed = null ): string {
		$payload = array_merge(
			array(
				'format'     => 1,
				'issued_at'  => self::NOW - 60,
				'expires_at' => self::NOW + DAY_IN_SECONDS,
				'plugins'    => array( 'one' => array( '2026-1000||2.0|0|2.0|98|sql|n' ) ),
				'themes'     => array(),
			),
			$change
		);
		$packed  = $packed ?? gzencode( json_encode( $payload ) );
		return json_encode(
			array(
				'format'  => 1,
				'key'     => 'k1',
				'payload' => base64_encode( $packed ),
				'sig'     => base64_encode( sodium_crypto_sign_detached( $prefix . $packed, $this->secret ) ),
			)
		);
	}

	private function code( string $file, array $state = array() ): string {
		return ListFile::verify( $file, $this->keys, $state, self::NOW, array( 'k0', 'k1' ) )['code'];
	}

	public function test_a_good_list_is_accepted_and_retires_older_keys(): void {
		$result = ListFile::verify( $this->file(), $this->keys, array(), self::NOW, array( 'k0', 'k1' ) );
		$this->assertTrue( $result['ok'] );
		$this->assertSame( array( 'k0' ), $result['revoke'] );
		$this->assertArrayHasKey( 'one', $result['payload']['plugins'] );
	}

	public function test_a_changed_or_foreign_file_is_refused(): void {
		$file            = json_decode( $this->file(), true );
		$other           = json_decode( $this->file( array( 'themes' => array( 'two' => array() ) ) ), true );
		$file['payload'] = $other['payload'];
		$this->assertSame( 'bad_signature', $this->code( json_encode( $file ) ) );

		$this->assertSame( 'bad_signature', $this->code( $this->file( array(), '' ) ) );
		$this->assertSame( 'bad_signature', $this->code( $this->file( array(), "bsms-rules-v1\n" ) ), 'a rule feed is not a list' );
		$this->assertSame( 'bad_envelope', $this->code( 'nonsense' ) );
		$this->assertSame( 'bad_envelope', $this->code( '[]' ) );
		$this->assertSame( 'unknown_key', $this->code( str_replace( '"k1"', '"k9"', $this->file() ) ) );
		$this->assertSame( 'revoked_key', $this->code( $this->file(), array( 'revoked' => array( 'k1' ) ) ) );
	}

	public function test_old_and_future_lists_are_refused(): void {
		$this->assertSame( 'expired', $this->code( $this->file( array( 'expires_at' => self::NOW ) ) ) );
		$this->assertSame( 'from_future', $this->code( $this->file( array( 'issued_at' => self::NOW + 2 * DAY_IN_SECONDS ) ) ) );
		$this->assertSame( 'rollback', $this->code( $this->file(), array( 'serials' => array( 'k1' => self::NOW - 59 ) ) ) );
		$this->assertSame( 'ok', $this->code( $this->file(), array( 'serials' => array( 'k1' => self::NOW - 60 ) ) ), 'the same list again' );
	}

	public function test_broken_payloads_are_refused_even_when_signed(): void {
		$this->assertSame( 'bad_payload', $this->code( $this->file( array( 'format' => 2 ) ) ) );
		$this->assertSame( 'bad_payload', $this->code( $this->file( array( 'plugins' => 'x' ) ) ) );
		$this->assertSame( 'bad_payload', $this->code( $this->file( array( 'issued_at' => '1' ) ) ) );
		$this->assertSame( 'bad_payload', $this->code( $this->file( array(), ListFile::PREFIX, 'not gzip' ) ) );
	}

	public function test_huge_files_are_refused(): void {
		$this->assertSame( 'too_big', $this->code( str_repeat( ' ', ListFile::MAX_BYTES + 1 ) ) );
		$before = memory_get_peak_usage();
		$this->assertSame( 'bad_envelope', $this->code( '[' . rtrim( str_repeat( '[0],', 700000 ), ',' ) . ']' ), 'nested arrays, not signed' );
		$this->assertLessThan( 20 * MB_IN_BYTES, memory_get_peak_usage() - $before );
		$bomb = gzencode( str_repeat( ' ', 2 * ListFile::MAX_UNPACKED ) . '{"format":1,"issued_at":1,"expires_at":1,"plugins":{},"themes":{}}' );
		$this->assertSame( 'bad_payload', $this->code( $this->file( array(), ListFile::PREFIX, $bomb ) ), 'small file, huge once unpacked' );
	}

	public function test_entries_with_anything_unexpected_are_dropped(): void {
		$this->assertNotNull( Entry::parse( '2026-12345|1.2|2.4.1|1|2.4.2|88|sql|nx' ) );
		foreach ( array( '', null, array(), '2026-1||2|0|2|98|sql|n', '2026-1000||2|0|2|98|sql|n|', '2026-1000||<b>|0||98|sql|n', '2026-1000||2|2||98|sql|n', "2026-1000||2|0|2|98|sql|n\n", '2026-1000||2|0|2|98|SQL|n', '2026-1000||2|0|2|98|sql|z' ) as $line ) {
			$this->assertNull( Entry::parse( $line ), var_export( $line, true ) );
		}
	}

	/** @dataProvider ranges */
	public function test_versions( string $line, string $version, bool $affected ): void {
		$this->assertSame( $affected, Entry::affects( Entry::parse( $line ), $version ) );
	}

	public static function ranges(): array {
		$below = '2026-1000|1.5|2.0|0|2.0|98|sql|n';
		$upto  = '2026-1000||2.0|1||98|sql|n';
		return array(
			'before the first'       => array( $below, '1.4.9', false ),
			'first'                  => array( $below, '1.5', true ),
			'first, longer'          => array( $below, '1.5.0', true ),
			'inside'                 => array( $below, '1.10', true ),
			'fixed'                  => array( $below, '2.0', false ),
			'fixed, longer'          => array( $below, '2.0.0', false ),
			'last affected'          => array( $upto, '2.0', true ),
			'last affected, longer'  => array( $upto, '2.0.0', true ),
			'last affected, shorter' => array( $upto, '2', true ),
			'after the last'         => array( $upto, '2.0.1', false ),
			'with a v'               => array( $upto, 'v1.0', true ),
			'pre-release of a fix'   => array( $below, '2.0-beta1', true ),
			'every version'          => array( '2026-1000|||1||98|sql|n', '9.9', true ),
			'every version from'     => array( '2026-1000|2.0||1||98|sql|n', '1.9', false ),
			'no version'             => array( $upto, '', false ),
			'a word'                 => array( $upto, 'trunk', false ),
		);
	}

	public function test_severity(): void {
		$of = static function ( string $score, string $flags = '' ): array {
			return Entry::parse( "2026-1000||2|0|2|$score|sql|$flags" );
		};
		$this->assertSame( array( 'critical', 'high', 'medium', 'low', 'unknown' ), array_map( array( Entry::class, 'severity' ), array( $of( '90' ), $of( '70' ), $of( '40' ), $of( '10' ), $of( '' ) ) ) );
		$this->assertTrue( Entry::serious( $of( '70' ) ) );
		$this->assertFalse( Entry::serious( $of( '69', 'n' ) ) );
		$this->assertTrue( Entry::serious( $of( '', 'x' ) ), 'used in attacks' );
	}
}
