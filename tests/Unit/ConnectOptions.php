<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Functions;

/**
 * Keeps WordPress options in memory for the Connect tests, single site.
 */
trait ConnectOptions {

	/** @var array<string,mixed> */
	protected $options = array();

	protected function stub_options(): void {
		$this->options = array();
		$options       = &$this->options;
		$get           = static function ( $name, $fallback = false ) use ( &$options ) {
			return array_key_exists( $name, $options ) ? $options[ $name ] : $fallback;
		};
		$set           = static function ( $name, $value ) use ( &$options ) {
			$options[ $name ] = $value;
			return true;
		};
		Functions\when( 'get_site_option' )->alias( $get );
		Functions\when( 'get_option' )->alias( $get );
		Functions\when( 'update_site_option' )->alias( $set );
		Functions\when( 'update_option' )->alias( $set );
		Functions\when( 'add_option' )->alias(
			static function ( $name, $value ) use ( &$options ) {
				$options[ $name ] = $value;
				return true;
			}
		);
		Functions\when( 'delete_site_option' )->alias(
			static function ( $name ) use ( &$options ) {
				unset( $options[ $name ] );
				return true;
			}
		);
		Functions\when( 'is_multisite' )->justReturn( false );
		Functions\when( '__' )->returnArg();
		Functions\when( 'wp_json_encode' )->alias( 'json_encode' );
		Functions\when( 'wp_parse_url' )->alias( 'parse_url' );
	}

	/** A well-formed connected account. */
	protected function connect_account( array $extra = array() ): void {
		$this->options['swph_connect'] = array_merge(
			array(
				'site_id' => 'AbCdEfGhIjKlMnOpQrStUv',
				'secret'  => 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=',
				'name'    => 'Sam Owner',
				'email'   => 'sam@example.com',
			),
			$extra
		);
	}
}
