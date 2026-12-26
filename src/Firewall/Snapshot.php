<?php
/**
 * The parts of a request the firewall looks at.
 *
 * @package SWPH
 */

namespace SWPH\Firewall;

// No direct-access guard: this file only declares a class, and extended
// protection loads it before WordPress, when ABSPATH is not defined yet.

/**
 * Takes one copy of the request as PHP received it, before WordPress adds
 * slashes to it, so the firewall sees what an attacker sent.
 *
 * Values are flattened, so user[email] => "x" becomes one entry. Top-level
 * password fields (pwd, pass1, password, account_password and the like) are
 * left out: a strong password can look like an attack, and the firewall has
 * no reason to read one. Nested values are always read.
 *
 * Needs no WordPress functions.
 */
final class Snapshot {

	/**
	 * Largest body read here, in bytes: JSON, and forms PHP leaves unread.
	 * A bigger one is marked in "limits", so a rule can stop it.
	 */
	const MAX_BODY = 8388608;

	/**
	 * Most values taken from one part of the request. PHP's own
	 * max_input_vars (1000 by default) is usually lower, but does not count
	 * JSON. A request with more is marked in "limits".
	 */
	const MAX_VALUES = 20000;

	/**
	 * Most uploaded files whose contents are looked at, and how many bytes of
	 * the start and of the end of each.
	 */
	const MAX_FILES  = 20;
	const FILE_BYTES = 8192;

	/**
	 * Build the snapshot.
	 *
	 * @param array<string,mixed> $server  $_SERVER.
	 * @param array<string,mixed> $get     $_GET.
	 * @param array<string,mixed> $post    $_POST.
	 * @param array<string,mixed> $cookies $_COOKIE.
	 * @param string|null         $input   Raw body, or null to read php://input. Used only when $post is empty.
	 * @param array<string,mixed> $files   $_FILES.
	 * @return array<string,mixed>
	 */
	public static function build( array $server, array $get, array $post, array $cookies, ?string $input = null, array $files = array() ): array {
		$uri   = is_string( $server['REQUEST_URI'] ?? null ) ? $server['REQUEST_URI'] : '/';
		$query = strpos( $uri, '?' );
		$path  = rawurldecode( false === $query ? $uri : substr( $uri, 0, $query ) );

		$limits = '';
		$body   = self::flatten( $post );
		// PHP reads a JSON body sent as a form into one odd field name.
		if ( array() === $post || preg_match( '/^[\s_\[]*[{\["]/', (string) key( $post ) ) ) {
			$raw = self::raw( $server, $input );
			if ( strlen( $raw['text'] ) > self::MAX_BODY ) {
				$limits = 'size';
			} elseif ( '' !== $raw['text'] ) {
				self::parse( $raw['text'], $raw['type'], $body );
			}
		}
		$query_values = self::flatten( $get );
		self::open_json( $body );
		self::open_json( $query_values );
		if ( count( $body ) > self::MAX_VALUES || count( $query_values ) > self::MAX_VALUES ) {
			$limits = 'values';
		}

		$creds = self::credentials( $server, $get );
		$auth  = $creds;
		foreach ( array_keys( $cookies ) as $name ) {
			if ( 0 === strpos( (string) $name, 'wordpress_logged_in_' ) ) {
				$auth = true;
			}
		}

		return array(
			'method'   => is_string( $server['REQUEST_METHOD'] ?? null ) ? strtoupper( $server['REQUEST_METHOD'] ) : 'GET',
			'path'     => $path,
			'uri'      => $uri,
			'query'    => $query_values,
			'body'     => $body,
			'cookies'  => self::flatten( $cookies ),
			'ua'       => is_string( $server['HTTP_USER_AGENT'] ?? null ) ? $server['HTTP_USER_AGENT'] : '',
			'referer'  => is_string( $server['HTTP_REFERER'] ?? null ) ? $server['HTTP_REFERER'] : '',
			// Sent with a login cookie or credentials: WordPress decides later who it is.
			'auth'     => $auth,
			// Credentials other than a cookie, which WordPress checks only once it serves the REST API.
			'creds'    => $creds,
			// "size" or "values" when part of the request was too big to read, else empty.
			'limits'   => $limits,
			// Uploaded files: the names the visitor gave them, and the start and end of each.
			'files'    => self::flatten( self::upload_part( $files, 'name' ), 'file' ),
			'filedata' => self::file_data( $files ),
		);
	}

	/**
	 * Add the values inside fields that hold JSON, one level deep, as many
	 * plugins send their settings that way.
	 *
	 * @param array<string,string> $values Collected values.
	 */
	private static function open_json( array &$values ): void {
		foreach ( $values as $name => $value ) {
			if ( strlen( $value ) > 1 && self::looks_json( $value ) ) {
				$json = json_decode( $value, true );
				if ( is_array( $json ) ) {
					self::flatten( $json, (string) $name, $values );
				}
			}
		}
	}

	/**
	 * One part of $_FILES, such as every name, by field.
	 *
	 * @param array<string,mixed> $files $_FILES.
	 * @param string              $part  "name" or "tmp_name".
	 * @return array<string,mixed>
	 */
	private static function upload_part( array $files, string $part ): array {
		$out = array();
		foreach ( $files as $field => $file ) {
			if ( is_array( $file ) && isset( $file[ $part ] ) ) {
				$out[ $field ] = $file[ $part ];
			}
		}
		return $out;
	}

	/**
	 * The start and end of each uploaded file. Only used to log, because a
	 * photo can carry anything in its description.
	 *
	 * @param array<string,mixed> $files $_FILES.
	 * @return array<string,string>
	 */
	private static function file_data( array $files ): array {
		$out = array();
		foreach ( array_slice( self::flatten( self::upload_part( $files, 'tmp_name' ), 'file' ), 0, self::MAX_FILES, true ) as $name => $path ) {
			// Quiet, because open_basedir can put the upload folder out of reach.
			// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged
			if ( '' === $path || ! @is_uploaded_file( $path ) || ! @is_readable( $path ) ) {
				continue;
			}
			$size = (int) @filesize( $path );
			// phpcs:disable WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- A local upload, before WordPress loads.
			$text = (string) @file_get_contents( $path, false, null, 0, self::FILE_BYTES );
			if ( $size > self::FILE_BYTES ) {
				$text .= "\n" . @file_get_contents( $path, false, null, max( self::FILE_BYTES, $size - self::FILE_BYTES ) );
			}
			// phpcs:enable
			$out[ $name ] = $text;
		}
		return $out;
	}

	/**
	 * The body of a request whose fields PHP did not read: JSON, and forms
	 * sent with PUT, PATCH or DELETE, which the REST API reads itself. The
	 * method is not checked, because the REST API lets a request rename it.
	 *
	 * The types follow WP_REST_Request: a content type without a slash counts
	 * as none, and a body without a type is a form.
	 *
	 * @param array<string,mixed> $server $_SERVER.
	 * @param string|null         $input  Raw body, or null to read php://input.
	 * @return array{text:string,type:string} Up to one byte over the limit, and "json", "form" or "other".
	 */
	private static function raw( array $server, ?string $input ): array {
		$media = is_string( $server['CONTENT_TYPE'] ?? null ) ? strtolower( trim( explode( ';', $server['CONTENT_TYPE'] )[0] ) ) : '';
		if ( false === strpos( $media, '/' ) || 'application/x-www-form-urlencoded' === $media ) {
			$type = 'form';
		} else {
			$type = false !== strpos( $media, 'json' ) ? 'json' : 'other';
		}
		if ( null === $input ) {
			$input = (string) file_get_contents( 'php://input', false, null, 0, self::MAX_BODY + 1 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reads the request body, not a file.
		}
		return array(
			// Files, XML and the like are not read, unless they look like JSON.
			'text' => 'other' === $type && ! self::looks_json( $input ) ? '' : $input,
			'type' => $type,
		);
	}

	/**
	 * Whether a body starts like a JSON object or list.
	 *
	 * @param string $text Raw body.
	 */
	private static function looks_json( string $text ): bool {
		$first = substr( $text, strspn( $text, " \t\r\n\v\0" ), 1 );
		return '{' === $first || '[' === $first;
	}

	/**
	 * Add the values in a raw body. Plugins often read JSON without checking
	 * the content type, so a form that looks like JSON is read both ways.
	 *
	 * @param string               $text Raw body.
	 * @param string               $type "json", "form" or "other".
	 * @param array<string,string> $out  Collected values.
	 */
	private static function parse( string $text, string $type, array &$out ): void {
		if ( 'form' === $type ) {
			$fields = array();
			// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Warns past max_input_vars, where the REST API stops reading too.
			@parse_str( $text, $fields );
			self::flatten( $fields, '', $out );
		}
		if ( 'json' === $type || self::looks_json( $text ) ) {
			$json = json_decode( $text, true );
			if ( is_array( $json ) ) {
				self::flatten( $json, '', $out );
			} elseif ( 'json' === $type ) {
				$out[''] = $text;
			}
		}
	}

	/**
	 * Whether the request carries credentials other than a login cookie: an
	 * Authorization header (Basic, Bearer, application passwords) or
	 * WooCommerce REST API keys in the query string.
	 *
	 * @param array<string,mixed> $server $_SERVER.
	 * @param array<string,mixed> $get    $_GET.
	 */
	public static function credentials( array $server, array $get ): bool {
		return isset( $server['PHP_AUTH_USER'] ) || isset( $server['HTTP_AUTHORIZATION'] ) || isset( $server['REDIRECT_HTTP_AUTHORIZATION'] ) || isset( $get['consumer_key'] );
	}

	/**
	 * Flatten nested values into name => string, leaving out password fields.
	 *
	 * Two values never share a name, or one could hide the other: "%", "["
	 * and "]" inside a key are encoded, an empty key becomes "%", and a name
	 * used twice gets a "%" at its end.
	 *
	 * @param array<mixed,mixed>   $values Values.
	 * @param string               $prefix Name of the parent.
	 * @param array<string,string> $out  Collected values.
	 * @return array<string,string>
	 */
	public static function flatten( array $values, string $prefix = '', array &$out = array() ): array {
		foreach ( $values as $key => $value ) {
			if ( count( $out ) > self::MAX_VALUES ) {
				break; // One over the limit, so build() can tell.
			}
			$part = '' === $key ? '%' : strtr(
				(string) $key,
				array(
					'%' => '%25',
					'[' => '%5B',
					']' => '%5D',
				)
			);
			$name = '' === $prefix ? $part : $prefix . '[' . $part . ']';
			// Only top-level password fields are left out. Nested values are
			// always read, so a password-like name can't hide anything.
			if ( is_array( $value ) ) {
				self::flatten( $value, $name, $out );
			} elseif ( is_scalar( $value ) && ! ( '' === $prefix && self::secret( (string) $key ) ) ) {
				$value = (string) $value;
				while ( isset( $out[ $name ] ) && $out[ $name ] !== $value ) {
					$name .= '%';
				}
				$out[ $name ] = $value;
			}
		}
		return $out;
	}

	/**
	 * Whether a field holds a password, which the firewall never reads.
	 *
	 * @param string $name Field name.
	 */
	public static function secret( string $name ): bool {
		return (bool) preg_match( '/^(?:pwd|pass[12]?|user_pass|post_password|(?:[a-z]+_)?pass(?:word|wd|phrase)(?:_?\d|_?current|_?confirm|_?new|_?again)?(?:[-_]\d{1,6})?)$/i', $name );
	}
}
