<?php
/**
 * Creates an empty "wordpress" database with PHP's mysqli, so the QA jobs don't
 * need the mysql command-line client (`wp db create` does). Any database left
 * by an earlier job on the same runner is dropped first.
 *
 * Usage: php tests/qa/create-db.php [host:port]
 *
 * @package SWPH
 */

$host = $argv[1] ?? '127.0.0.1:3306';
list( $name, $port ) = array_pad( explode( ':', $host, 2 ), 2, '3306' );
mysqli_report( MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT );
for ( $i = 0; ; $i++ ) {
	try {
		$db = new mysqli( $name, 'root', 'root', '', (int) $port );
		break;
	} catch ( mysqli_sql_exception $e ) {
		if ( $i >= 30 ) {
			fwrite( STDERR, 'Could not reach MySQL at ' . $host . ': ' . $e->getMessage() . "\n" );
			exit( 1 );
		}
		sleep( 2 );
	}
}
$db->query( 'DROP DATABASE IF EXISTS wordpress' );
$db->query( 'CREATE DATABASE wordpress CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci' );
echo "Database wordpress created.\n";
