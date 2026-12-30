<?php
namespace SWPH\Tests\Unit;

use Brain\Monkey\Actions;
use Brain\Monkey\Filters;
use Brain\Monkey\Functions;
use SWPH\Admin\ActivityPage;
use SWPH\Log\ContentWatch;
use SWPH\Log\Events;
use SWPH\Log\LegacyPro;
use SWPH\Log\Recorder;
use SWPH\Log\SiteWatch;
use SWPH\Log\Store;
use SWPH\Log\Upkeep;
use SWPH\Tests\TestCase;

/**
 * The activity log's pure parts: labels, lanes, retention, filters, CSV cells
 * and living next to Pro 1.0.
 */
class ActivityLogTest extends TestCase {

	/**
	 * Stored longer history.
	 *
	 * @var mixed
	 */
	private $held = false;

	protected function set_up() {
		parent::set_up();
		$this->held = false;
		Functions\stubTranslationFunctions();
		Functions\when( 'get_site_option' )->alias(
			function () {
				return $this->held;
			}
		);
		Functions\when( 'update_site_option' )->alias(
			function ( $name, $value ) {
				$this->held = $value;
				return true;
			}
		);
	}

	public function test_every_recorded_event_has_a_label_and_a_known_group() {
		$source = file_get_contents( dirname( __DIR__, 2 ) . '/src/Log/Recorder.php' ) . file_get_contents( dirname( __DIR__, 2 ) . '/src/Admin/ActivityPage.php' ) . file_get_contents( dirname( __DIR__, 2 ) . '/src/Log/Upkeep.php' ) . file_get_contents( dirname( __DIR__, 2 ) . '/src/Log/SiteWatch.php' ) . file_get_contents( dirname( __DIR__, 2 ) . '/src/Log/ContentWatch.php' );
		preg_match_all( "/'((?:login|2fa|user|approval|plugin|theme|core|settings|config|site|scan|export|log|content|media|comment|menu)\.[a-z_]+)'/", $source, $m );
		$this->assertContains( 'log.exported', $m[1] );
		$labels = Events::labels();
		foreach ( array_unique( $m[1] ) as $event ) {
			$this->assertArrayHasKey( $event, $labels, $event );
		}
		foreach ( array_keys( $labels ) as $event ) {
			$this->assertArrayHasKey( strtok( $event, '.' ), Events::groups(), $event );
		}
	}

	/**
	 * @dataProvider scans
	 */
	public function test_a_finished_scan_says_where_it_found_something( array $context, string $text ) {
		$this->assertSame( $text, Events::detail( array( 'event' => 'scan.finished', 'context' => $context ) ) );
	}

	public function test_a_scan_with_only_uncertain_findings_is_not_logged_as_clean() {
		Functions\when( 'get_site_option' )->justReturn( array() );
		$row   = static function ( $severity ) {
			return array( 'key' => $severity, 'mark' => 'm', 'severity' => $severity );
		};
		$state = array(
			'trigger'    => 'manual',
			'rows'       => array( $row( 'medium' ) ),
			'found'      => array(),
			'unreadable' => 1,
			'db'         => array( 'total' => 3, 'gaps' => array() ),
		);
		$this->assertSame( array( 'found' => 0, 'rows' => 0, 'minor' => 3, 'gaps' => 1, 'trigger' => 'manual' ), SiteWatch::scan_context( array(), $state ) );
		$state['rows'][] = $row( 'critical' );
		$this->assertSame( array( 'found' => 0, 'rows' => 1, 'minor' => 2, 'gaps' => 1, 'trigger' => 'manual' ), SiteWatch::scan_context( array(), $state ) );
	}

	public static function scans() {
		return array(
			'before 1.3.2'  => array( array( 'found' => 0 ), 'Nothing found' ),
			'nothing'       => array( array( 'found' => 0, 'rows' => 0, 'gaps' => 0 ), 'Nothing found' ),
			'database only' => array( array( 'found' => 0, 'rows' => 2, 'gaps' => 0 ), '2 suspicious places in the database' ),
			'both, and gaps' => array( array( 'found' => 1, 'rows' => 1, 'gaps' => 2 ), '1 suspicious file · 1 suspicious place in the database · Not everything could be checked' ),
			'only minor'    => array( array( 'found' => 0, 'rows' => 0, 'minor' => 1, 'gaps' => 0 ), '1 other finding to review' ),
			'only gaps'     => array( array( 'found' => 0, 'rows' => 0, 'gaps' => 1 ), 'Nothing found · Not everything could be checked' ),
		);
	}

	/**
	 * @dataProvider lanes
	 */
	public function test_what_outsiders_can_repeat_never_shares_a_limit_with_evidence( $lane, $row ) {
		$this->assertSame( $lane, Events::lane( $row ) );
		$this->assertArrayHasKey( $lane, Store::LANES );
	}

	public static function lanes() {
		$own = array(
			'user_id'     => 7,
			'object_type' => 'user',
			'object_id'   => '7',
			'severity'    => 'warning',
		);
		return array(
			array( 'noise', array( 'event' => 'login.failed', 'severity' => 'warning' ) ),
			array( 'noise', array( 'event' => 'login.lockout', 'severity' => 'warning' ) ),
			array( 'account', array( 'event' => 'user.created', 'severity' => 'info', 'user_id' => 0 ) ),
			array( 'main', array( 'event' => 'user.created', 'severity' => 'info', 'user_id' => 1 ) ),
			array( 'critical', array( 'event' => 'user.created', 'severity' => 'critical', 'user_id' => 0 ) ),
			array( 'account', array( 'event' => 'login.success', 'severity' => 'info' ) ),
			array( 'main', array( 'event' => 'login.success', 'severity' => 'info', 'privileged' => true ) ),
			array( 'noise', array( 'event' => 'login.failed', 'severity' => 'warning', 'privileged' => true ) ),
			array( 'account', $own + array( 'event' => '2fa.changed' ) ),
			array( 'main', array( 'event' => '2fa.changed', 'user_id' => 1 ) + $own ),
			array( 'account', $own + array( 'event' => 'user.password_changed' ) ),
			array( 'main', $own + array( 'event' => 'user.password_changed', 'privileged' => true ) ),
			array( 'account', $own + array( 'event' => 'user.app_password_created' ) ),
			array( 'main', $own + array( 'event' => 'user.app_password_created', 'privileged' => true ) ),
			array( 'account', array( 'event' => 'export.content', 'user_id' => 5 ) ),
			array( 'main', array( 'event' => 'export.content', 'user_id' => 5, 'privileged' => true ) ),
			array( 'main', array( 'event' => 'export.content', 'user_id' => 0 ) ),
			array( 'noise', array( 'event' => 'login.app_password_failed', 'severity' => 'warning' ) ),
			array( 'account', array( 'event' => 'login.app_password_used', 'severity' => 'info' ) ),
			array( 'main', array( 'event' => 'login.app_password_used', 'severity' => 'info', 'privileged' => true ) ),
			array( 'main', array( 'event' => 'user.password_changed', 'user_id' => 1 ) + $own ),
			array( 'main', array( 'event' => 'plugin.installed', 'severity' => 'warning' ) ),
			array( 'content', array( 'event' => 'content.deleted', 'severity' => 'warning', 'privileged' => true ) ),
			array( 'content', array( 'event' => 'menu.widget_changed', 'severity' => 'info' ) ),
			array( 'content', array( 'event' => 'site.changed', 'severity' => 'info', 'user_id' => 1, 'privileged' => true ) ),
			array( 'main', array( 'event' => 'site.changed', 'severity' => 'warning' ) ),
			array( 'critical', array( 'event' => 'login.device_replay', 'severity' => 'critical' ) ),
		);
	}

	/**
	 * @dataProvider posts
	 */
	public function test_what_changed_in_a_post( $expected, $before, $after ) {
		$post = static function ( array $fields ) {
			return (object) ( $fields + array( 'post_status' => 'publish', 'post_title' => 'A', 'post_name' => 'a', 'post_author' => '1', 'post_password' => '', 'post_content' => 'one', 'post_excerpt' => '', 'post_type' => 'page', 'post_parent' => 0, 'menu_order' => 0, 'comment_status' => 'closed', 'post_date' => '2026-12-01 00:00:00' ) );
		};
		$this->assertSame( $expected, ContentWatch::difference( null === $before ? null : $post( $before ), $post( $after ) ) );
	}

	public static function posts() {
		return array(
			'nothing'       => array( null, array(), array() ),
			'auto-draft'    => array( null, null, array( 'post_status' => 'auto-draft' ) ),
			'new'           => array( array( 'event' => 'content.created', 'context' => array( 'status' => 'draft' ) ), null, array( 'post_status' => 'draft' ) ),
			'first save'    => array( array( 'event' => 'content.created', 'context' => array( 'status' => 'publish' ) ), array( 'post_status' => 'auto-draft' ), array() ),
			'published'     => array( array( 'event' => 'content.published', 'context' => array( 'from' => 'draft', 'to' => 'publish' ) ), array( 'post_status' => 'draft', 'post_name' => '' ), array() ),
			'trashed'       => array( array( 'event' => 'content.trashed', 'context' => array( 'from' => 'publish', 'to' => 'trash' ) ), array(), array( 'post_status' => 'trash', 'post_name' => 'a__trashed' ) ),
			'restored'      => array( array( 'event' => 'content.restored', 'context' => array( 'from' => 'trash', 'to' => 'draft' ) ), array( 'post_status' => 'trash', 'post_name' => 'a__trashed' ), array( 'post_status' => 'draft' ) ),
			'lost'          => array( array( 'event' => 'content.trashed', 'context' => array( 'from' => 'publish', 'to' => 'auto-draft' ) ), array(), array( 'post_status' => 'auto-draft' ) ),
			'hidden'        => array( array( 'event' => 'content.changed', 'context' => array( 'old_type' => 'page' ) ), array(), array( 'post_type' => 'secret' ) ),
			'moved'         => array( array( 'event' => 'content.changed', 'context' => array( 'changed' => array( 'parent', 'order', 'comments', 'date' ) ) ), array(), array( 'post_parent' => 4, 'menu_order' => 2, 'comment_status' => 'open', 'post_date' => '2020-01-01 00:00:00' ) ),
			'text only'     => array( array( 'event' => 'content.changed', 'context' => array( 'changed' => array( 'text' ) ) ), array(), array( 'post_content' => 'two' ) ),
			'everything'    => array(
				array( 'event' => 'content.changed', 'context' => array( 'old_name' => 'A', 'address_from' => 'a', 'address_to' => 'b', 'author_from' => 1, 'author_to' => 2, 'changed' => array( 'password' ) ) ),
				array(),
				array( 'post_title' => 'B', 'post_name' => 'b', 'post_author' => '2', 'post_password' => 'hidden-word' ),
			),
		);
	}

	public function test_a_title_cannot_pass_for_part_of_the_summary() {
		$row = array( 'event' => 'content.deleted', 'object_type' => 'post', 'object_id' => '12', 'context' => array( 'name' => 'Home" · via WP-Cron' ) );
		$this->assertSame( '"Home\' · via WP-Cron" (#12)', Events::detail( $row ) );
		$this->assertSame( '5 more in the same go', Events::detail( array( 'event' => 'site.changed', 'context' => array( 'more' => 5 ) ) ) );
	}

	public function test_only_real_changes_in_role_powers_are_listed() {
		$role = static function ( array $caps ) {
			return array( 'capabilities' => $caps );
		};
		$this->assertSame(
			array(
				'editor' => array( 'added' => array( 'edit_users' ), 'removed' => array( 'moderate_comments' ) ),
				'gone'   => array( 'added' => array(), 'removed' => array( 'read' ) ),
				'shop'   => array( 'added' => array( 'read' ), 'removed' => array() ),
			),
			SiteWatch::role_changes(
				array(
					'author' => $role( array( 'read' => true, 'x' => false ) ),
					'editor' => $role( array( 'read' => true, 'moderate_comments' => true, 'edit_users' => false ) ),
					'gone'   => $role( array( 'read' => true ) ),
				),
				array(
					'author' => $role( array( 'read' => true ) ),
					'editor' => $role( array( 'read' => true, 'edit_users' => true ) ),
					'shop'   => $role( array( 'read' => true ) ),
				)
			)
		);
		$this->assertSame( array(), SiteWatch::role_changes( array( 'a' => 'broken' ), array( 'a' => $role( array() ) ) ) );
	}

	public function test_an_export_gives_an_address_only_for_what_the_person_did() {
		$ids = array( 7, 9 );
		$this->assertTrue( Upkeep::acted( array( 'event' => 'login.success', 'user_id' => '7' ), $ids ) );
		$this->assertTrue( Upkeep::acted( array( 'event' => 'user.password_changed', 'user_id' => '9' ), $ids ) );
		$this->assertFalse( Upkeep::acted( array( 'event' => 'user.role_changed', 'user_id' => '1' ), $ids ), 'an administrator did it' );
		$this->assertFalse( Upkeep::acted( array( 'event' => 'user.role_changed', 'user_id' => '0' ), array( 0 ) ), 'nobody was signed in' );
		$this->assertFalse( Upkeep::acted( array( 'event' => 'login.failed', 'user_id' => '7' ), $ids ), 'someone tried their account' );
		$this->assertFalse( Upkeep::acted( array( 'event' => 'login.device_replay', 'user_id' => '7' ), $ids ), 'a copied cookie' );
	}

	public function test_history_is_30_days_and_filters_stay_between_30_and_730() {
		$this->assertSame( 30, Store::retention_days() );
		Filters\expectApplied( 'swph_log_retention_days' )->andReturn( 5, 9999 );
		$this->assertSame( 30, Store::retention_days() );
		$this->assertSame( 730, Store::retention_days() );
	}

	public function test_a_longer_history_outlives_pro_by_90_days() {
		$this->held = array(
			'days' => 365,
			'seen' => time() - 89 * DAY_IN_SECONDS,
		);
		$this->assertSame( 365, Store::retention_days() );
		$this->assertGreaterThan( time(), Store::shortens_at() );

		$this->held['seen'] = time() - 91 * DAY_IN_SECONDS;
		$this->assertSame( 30, Store::retention_days() );
		$this->assertSame( 0, Store::shortens_at() );
	}

	public function test_a_site_without_pro_does_not_refresh_or_shorten_the_note() {
		$note       = array(
			'days' => 365,
			'seen' => time() - 5 * DAY_IN_SECONDS,
		);
		$this->held = $note;
		Store::note_history();
		$this->assertSame( $note, $this->held );

		Filters\expectApplied( 'swph_log_retention_days' )->andReturn( 365 );
		Store::note_history();
		$this->assertEqualsWithDelta( time(), $this->held['seen'], 2 );
	}

	public function test_pros_copy_of_the_log_steps_aside_but_its_year_and_alerts_stay() {
		$pro = array( 'SWPH\Pro\Admin\ProPage', 'SWPH\Pro\Log\Upkeep', LegacyPro::RECORDER, 'SWPH\Pro\Admin\ActivityPage', 'SWPH\Pro\Alerts\Dispatcher' );
		$this->assertSame(
			array( Recorder::class, 'SWPH\Pro\Admin\ProPage', 'SWPH\Pro\Alerts\Dispatcher' ),
			array_values( LegacyPro::take_over( array_merge( array( Recorder::class ), $pro ) ) )
		);
		$this->assertNotFalse( has_filter( 'swph_log_retention_days', array( LegacyPro::class, 'days' ) ) );
		$this->assertSame( 365, LegacyPro::days( 30 ) );
		Actions\expectDone( 'bsmsp_event' )->once()->with( array( 'event' => 'x' ) );
		LegacyPro::pass_on( array( 'event' => 'x' ) );
	}

	public function test_pro_1_0_alerts_still_name_a_weakened_protection() {
		$sent = array();
		Actions\expectDone( 'bsmsp_event' )->times( 3 )->whenHappen(
			function ( $row ) use ( &$sent ) {
				$sent[] = $row['context'];
			}
		);
		foreach ( array( array( 'weakened' => 'a, b', 'keys' => 'c' ), array( 'weakened' => 'a', 'keys' => '' ), array( 'keys' => 'c' ) ) as $context ) {
			LegacyPro::pass_on( array( 'event' => 'settings.changed', 'context' => $context ) );
		}
		$this->assertSame( array( 'a, b, c', 'a', 'c' ), array_column( $sent, 'keys' ) );
		$this->assertSame( 'a, b', $sent[0]['weakened'] );
	}

	public function test_without_a_licence_nothing_asks_for_a_longer_history() {
		LegacyPro::take_over( array( 'SWPH\Pro\Log\Upkeep' ) );
		$this->assertFalse( has_filter( 'swph_log_retention_days', array( LegacyPro::class, 'days' ) ) );
		$this->assertTrue( LegacyPro::is_file( 'baltoro-secure-my-site-pro/baltoro-secure-my-site-pro.php' ) );
		$this->assertFalse( LegacyPro::is_file( 'baltoro-secure-my-site/baltoro-secure-my-site.php' ) );
	}

	public function test_csv_cells_that_start_a_formula_are_quoted() {
		foreach ( array( '=cmd|calc', '+1', '-2+3', '@SUM(A1)', "\tx", "\nx", '  =cmd' ) as $bad ) {
			$this->assertSame( "'" . $bad, ActivityPage::csv_cell( $bad ), $bad );
		}
		foreach ( array( '', 'owner', '127.0.0.1', 'a=b' ) as $fine ) {
			$this->assertSame( $fine, ActivityPage::csv_cell( $fine ), $fine );
		}
	}

	public function test_only_dropping_the_log_is_refused_while_pro_is_deleted() {
		$had             = $GLOBALS['wpdb'] ?? null;
		$GLOBALS['wpdb'] = (object) array( 'base_prefix' => 'wp_' );
		$this->assertSame( 'SELECT 1', Store::refuse_drop( 'DROP TABLE IF EXISTS wp_swph_events' ) );
		$this->assertSame( 'SELECT 1', Store::refuse_drop( " drop table\n`wp_other`, `wp_swph_events`" ) );
		foreach ( array( 'DROP TABLE IF EXISTS wp_swph_events_old', 'DROP TABLE wp_other', "INSERT INTO x VALUES ('DROP TABLE wp_swph_events')", 'DELETE FROM wp_swph_events WHERE id < 5' ) as $sql ) {
			$this->assertSame( $sql, Store::refuse_drop( $sql ) );
		}
		$GLOBALS['wpdb'] = $had;
	}
}
