<?php
/**
 * Records changes to the site's content.
 *
 * @package SWPH
 */

namespace SWPH\Log;

use SWPH\Module;
use SWPH\Request;

defined( 'ABSPATH' ) || exit;

/**
 * Posts and pages, categories and tags, media, comments, menus and widgets:
 * what shows a spam page, a defaced home page or a colleague's mistake.
 *
 * Never the text of a post, comment or widget, nor a comment writer's name.
 * These events have their own share of the table (Store::LANES), so any amount
 * of them can't push out a security event.
 */
final class ContentWatch implements Module {

	/**
	 * Post types that aren't public but do change what visitors see. Other
	 * private types are left out: they hold orders, form entries and privacy
	 * requests, with people's details in the title.
	 */
	const TYPES = array( 'wp_block', 'wp_template', 'wp_template_part', 'wp_navigation', 'wp_global_styles', 'custom_css' );

	/**
	 * Comment types recorded. Others are private notes, such as a shop's order notes.
	 */
	const COMMENTS = array( '', 'comment', 'pingback', 'trackback', 'review' );

	/**
	 * Context that can hold a person's name, and goes when their data is erased.
	 */
	const TITLES = array( 'name', 'old_name', 'address_from', 'address_to', 'file', 'on' );

	/**
	 * Most rows for one kind of event in one request. A bulk edit or an import
	 * gets these, then one row that says how many more there were.
	 */
	const PER_REQUEST = 20;

	/**
	 * Most rows an hour for one account that can't manage the site (on a
	 * network: the network), or for one address without an account.
	 */
	const PER_HOUR = 300;

	/**
	 * Posts as they were before this request changed them, by site and number.
	 *
	 * @var array<string,\WP_Post>
	 */
	private static $before = array();

	/**
	 * Old status of posts whose status changed, by site and number. For
	 * wp_publish_post(), which says nothing else about the post before.
	 *
	 * @var array<string,string>
	 */
	private static $moved = array();

	/**
	 * Categories, tags and menus as they were before an edit, by site and number.
	 *
	 * @var array<string,\WP_Term>
	 */
	private static $terms = array();

	/**
	 * Rows this request, by site and event.
	 *
	 * @var array<string,array{site:int,event:string,severity:string,seen:int,limit:string}>
	 */
	private static $count = array();

	/**
	 * Register hooks.
	 */
	public function register(): void {
		// Posts, pages and other public content.
		add_action( 'transition_post_status', array( $this, 'post_moved' ), 10, 3 );
		add_action( 'post_updated', array( $this, 'post_updated' ), 1, 3 );
		add_action( 'wp_insert_post', array( $this, 'post_saved' ), 100, 3 );
		add_action( 'deleted_post', array( $this, 'post_deleted' ), 10, 2 );

		// Media.
		add_action( 'add_attachment', array( $this, 'media_added' ) );
		add_action( 'attachment_updated', array( $this, 'media_updated' ), 10, 3 );

		// Categories, tags and menus.
		add_action( 'created_term', array( $this, 'term_created' ), 10, 3 );
		add_action( 'edit_terms', array( $this, 'term_editing' ), 1, 2 );
		add_action( 'edited_term', array( $this, 'term_edited' ), 10, 3 );
		add_action( 'delete_term', array( $this, 'term_deleted' ), 10, 4 );
		add_action( 'wp_update_nav_menu', array( $this, 'menu_changed' ) );
		add_action( 'wp_update_nav_menu_item', array( $this, 'menu_changed' ) );
		add_action( 'before_delete_post', array( $this, 'menu_item_deleting' ) );

		// Comments.
		add_action( 'wp_insert_comment', array( $this, 'comment_added' ), 10, 2 );
		add_action( 'edit_comment', array( $this, 'comment_edited' ) );
		add_action( 'transition_comment_status', array( $this, 'comment_moved' ), 10, 3 );

		// Widgets and theme options.
		add_action( 'added_option', array( $this, 'option_added' ), 10, 2 );
		add_action( 'updated_option', array( $this, 'option_saved' ), 10, 3 );

		add_action( 'shutdown', array( $this, 'finish' ), 5 );
	}

	/**
	 * Key for something on this site.
	 *
	 * @param int $id Number.
	 */
	private static function key( int $id ): string {
		return get_current_blog_id() . '|' . $id;
	}

	/**
	 * Whether posts of a type are recorded.
	 *
	 * @param string $type Post type.
	 */
	public static function watched( string $type ): bool {
		if ( 'attachment' === $type || in_array( $type, self::TYPES, true ) ) {
			return true;
		}
		$object = get_post_type_object( $type );
		return $object && $object->public && is_post_type_viewable( $object );
	}

	/**
	 * A post's status changed.
	 *
	 * @param string $now  New status.
	 * @param string $was  Old status.
	 * @param mixed  $post Post.
	 */
	public function post_moved( $now, $was, $post ): void {
		if ( $now !== $was && $post instanceof \WP_Post && self::watched( $post->post_type ) ) {
			self::$moved += array( self::key( $post->ID ) => (string) $was );
		}
	}

	/**
	 * A post was updated. Keeps the first copy: code that saves the post again
	 * while it is being saved is part of the same change.
	 *
	 * @param int   $post_id Post.
	 * @param mixed $after   The post now.
	 * @param mixed $before  The post before.
	 */
	public function post_updated( $post_id, $after, $before ): void {
		if ( $before instanceof \WP_Post && ( self::watched( $before->post_type ) || ( $after instanceof \WP_Post && self::watched( $after->post_type ) ) ) ) {
			self::$before += array( self::key( (int) $post_id ) => $before );
		}
	}

	/**
	 * A post is saved, and WordPress is done with it.
	 *
	 * @param int   $post_id Post.
	 * @param mixed $post    The post.
	 * @param bool  $update  Whether it existed.
	 */
	public function post_saved( $post_id, $post, $update = true ): void {
		$key    = self::key( (int) $post_id );
		$before = self::$before[ $key ] ?? null;
		$was    = self::$moved[ $key ] ?? '';
		unset( self::$before[ $key ], self::$moved[ $key ] );
		$now = get_post( (int) $post_id );
		// One moved to a private type is on its way out of sight, so that counts too.
		if ( ! $now instanceof \WP_Post || ( ! self::watched( $before ? $before->post_type : $now->post_type ) && ! self::watched( $now->post_type ) ) ) {
			return;
		}
		if ( $before ) {
			$change = self::difference( $before, $now );
		} elseif ( ! $update ) {
			$change = self::difference( null, $now );
		} elseif ( '' !== $was ) {
			$old              = clone $now;
			$old->post_status = $was;
			$change           = self::difference( $old, $now );
		} else {
			return;
		}
		if ( ! $change ) {
			return;
		}
		// Editors save the same text many times: once an hour says it.
		$once = array( 'changed' => array( 'text' ) ) === $change['context'] ? 'post' . $post_id : '';
		self::add( $change['event'], 'content.trashed' === $change['event'] ? 'warning' : 'info', self::post_fields( $now, $change['context'] ), $once );
	}

	/**
	 * What changed between two versions of a post.
	 *
	 * @param object|null $before Before, or null for a new post.
	 * @param object      $after  After.
	 * @return array{event:string,context:array<string,mixed>}|null Null when there is nothing to say.
	 */
	public static function difference( $before, $after ) {
		$now = $after->post_status;
		if ( ! $before || in_array( $before->post_status, array( 'new', 'auto-draft' ), true ) ) {
			return 'auto-draft' === $now ? null : array(
				'event'   => 'content.created',
				'context' => array( 'status' => $now ),
			);
		}
		$was     = $before->post_status;
		$context = array();
		$changed = array();
		$event   = 'content.changed';
		if ( $was !== $now ) {
			$context = array(
				'from' => $was,
				'to'   => $now,
			);
			// WordPress deletes old auto-drafts without a word, so making one of a
			// real post is a way to lose it.
			if ( 'trash' === $now || 'auto-draft' === $now ) {
				$event = 'content.trashed';
			} elseif ( 'trash' === $was ) {
				$event = 'content.restored';
			} elseif ( 'publish' === $now ) {
				$event = 'content.published';
			}
		}
		if ( $before->post_title !== $after->post_title ) {
			$context['old_name'] = $before->post_title;
		}
		// WordPress renames the address itself on the way to and from the trash,
		// and gives a draft its first one when it is published.
		if ( $before->post_name !== $after->post_name && '' !== $before->post_name && ! in_array( 'trash', array( $was, $now ), true ) ) {
			$context['address_from'] = urldecode( $before->post_name );
			$context['address_to']   = urldecode( $after->post_name );
		}
		if ( (int) $before->post_author !== (int) $after->post_author ) {
			// Numbers, not names: a name here would outlive an erasure request.
			$context['author_from'] = (int) $before->post_author;
			$context['author_to']   = (int) $after->post_author;
		}
		if ( $before->post_type !== $after->post_type ) {
			$context['old_type'] = $before->post_type;
		}
		if ( $before->post_password !== $after->post_password ) {
			$changed[] = 'password';
		}
		if ( (int) $before->post_parent !== (int) $after->post_parent ) {
			$changed[] = 'parent';
		}
		if ( (int) $before->menu_order !== (int) $after->menu_order ) {
			$changed[] = 'order';
		}
		if ( $before->comment_status !== $after->comment_status ) {
			$changed[] = 'comments';
		}
		// A draft's date moves by itself.
		if ( $before->post_date !== $after->post_date && $was === $now && in_array( $now, array( 'publish', 'future', 'private' ), true ) ) {
			$changed[] = 'date';
		}
		if ( $before->post_content !== $after->post_content || $before->post_excerpt !== $after->post_excerpt ) {
			$changed[] = 'text';
		}
		if ( $changed ) {
			$context['changed'] = $changed;
		}
		return $context ? array(
			'event'   => $event,
			'context' => $context,
		) : null;
	}

	/**
	 * Fields for an event about a post or a file in the media library.
	 *
	 * @param \WP_Post            $post    Post.
	 * @param array<string,mixed> $context More context.
	 * @return array<string,mixed>
	 */
	private static function post_fields( \WP_Post $post, array $context = array() ): array {
		$context += array(
			'name'      => $post->post_title,
			'post_type' => $post->post_type,
			// For an erasure request: a title can name the person who wrote it.
			'author'    => (int) $post->post_author,
		);
		if ( 'attachment' === $post->post_type && self::is_visitors( $post ) ) {
			$context = array_diff_key( $context, array_flip( self::TITLES ) );
		}
		return array(
			'object_type' => 'attachment' === $post->post_type ? 'media' : 'post',
			'object_id'   => (string) $post->ID,
			'context'     => $context,
		);
	}

	/**
	 * Whether a file came from a visitor or customer, or belongs to something
	 * private such as a form entry. Its name can be anything about them.
	 *
	 * @param \WP_Post $file Attachment.
	 */
	private static function is_visitors( \WP_Post $file ): bool {
		if ( $file->post_parent > 0 ) {
			$type = get_post_type( $file->post_parent );
			if ( ! $type || ! self::watched( $type ) ) {
				return true;
			}
		}
		return ! user_can( (int) $file->post_author, 'upload_files' );
	}

	/**
	 * Whether this is someone who works on the site, or the site itself.
	 */
	private static function is_staff(): bool {
		return self::is_system() || current_user_can( 'edit_posts' ) || current_user_can( 'moderate_comments' );
	}

	/**
	 * Whether this is a scheduled job or WP-CLI.
	 */
	private static function is_system(): bool {
		return wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI );
	}

	/**
	 * A post or file was deleted for good.
	 *
	 * @param int   $post_id Post.
	 * @param mixed $post    The post it was.
	 */
	public function post_deleted( $post_id, $post = null ): void {
		unset( $post_id );
		if ( $post instanceof \WP_Post && 'auto-draft' !== $post->post_status && self::watched( $post->post_type ) ) {
			self::add( 'attachment' === $post->post_type ? 'media.deleted' : 'content.deleted', 'warning', self::post_fields( $post ) );
		}
	}

	/**
	 * A file was added to the media library.
	 *
	 * @param int $post_id Attachment.
	 */
	public function media_added( $post_id ): void {
		$post = get_post( (int) $post_id );
		if ( $post instanceof \WP_Post ) {
			self::add( 'media.added', 'info', self::post_fields( $post, array( 'file' => wp_basename( (string) get_attached_file( $post->ID, true ) ) ) ) );
		}
	}

	/**
	 * A file's title, text or author changed in the media library.
	 *
	 * @param int   $post_id Attachment.
	 * @param mixed $after   Now.
	 * @param mixed $before  Before.
	 */
	public function media_updated( $post_id, $after, $before ): void {
		if ( ! $after instanceof \WP_Post || ! $before instanceof \WP_Post ) {
			return;
		}
		$change = self::difference( $before, $after );
		if ( $change ) {
			self::add( 'media.changed', 'info', self::post_fields( $after, $change['context'] ), array( 'changed' => array( 'text' ) ) === $change['context'] ? 'post' . $post_id : '' );
		}
	}

	/**
	 * Whether a taxonomy's terms are recorded.
	 *
	 * @param string $taxonomy Taxonomy.
	 */
	private static function sorts_content( string $taxonomy ): bool {
		$object = get_taxonomy( $taxonomy );
		return 'nav_menu' === $taxonomy || ( $object && $object->public );
	}

	/**
	 * Record an event about a category, tag or menu.
	 *
	 * @param string              $action   created, changed or deleted.
	 * @param int                 $term_id  Term.
	 * @param string              $taxonomy Taxonomy.
	 * @param string              $name     Its name.
	 * @param array<string,mixed> $context  More context.
	 */
	private static function term( string $action, int $term_id, string $taxonomy, string $name, array $context = array() ): void {
		$menu = 'nav_menu' === $taxonomy;
		self::add(
			sprintf( $menu ? 'menu.%s' : 'content.term_%s', $action ),
			'deleted' === $action ? 'warning' : 'info',
			array(
				'object_type' => $menu ? 'menu' : 'term',
				'object_id'   => (string) $term_id,
				'context'     => array( 'name' => $name ) + ( $menu ? array() : array( 'taxonomy' => $taxonomy ) ) + $context,
			)
		);
	}

	/**
	 * A term was made.
	 *
	 * @param int    $term_id  Term.
	 * @param int    $tt_id    Its place in the taxonomy.
	 * @param string $taxonomy Taxonomy.
	 */
	public function term_created( $term_id, $tt_id, $taxonomy ): void {
		unset( $tt_id );
		$term = self::sorts_content( (string) $taxonomy ) ? get_term( (int) $term_id, (string) $taxonomy ) : null;
		if ( $term instanceof \WP_Term ) {
			self::term( 'created', (int) $term_id, (string) $taxonomy, $term->name );
		}
	}

	/**
	 * A term is about to change.
	 *
	 * @param int    $term_id  Term.
	 * @param string $taxonomy Taxonomy.
	 */
	public function term_editing( $term_id, $taxonomy ): void {
		$term = self::sorts_content( (string) $taxonomy ) ? get_term( (int) $term_id, (string) $taxonomy ) : null;
		if ( $term instanceof \WP_Term ) {
			self::$terms[ self::key( (int) $term_id ) ] = clone $term;
		}
	}

	/**
	 * A term changed.
	 *
	 * @param int    $term_id  Term.
	 * @param int    $tt_id    Its place in the taxonomy.
	 * @param string $taxonomy Taxonomy.
	 */
	public function term_edited( $term_id, $tt_id, $taxonomy ): void {
		unset( $tt_id );
		$key = self::key( (int) $term_id );
		if ( ! isset( self::$terms[ $key ] ) ) {
			return;
		}
		$before = self::$terms[ $key ];
		unset( self::$terms[ $key ] );
		$term    = get_term( (int) $term_id, (string) $taxonomy );
		$context = array();
		if ( ! $term instanceof \WP_Term ) {
			return;
		}
		if ( $term->name !== $before->name ) {
			$context['old_name'] = $before->name;
		}
		if ( 'nav_menu' !== $taxonomy ) {
			if ( $term->slug !== $before->slug ) {
				$context['address_from'] = urldecode( $before->slug );
				$context['address_to']   = urldecode( $term->slug );
			}
			$changed = array_keys(
				array_filter(
					array(
						'parent'      => (int) $term->parent !== (int) $before->parent,
						'description' => $term->description !== $before->description,
					)
				)
			);
			if ( $changed ) {
				$context['changed'] = $changed;
			}
		}
		if ( $context ) {
			self::term( 'changed', (int) $term_id, (string) $taxonomy, $term->name, $context );
		}
	}

	/**
	 * A term was deleted.
	 *
	 * @param int    $term_id  Term.
	 * @param int    $tt_id    Its place in the taxonomy.
	 * @param string $taxonomy Taxonomy.
	 * @param mixed  $term     The term it was.
	 */
	public function term_deleted( $term_id, $tt_id, $taxonomy, $term = null ): void {
		unset( $tt_id );
		if ( $term instanceof \WP_Term && self::sorts_content( (string) $taxonomy ) ) {
			self::term( 'deleted', (int) $term_id, (string) $taxonomy, $term->name );
		}
	}

	/**
	 * A menu's items were saved, once an hour for each menu.
	 *
	 * @param int $menu_id Menu.
	 */
	public function menu_changed( $menu_id ): void {
		$menu = wp_get_nav_menu_object( (int) $menu_id );
		if ( $menu ) {
			self::add(
				'menu.changed',
				'info',
				array(
					'object_type' => 'menu',
					'object_id'   => (string) (int) $menu_id,
					'context'     => array( 'name' => $menu->name ),
				),
				'menu' . (int) $menu_id
			);
		}
	}

	/**
	 * A menu item is about to be deleted, while its menu is still known.
	 *
	 * @param int $post_id Post.
	 */
	public function menu_item_deleting( $post_id ): void {
		if ( 'nav_menu_item' !== get_post_type( (int) $post_id ) ) {
			return;
		}
		$menus = wp_get_object_terms( (int) $post_id, 'nav_menu', array( 'fields' => 'ids' ) );
		foreach ( is_array( $menus ) ? $menus : array() as $menu_id ) {
			$this->menu_changed( $menu_id );
		}
	}

	/**
	 * Fields for an event about a comment: which one, and on what. Never who
	 * wrote it or what it says.
	 *
	 * @param mixed $comment Comment.
	 * @return array<string,mixed> Empty when it isn't recorded.
	 */
	private static function comment_fields( $comment ): array {
		if ( ! $comment instanceof \WP_Comment || ! in_array( $comment->comment_type, self::COMMENTS, true ) ) {
			return array();
		}
		$post = get_post( (int) $comment->comment_post_ID );
		if ( $post && ! self::watched( $post->post_type ) ) {
			return array();
		}
		return array(
			'object_type' => 'comment',
			'object_id'   => (string) $comment->comment_ID,
			'context'     => array(
				'on'     => $post ? $post->post_title : '',
				// Who wrote the post, for an erasure request. Never who wrote the comment.
				'author' => $post ? (int) $post->post_author : 0,
			),
		);
	}

	/**
	 * A comment came in. Only one from someone who works on the site is
	 * recorded: WordPress lists visitors' comments itself, and their address
	 * doesn't belong in a security log.
	 *
	 * @param int   $comment_id Comment.
	 * @param mixed $comment    The comment.
	 */
	public function comment_added( $comment_id, $comment ): void {
		unset( $comment_id );
		$fields = current_user_can( 'edit_posts' ) ? self::comment_fields( $comment ) : array();
		if ( $fields ) {
			self::add( 'comment.added', 'info', $fields );
		}
	}

	/**
	 * A comment was edited. During a visitor's own request it is a plugin sorting
	 * out a new comment, so the row would hold the visitor's address.
	 *
	 * @param int $comment_id Comment.
	 */
	public function comment_edited( $comment_id ): void {
		$fields = self::is_staff() ? self::comment_fields( get_comment( (int) $comment_id ) ) : array();
		if ( $fields ) {
			self::add( 'comment.changed', 'info', $fields, 'comment' . (int) $comment_id );
		}
	}

	/**
	 * A comment was approved, held, marked as spam, moved to the trash or deleted.
	 *
	 * @param string $now     New status.
	 * @param string $was     Old status.
	 * @param mixed  $comment The comment.
	 */
	public function comment_moved( $now, $was, $comment ): void {
		$fields = $now !== $was && self::is_staff() ? self::comment_fields( $comment ) : array();
		if ( ! $fields ) {
			return;
		}
		$fields['context']['from'] = (string) $was;
		$fields['context']['to']   = (string) $now;
		self::add( 'delete' === $now ? 'comment.deleted' : 'comment.moderated', 'info', $fields );
	}

	/**
	 * A widget's settings or the theme's options were saved for the first time.
	 *
	 * @param string $option Option name.
	 * @param mixed  $value  Value.
	 */
	public function option_added( $option, $value ): void {
		$this->option_saved( $option, array(), $value );
	}

	/**
	 * Theme options without what WordPress writes there by itself: deleting any
	 * menu saves the list of menu places, also when it is empty, and showing a
	 * page can save that there is no extra CSS.
	 *
	 * @param mixed $mods Theme options.
	 * @return mixed
	 */
	private static function theme_options( $mods ) {
		if ( ! is_array( $mods ) ) {
			return $mods;
		}
		if ( isset( $mods['nav_menu_locations'] ) && is_array( $mods['nav_menu_locations'] ) ) {
			$mods['nav_menu_locations'] = array_filter( $mods['nav_menu_locations'] );
			if ( ! $mods['nav_menu_locations'] ) {
				unset( $mods['nav_menu_locations'] );
			}
		}
		if ( isset( $mods['custom_css_post_id'] ) && -1 === $mods['custom_css_post_id'] ) {
			unset( $mods['custom_css_post_id'] );
		}
		return $mods;
	}

	/**
	 * A widget's settings, which widgets are where, or the theme's options
	 * changed. Not during a visitor's request: plugins keep counters there.
	 *
	 * @param string $option Option name.
	 * @param mixed  $old    Value before.
	 * @param mixed  $value  Value now.
	 */
	public function option_saved( $option, $old, $value ): void {
		global $wp_widget_factory;
		$option = (string) $option;
		$theme  = 0 === strpos( $option, 'theme_mods_' );
		$widget = 0 === strpos( $option, 'widget_' );
		if ( ( ! $theme && ! $widget && 'sidebars_widgets' !== $option ) || ! ( self::is_system() || is_user_logged_in() ) ) {
			return;
		}
		if ( $widget && ! in_array( $option, isset( $wp_widget_factory->widgets ) ? wp_list_pluck( $wp_widget_factory->widgets, 'option_name' ) : array(), true ) ) {
			return;
		}
		if ( $theme && self::theme_options( $old ) === self::theme_options( $value ) ) {
			return;
		}
		$name = $theme ? substr( $option, 11 ) : ( $widget ? substr( $option, 7 ) : '' );
		self::add(
			$theme ? 'menu.theme_changed' : ( $widget ? 'menu.widget_changed' : 'menu.widgets_arranged' ),
			'info',
			array(
				'object_type' => 'widget',
				'object_id'   => $option,
				'context'     => '' === $name ? array() : array( 'name' => $name ),
			),
			$option
		);
	}

	/**
	 * Record an event, within the limits.
	 *
	 * @param string              $event    Event code.
	 * @param string              $severity Severity.
	 * @param array<string,mixed> $fields   See Recorder::record().
	 * @param string              $once     Name of what it is about, when once an hour for each
	 *                                      person and address is enough. '' for every time.
	 */
	public static function add( string $event, string $severity, array $fields, string $once = '' ): void {
		$site = get_current_blog_id();
		$key  = $site . '|' . $event . '|' . $severity;
		if ( ! isset( self::$count[ $key ] ) ) {
			self::$count[ $key ] = array(
				'site'     => $site,
				'event'    => $event,
				'severity' => $severity,
				'seen'     => 0,
				'limit'    => '',
			);
		}
		if ( self::$count[ $key ]['seen'] >= self::PER_REQUEST ) {
			++self::$count[ $key ]['seen'];
			return;
		}
		$user  = wp_get_current_user();
		$ip    = Recorder::ip();
		$who   = $user->ID . '|' . ( '' !== $ip ? Request::limit_key( $ip ) : '' );
		$again = '' !== $once ? 'swph_lc_' . md5( $who . '|' . $event . '|' . $once ) : '';
		if ( '' !== $again && get_transient( $again ) ) {
			return;
		}
		++self::$count[ $key ]['seen'];
		$limit = self::is_system() || self::unlimited( $user ) ? '' : ( $user->exists() ? 'u' . $user->ID : $who );

		self::$count[ $key ]['limit'] = $limit;
		if ( '' !== $limit && ! self::allowed( $limit ) ) {
			return;
		}
		Recorder::record( $event, $severity, $fields );
		if ( '' !== $again ) {
			set_transient( $again, 1, HOUR_IN_SECONDS );
		}
	}

	/**
	 * Whether an account has no hourly limit. All sites of a network share the
	 * table, so there only the network's own administrators don't.
	 *
	 * @param \WP_User $user Account.
	 */
	private static function unlimited( \WP_User $user ): bool {
		return is_multisite() ? is_super_admin( $user->ID ) : $user->has_cap( 'manage_options' );
	}

	/**
	 * Count a row towards someone's hourly limit. The row that reaches it is
	 * replaced by one that says there were more. Requests at the same moment can
	 * each count the same row, so the limit is a rough one.
	 *
	 * @param string $who Account or address.
	 */
	private static function allowed( string $who ): bool {
		$key = 'swph_lh_' . md5( $who );
		$now = time();
		$run = get_site_transient( $key );
		if ( ! is_array( $run ) || (int) ( $run['start'] ?? 0 ) <= $now - HOUR_IN_SECONDS ) {
			$run = array(
				'start' => $now,
				'count' => 0,
			);
		}
		if ( $run['count'] > self::PER_HOUR ) {
			return false;
		}
		++$run['count'];
		set_site_transient( $key, $run, HOUR_IN_SECONDS );
		if ( $run['count'] > self::PER_HOUR ) {
			Recorder::record( 'content.flood', 'warning' );
			return false;
		}
		return true;
	}

	/**
	 * At the end of the request: how many more of the same there were.
	 */
	public function finish(): void {
		$count       = self::$count;
		self::$count = array();
		foreach ( $count as $kind ) {
			$more = $kind['seen'] - self::PER_REQUEST;
			if ( $more <= 0 || ( '' !== $kind['limit'] && ! self::allowed( $kind['limit'] ) ) ) {
				continue;
			}
			$moved = is_multisite() && get_current_blog_id() !== $kind['site'];
			if ( $moved ) {
				switch_to_blog( $kind['site'] );
			}
			Recorder::record( $kind['event'], $kind['severity'], array( 'context' => array( 'more' => $more ) ) );
			if ( $moved ) {
				restore_current_blog();
			}
		}
	}
}
