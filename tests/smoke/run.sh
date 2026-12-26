#!/usr/bin/env bash
# Smoke test on a real WordPress site with WP_DEBUG on, as WordPress.org
# reviewers test. Activates the plugin, applies every one-click fix, loads the
# public and admin pages, then deactivates and uninstalls. Fails on any PHP
# notice, warning or error from the plugin, or on any HTTP 500.
#
# Needs: wp (WP-CLI), a MySQL server, and these environment variables:
#   WP_DIR       folder to install WordPress in
#   WP_VERSION   WordPress version, e.g. 7.2
#   PLUGIN_DIR   built plugin folder (the release contents)
#   DB_HOST      e.g. 127.0.0.1:3306
set -euo pipefail

SITE=http://127.0.0.1:8080
LOG=/tmp/wp-debug.log
JAR=/tmp/cookies.txt
SLUG=baltoro-secure-my-site
WP="wp --path=$WP_DIR"
fail=0

# A self-hosted runner keeps /tmp between jobs, so start from nothing.
sudo -n rm -rf "$WP_DIR" "$LOG" "$JAR" 2>/dev/null || rm -rf "$WP_DIR" "$LOG" "$JAR"
mkdir -p "$WP_DIR"
$WP core download --version="$WP_VERSION" --skip-content --force
$WP config create --dbname=wordpress --dbuser=root --dbpass=root --dbhost="$DB_HOST" --skip-check --force --extra-php <<PHP
define( 'WP_DEBUG', true );
define( 'WP_DEBUG_LOG', '$LOG' );
define( 'WP_DEBUG_DISPLAY', false );
PHP
php "$(dirname "$0")/../qa/create-db.php" "$DB_HOST"
$WP core install --url="$SITE" --title=Smoke --admin_user=admin --admin_password=admin-pass-123 --admin_email=admin@example.com --skip-email
mkdir -p "$WP_DIR/wp-content/plugins" "$WP_DIR/wp-content/themes"
$WP theme install twentytwentyfive --activate || $WP theme install twentytwentyfour --activate
cp -r "$PLUGIN_DIR" "$WP_DIR/wp-content/plugins/$SLUG"
: > "$LOG"

php -S 127.0.0.1:8080 -t "$WP_DIR" > /tmp/php-server.log 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT
sleep 1

$WP plugin activate "$SLUG"

# Apply every one-click fix this site offers. xmlrpc_off replaces
# xmlrpc_limited, so it is left out; force_ssl_admin would send the admin to
# HTTPS, which this test server doesn't have.
$WP eval '
foreach ( \SWPH\Hardening\Fixes::all() as $id => $fix ) {
	if ( ! $fix["available"] || in_array( $id, array( "xmlrpc_off", "force_ssl_admin" ), true ) ) {
		continue;
	}
	$r = \SWPH\Hardening\Fixes::apply( $id );
	echo $id, ": ", is_wp_error( $r ) ? "error " . $r->get_error_message() : "ok", "\n";
}
'

check() { # check <expected-codes-regex> <url> [curl args...]
	local want=$1 url=$2; shift 2
	local code
	code=$(curl -s -o /tmp/body.html -w '%{http_code}' -b "$JAR" -c "$JAR" "$@" "$url")
	if [[ $code =~ ^($want)$ ]]; then
		echo "ok   $code $url"
	else
		echo "FAIL $code $url (wanted $want)"; fail=1
	fi
}

# Public pages.
check 200 "$SITE/"
check 200 "$SITE/?feed=rss2"
check 200 "$SITE/wp-login.php"
check '301|302|403|404' "$SITE/?author=1"
check '401|403' "$SITE/?rest_route=/wp/v2/users"
check '401|403' "$SITE/?rest_route=/wp/v2/USERS"
check '200|403|405' "$SITE/xmlrpc.php" -X POST -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>'
if curl -sI "$SITE/" | grep -qi '^x-content-type-options: nosniff'; then echo "ok   nosniff header"; else echo "FAIL nosniff header missing"; fail=1; fi

# A wrong password counts as a failed login and shows the generic message.
check 200 "$SITE/wp-login.php" -d 'log=admin&pwd=wrong&wp-submit=Log+In&testcookie=1' -b 'wordpress_test_cookie=WP%20Cookie%20check'

# Log in as the admin (inside the two-factor grace period) and load each screen.
curl -s -o /dev/null -c "$JAR" -b 'wordpress_test_cookie=WP%20Cookie%20check' \
	-d 'log=admin&pwd=admin-pass-123&wp-submit=Log+In&testcookie=1&redirect_to=%2Fwp-admin%2F' "$SITE/wp-login.php"
# The first admin screen after activation opens the setup screen once.
# Activation from WP-CLI skips the setup redirect; set it as a browser
# activation would.
$WP option add swph_activation_redirect 1
first=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -b "$JAR" -c "$JAR" "$SITE/wp-admin/index.php")
if [[ $first == 302\ *page=swph*view=setup* ]]; then echo "ok   first admin visit opens setup"; else echo "FAIL first admin visit: $first"; fail=1; fi
for page in "admin.php?page=swph" "admin.php?page=swph&view=setup" "admin.php?page=swph-hardening" "admin.php?page=swph-approvals" "admin.php?page=swph-settings" "profile.php" "users.php" "plugins.php" "index.php"; do
	check 200 "$SITE/wp-admin/$page"
	if grep -q 'id="loginform"' /tmp/body.html; then echo "FAIL $page showed the login form"; fail=1; fi
done

$WP plugin deactivate "$SLUG"
check 200 "$SITE/"
$WP plugin activate "$SLUG"
check 200 "$SITE/"
# WP-CLI runs admin_init, so this also checks the setup redirect leaves
# WP-CLI commands alone.
$WP plugin uninstall "$SLUG" --deactivate
if [ -d "$WP_DIR/wp-content/plugins/$SLUG" ]; then echo "FAIL uninstall did not finish"; fail=1; fi
check 200 "$SITE/"
if grep -q 'swph' "$WP_DIR/wp-config.php"; then echo "FAIL uninstall left lines in wp-config.php"; fail=1; fi
if [ -n "$($WP db query "SHOW TABLES LIKE '%swph_events%'" --skip-column-names)" ]; then echo "FAIL uninstall left the activity log"; fail=1; fi
if [ -n "$($WP option list --search='swph_*' --field=option_name)" ]; then echo "FAIL uninstall left swph_ options"; $WP option list --search='swph_*'; fail=1; fi

echo "--- PHP notices from the plugin ---"
if grep -E "$SLUG|swph|SWPH" "$LOG"; then fail=1; else echo "none"; fi
if grep -E 'PHP Fatal' "$LOG" /tmp/php-server.log; then fail=1; fi

exit $fail
