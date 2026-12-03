=== Baltoro Secure My Site – Security Hardening, 2FA & Login Protection ===
Contributors: baltorotech
Tags: security, hardening, two-factor, 2fa, limit login attempts
Requires at least: 6.5
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Hardens your site against common attacks, and makes every new admin or role upgrade wait for your 2FA-confirmed approval.

== Description ==

Most WordPress break-ins end the same way: the attacker creates a new administrator, or quietly upgrades an account they control. This plugin closes that door. Every new admin, and every role upgrade, gets no extra powers until you, the site owner, approve it with the authenticator app on your phone. It also adds two-factor login and stops password guessing on every login path.

No account, no cloud service, no tracking. Everything runs on your own site.

= Login protection =

* Limits failed logins on every login path: the login form, XML-RPC, the REST API with application passwords, and WooCommerce.
* Locks out an IP address after a few failures (IPv6 by network), with lockouts that double on each repeat, up to one day.
* Locks an account after many failures from anywhere, but never on a browser you have logged in with before, so attackers can't lock you out.
* Treats tries at common names like "admin" as extra suspicious.
* Shows one generic message for any wrong username or password, and takes the same time either way.
* Works behind Cloudflare or a load balancer once you list them as trusted proxies.
* Allow list for your own IP addresses or ranges.

= Two-factor login =

* Authenticator apps (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden and others), with the QR code drawn in your browser so the secret never leaves your site.
* Codes by email for people without an app, and 10 one-time backup codes for a lost phone.
* Required for administrators by default, with a 7-day grace period. After that, admins who haven't set up an app get a code by email each time they log in.
* Wrong codes count as failed logins, so the lockout rules apply to them too.
* XML-RPC and the REST API refuse a password alone for two-factor accounts. Application passwords keep working.
* Admins can reset two-factor for a user who lost their phone. Turning off your own app needs a current code.
* Locked out? Add `define( 'SWPH_RECOVERY_MODE', true );` to wp-config.php to pause two-factor, then remove it once you're back in.

= Owner approval for new admins =

* Once you turn approvals on, any new account or role change with more than subscriber powers gets nothing until you, the site owner, approve it with your authenticator app.
* Catches every route: the Users screen, plugins, the REST API, XML-RPC, and accounts written straight into the database.
* Each approval is signed with a key kept in wp-config.php, so editing the database can't fake one. A later role change, or a password or email changed straight in the database, needs approving again.
* If a plugin adds capabilities to a role, members keep their old powers and the new ones wait for your approval.
* Only you can switch this plugin off or change your own account, so a stolen admin session can't take over.
* Authenticator secrets are encrypted with the same key once approvals are on.
* A small must-use plugin keeps the check running even if this plugin's files are tampered with.
* Not available on multisite networks yet.
* Subscribers and shop customers pass automatically. Open registration can't hand out admin roles.
* You get an email when something is waiting. The email only links to the Approvals page; it can't approve anything by itself.

= Settings =

* Security > Approvals: turn on approvals and review accounts waiting for you.
* Security: tell the plugin about Cloudflare or another proxy, and list your own addresses so they are never locked out.
* Your profile: set up an authenticator app, email codes and backup codes.

== Installation ==

1. Install and activate the plugin.
2. Open your profile and set up an authenticator app under Two-factor login. Save the backup codes somewhere safe.
3. If your site uses Cloudflare or another proxy, choose it under Security > Visitor addresses.
4. Go to Security > Approvals, tick the existing accounts you trust, enter a code from your app and turn approvals on.

== Frequently Asked Questions ==

= I'm locked out. What now? =

Add `define( 'SWPH_RECOVERY_MODE', true );` to wp-config.php. That pauses lockouts, two-factor and approvals so you can log in and fix things. Remove the line when you're done.

= Does it work with WooCommerce? =

Yes. Shop customers count as basic accounts, so they never need approval, and login limits cover the My Account form.

= Do login limits cover single sign-on (SSO)? =

No. Login limits do not cover sign-ins through Jetpack SSO or other services that handle logins separately. Those services check their own logins.

= Does it work on multisite? =

Login protection and two-factor login do. Owner approvals are not available on multisite yet.

= What does it change in my files? =

When you turn approvals on, it adds one line, `SWPH_GATE_KEY`, to wp-config.php inside clearly marked comments, after taking a backup and checking your site still loads. It also copies a small file to wp-content/mu-plugins so approvals keep working if the plugin's files are tampered with. Deleting the plugin removes both.

= Does it contact any outside service? =

No. Two-factor QR codes are drawn in your browser. The plugin only sends emails from your own site: login codes, and notices to the site owner when an account is waiting for approval.

== Privacy ==

The plugin stores, on your own site: hashed IP addresses and account IDs for counting failed logins (deleted after their time window), a browser cookie that marks devices you have logged in from, and each user's two-factor settings. It sends no data anywhere else.

== Credits ==

* QR codes are drawn with qrcode-generator by Kazuhiko Arase, MIT license.

== Screenshots ==

1. Approvals: new admins and role upgrades wait here until you approve them with your authenticator app.
2. The two-factor step at login, with a backup-code fallback.
3. Setting up the authenticator app from your profile.
4. Settings: visitor addresses behind Cloudflare or a proxy, and addresses that are never locked out.

== Changelog ==

= 1.0.0 =
* First public release.
* Login protection on every login path, with lockouts that can't be used to lock out the real owner.
* Two-factor login with authenticator apps, email codes and backup codes.
* Owner approval for new admins and role upgrades, signed with a key in wp-config.php.
* Cloudflare and proxy setup, and an allow list for your own addresses.
