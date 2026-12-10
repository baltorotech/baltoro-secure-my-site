=== Baltoro Secure My Site – Security Hardening, 2FA & Login Protection ===
Contributors: baltorotech
Tags: security, 2fa, two factor authentication, limit login attempts, brute force
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Secure WordPress in minutes: two-factor login (2FA), limit login attempts to stop brute force, and your approval for every new admin.

== Description ==

Worried your WordPress site could get hacked? Most break-ins start with a guessed or stolen password, or a weak setting the attacker can use, and end with a new administrator account that the attacker controls. Baltoro Secure My Site blocks every step of that attack:

* **Stops brute force attacks.** It limits login attempts on every login path and locks out password guessers, without locking you out.
* **Adds two-factor authentication (2FA).** A stolen password is no longer enough to log in.
* **Stops hidden admin accounts.** Every new admin, and every role upgrade, gets no extra powers until you approve it with the authenticator app on your phone. A hacker who gets in can't quietly make themselves an administrator.
* **Closes common WordPress holes.** Turn off XML-RPC, lock the file editor, hide usernames, add security headers and block PHP in uploads, each with one click.
* **Shows how safe your site is.** A security score out of 100 tells you what to fix, in plain words.

It takes about five minutes to set up, works with WooCommerce, and needs no account, no API key and no cloud service. Everything runs on your own site, with no tracking.

= Security score and one-click fixes =

* A score out of 100 on the Security dashboard, with every check explained in plain words.
* A Fix button next to anything the plugin can fix for you, and clear steps for anything it can't.
* A one-step setup screen after you activate the plugin, with the safe settings ticked for you.
* Nothing changes on its own after an update. You choose what to turn on.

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

= Hardening switches =

* XML-RPC: limit it (no multicall, method lists or pingbacks, so Jetpack and the WordPress app keep working) or turn it off.
* Hide the REST API user list from visitors, or close the whole REST API to visitors.
* Block ?author= scans, author sitemaps and author names in embeds, so usernames stay private.
* Turn off pingbacks and trackbacks.
* Turn off the theme and plugin file editor, use HTTPS for logins and the admin area, and hide PHP errors from visitors.
* Security headers: nosniff, Referrer-Policy, clickjacking protection, no X-Powered-By, and HSTS on HTTPS sites. Each one has its own switch.
* Lock the sign-up settings, so a plugin bug can't open registration to new administrators.
* Allow application passwords only for the roles you choose, or turn them off.
* Optional custom login address. It is off by default and labelled as obscurity, so it adds no points to your score.

= Server rules (.htaccess) =

* Block PHP files in uploads and direct access to wp-includes.
* Protect wp-config.php, .htaccess, readme.html, license.txt and install.php.
* Turn off folder listings, and block backups, logs, database dumps, .git and .env files.
* Rules go in one marked block. The plugin checks your site still loads after each change, and puts the old file back if it doesn't. Switching the plugin off takes the rules out, and switching it back on restores them.
* On nginx, the plugin shows rules you can give your host.

= Signs of tampering =

* Finds administrator accounts that are hidden from the Users screen, a common sign of a hacked site.
* Lists must-use plugins and drop-ins, and flags any new or changed file after you review them.
* Compares WordPress core files with the official checksums from WordPress.org when you press the button, or daily if you turn that on.
* Checks file permissions, and points out unused plugins and themes.

= Settings =

* Security: your score, the checks, and one-click fixes.
* Security > Hardening: every hardening switch on one screen.
* Security > Approvals: turn on approvals and review accounts waiting for you.
* Security > Settings: tell the plugin about Cloudflare or another proxy, and list your own addresses so they are never locked out.
* Your profile: set up an authenticator app, email codes and backup codes.

== Installation ==

1. Install and activate the plugin.
2. Open your profile and set up an authenticator app under Two-factor login. Save the backup codes somewhere safe.
3. The setup screen opens after activation. Keep the ticked settings and press Apply.
4. If your site uses Cloudflare or another proxy, choose it under Security > Settings.
5. Go to Security > Approvals, tick the existing accounts you trust, enter a code from your app and turn approvals on.

== Frequently Asked Questions ==

= How do I secure my WordPress site with this plugin? =

Install it, set up an authenticator app on your profile, and turn on approvals under Security > Approvals. From then on, password guessing is blocked, logging in needs a code from your phone, and no new administrator can appear without your approval. Keep WordPress, your theme and your plugins up to date as well.

= Will it slow down my site? =

No. Its checks run when someone logs in or when WordPress checks an account's powers, and they are small. The security score and the core file check run only when you open the dashboard or press a button, unless you turn on the daily check.

= Do I need an account or an API key? =

No. There is nothing to sign up for. The plugin works entirely on your own site.

= I'm locked out. What now? =

Add `define( 'SWPH_RECOVERY_MODE', true );` to wp-config.php. That pauses lockouts, two-factor, approvals, the hardening switches and the custom login address, so you can log in and fix things. Remove the line when you're done.

= I forgot my custom login address =

Add `define( 'SWPH_DISABLE_LOGINURL', true );` to wp-config.php, log in at wp-login.php, and check the address under Security > Hardening. You also got it by email when you set it.

= Something broke after I turned on a switch =

Each switch can be turned off again under Security > Hardening. If you can't reach the dashboard, add `define( 'SWPH_DISABLE_HARDENING', true );` to wp-config.php to pause them all. The .htaccess rules are undone automatically if the site stops loading, and they also go when you switch the plugin off.

= Does deleting the plugin leave anything behind? =

No, it removes its settings, the lines it wrote to wp-config.php and its block in .htaccess. If you added the `SWPH_GATE_KEY` line by hand, remove that line yourself.

= Does it work with WooCommerce? =

Yes. Shop customers count as basic accounts, so they never need approval, and login limits cover the My Account form.

= Do login limits cover single sign-on (SSO)? =

No. Login limits do not cover sign-ins through Jetpack SSO or other services that handle logins separately. Those services check their own logins.

= Does it work on multisite? =

Login protection and two-factor login do. Owner approvals are not available on multisite yet.

= What does it change in my files? =

Only what you turn on, always inside clearly marked comments, and always checking your site still loads afterwards, undoing the change if it doesn't:

* Approvals add one line, `SWPH_GATE_KEY`, to wp-config.php, and copy a small file to wp-content/mu-plugins so approvals keep working if the plugin's files are tampered with.
* Hiding PHP errors adds `WP_DEBUG_DISPLAY` to wp-config.php.
* Server rules go in a marked block at the top of .htaccess.

Every other switch works without touching files. Deleting the plugin removes all of it.

= Does it contact any outside service? =

Only if you ask it to. The core file check asks api.wordpress.org, the service WordPress itself uses for updates, for the official file checksums. It sends your WordPress version and language (and, like every request WordPress makes, your site address in the user agent), and runs only when you press the button or turn on the daily check. Two-factor QR codes are drawn in your browser. The plugin sends emails only from your own site: login codes, your new login address if you set one, and notices to the site owner when an account is waiting for approval.

== Privacy ==

The plugin stores, on your own site: hashed IP addresses and account IDs for counting failed logins (deleted after their time window), a browser cookie that marks devices you have logged in from, and each user's two-factor settings. It sends no data anywhere else, except the WordPress version, language and site address sent to WordPress.org when you run the core file check.

== Credits ==

* QR codes are drawn with qrcode-generator by Kazuhiko Arase, MIT license.

== Screenshots ==

1. Approvals: new admins and role upgrades wait here until you approve them with your authenticator app.
2. The two-factor step at login, with a backup-code fallback.
3. Setting up the authenticator app from your profile.
4. Settings: visitor addresses behind Cloudflare or a proxy, and addresses that are never locked out.

== Changelog ==

= 1.1.0 =
* New: security score on the Security dashboard, with one-click fixes and plain-language steps.
* New: one-step setup screen after activation.
* New: XML-RPC limits or off, REST API user list hidden, author scans blocked, pingbacks off.
* New: file editor off, PHP errors hidden from visitors, HTTPS for logins and the admin area.
* New: .htaccess rules with an automatic site check and rollback.
* New: security headers, each with its own switch, including HSTS on HTTPS sites.
* New: hidden administrator scan, must-use plugin and drop-in watch, core file check against WordPress.org.
* New: locked sign-up settings, application passwords by role, and an optional custom login address.
* Changed: proxy and allow-list settings moved to Security > Settings.
* Tested with WordPress 7.2.
* Includes all 1.0.1 fixes.

= 1.0.1 =
* Tested with WordPress 7.2.
* Tidier database queries for the login counters.
* Clearer plugin description and FAQ.

= 1.0.0 =
* First public release.
* Login protection on every login path, with lockouts that can't be used to lock out the real owner.
* Two-factor login with authenticator apps, email codes and backup codes.
* Owner approval for new admins and role upgrades, signed with a key in wp-config.php.
* Cloudflare and proxy setup, and an allow list for your own addresses.
