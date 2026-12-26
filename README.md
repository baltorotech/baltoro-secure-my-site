![Baltoro Secure My Site: security hardening, two-factor login and owner approval for new admins](.wordpress-org/banner-1544x500.png)

# Baltoro Secure My Site

[![WordPress.org version](https://img.shields.io/wordpress/plugin/v/baltoro-secure-my-site)](https://wordpress.org/plugins/baltoro-secure-my-site/)
[![Active installs](https://img.shields.io/wordpress/plugin/installs/baltoro-secure-my-site)](https://wordpress.org/plugins/baltoro-secure-my-site/)
[![Rating](https://img.shields.io/wordpress/plugin/stars/baltoro-secure-my-site)](https://wordpress.org/plugins/baltoro-secure-my-site/reviews/)
[![License: GPL v2 or later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue)](LICENSE)
[![PHP 7.4 to 8.5](https://img.shields.io/badge/PHP-7.4%E2%80%938.5-777bb4)](#requirements)
[![WordPress 6.5+](https://img.shields.io/badge/WordPress-6.5%2B-21759b)](#requirements)

**82 protections in one plugin, all free.** [See the full list](HARDENING.md).

Worried your WordPress site could get hacked? Most break-ins start with a
guessed password, a known flaw in a plugin or a weak setting, and end with a
backdoor file or the attacker making themselves an administrator. This plugin
blocks every step: a firewall stops attacks before WordPress sees them, a
malware scan finds backdoors and web shells, login limits and two-factor login
stop password guessing, one click closes common WordPress holes, and every new
admin and role upgrade waits until you, the site owner, approve it with the
authenticator app on your phone. A security score shows you what's left to
fix.

This repository holds the free plugin for WordPress.org.
Every feature in it is free, with no locked or expiring features.

**Install:** [Baltoro Secure My Site on WordPress.org](https://wordpress.org/plugins/baltoro-secure-my-site/), or search for "Baltoro Secure My Site" under Plugins > Add New.

**Try it now:** [open a demo site in your browser](https://playground.wordpress.net/?blueprint-url=https://raw.githubusercontent.com/baltorotech/baltoro-secure-my-site/main/.wordpress-org/blueprints/blueprint.json) with WordPress Playground. It runs entirely in your browser, with nothing to install, and resets when you close the tab.

## 82 protections, all free

Everything below is in the plugin today, at no cost. See [HARDENING.md](HARDENING.md) for how each one works.

### Stops password guessing

- Locks out an address after 5 failed logins in 15 minutes
- Lockouts double on each repeat, up to a day
- Treats a whole IPv6 network as one address, so attackers can't hop around the limit
- Locks an account that's attacked from many places at once
- Never locks you out on a browser you've used before
- Counts tries at "admin", "root" and similar names as extra suspicious
- Refuses new accounts named "admin", "administrator", "root" and the like
- Covers every way in: the login form, XML-RPC, the REST API and WooCommerce
- Shows one generic error, so attackers can't tell which usernames exist
- Takes the same time for real and fake usernames, so timing doesn't give them away
- Sees real visitor addresses behind Cloudflare or a load balancer
- Lets you list your own addresses so they're never locked out

### Two-factor login

- Works with Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden and more
- Draws the setup QR code in your browser, so the secret never leaves your site
- Email codes for people without an app, with expiry and retry limits
- 10 one-time backup codes for a lost phone, stored scrambled
- Required for administrators by default, after a 7-day grace period
- Wrong codes count as failed logins
- No way to skip the code step
- XML-RPC and the REST API refuse a password alone
- Turning off your own app needs a current code; admins can reset a user's lost phone

### Owner approval for new admins

- Every new admin and role upgrade gets no powers until you approve it from your phone
- Catches every route: the Users screen, other plugins, the REST API, XML-RPC and direct database edits
- Approvals are signed with a key in wp-config.php, so they can't be faked in the database
- A later role change, or a password or email changed in the database, needs approving again
- Powers a plugin adds to a role wait for your approval too
- Only you can switch the plugin off or change your account, so a stolen admin session can't take over
- Authenticator secrets are encrypted
- A must-use plugin keeps approvals working even if the plugin's files are tampered with
- Open registration can't hand out admin roles
- Emails you when something is waiting, without being able to approve anything itself

### Safety nets

- Every protection can be switched off and undone
- Checks your site still loads after every file change, and undoes it if not
- A recovery switch in wp-config.php gets you back in if you're locked out
- No account needed: every protection runs on your own site, and nothing is sent anywhere unless you turn it on

### Security score and setup

- A score out of 100, with every check explained in plain words
- One-click fixes, and clear steps for anything the plugin can't fix
- A one-step setup screen with the safe settings ticked for you
- Your score on the WordPress dashboard, with a Recheck now button
- Optional automatic updates for this plugin, and a check for plugins that don't update themselves

### Firewall

- Blocks SQL injection, cross-site scripting, path traversal, code injection and attack tools before WordPress acts on a request
- Never checks administrators, and never blocks editors for writing about code
- On from the start on new installs, with a test that your own pages still open
- Watch-only mode to try it first
- An off switch for every rule, and a list of what was blocked
- Optional extended protection that runs before WordPress loads
- Optional signed rule updates for specific plugin and theme flaws

### Malware scan

- Finds backdoors, web shells, obfuscated code, injected scripts and PHP hidden in uploads
- Never changes or deletes a file
- Shows the matching line and what to do next
- Runs on a button or every week or day, and emails you about new findings

### Alerts

- Browser alerts for malware, waiting admins, switched-off protections and attacks, sent straight to your browser
- Optional email alerts, daily summaries and a weekly report

### Closes common WordPress holes

- Limits XML-RPC (Jetpack and the app keep working) or turns it off
- Hides the user list in the REST API from visitors
- Blocks author scans, author sitemaps and author names in embeds
- Turns off pingbacks and trackbacks
- Turns off the theme and plugin file editor
- Hides PHP errors from visitors
- Uses HTTPS for logins and the admin area
- Locks the sign-up settings, so a plugin bug can't open them
- Allows application passwords only for the roles you choose
- Optional custom login address, off by default

### Security headers

- nosniff, so uploads can't run as scripts
- Referrer-Policy
- Clickjacking protection
- Hides X-Powered-By
- HSTS on HTTPS sites

### Server rules (.htaccess)

- Blocks PHP files in uploads
- Blocks direct access to wp-includes
- Protects wp-config.php, .htaccess, readme.html, license.txt and install.php
- Turns off folder listings
- Blocks backups, logs, database dumps, .git and .env files
- Checks your site after each change and rolls back if it breaks
- Shows matching rules for nginx

### Signs of tampering

- Finds administrator accounts hidden from the Users screen
- Watches must-use plugins and drop-ins for new or changed files
- Checks core files against the official WordPress.org checksums
- Checks file permissions
- Points out unused plugins and themes

![Approvals: new admins and role upgrades wait until the site owner approves them with an authenticator app](.wordpress-org/screenshot-1.png)

## How you can help

New contributors are welcome, and you don't need to be a security expert.

- **Pick a starter task:** [good first issues](https://github.com/baltorotech/baltoro-secure-my-site/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) are small and well described. Comment on one to claim it.
- **Test it:** try the [demo site](https://playground.wordpress.net/?blueprint-url=https://raw.githubusercontent.com/baltorotech/baltoro-secure-my-site/main/.wordpress-org/blueprints/blueprint.json) or install it on a test site, and [report anything odd](https://github.com/baltorotech/baltoro-secure-my-site/issues/new/choose).
- **Improve the words:** clearer help text, FAQ entries and docs make a big difference for site owners.
- **Ask or suggest:** questions and ideas go in [Discussions](https://github.com/baltorotech/baltoro-secure-my-site/discussions).

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request, and
please follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Requirements

- WordPress 6.5 or later
- PHP 7.4 to 8.5

## Development

```sh
composer install
composer lint   # WordPress Coding Standards and PHP compatibility
composer test   # PHPUnit
```

CI also runs the unit tests on every supported PHP version, runs
WordPress's Plugin Check, and tests a real WordPress site with WP_DEBUG on. See [CONTRIBUTING.md](CONTRIBUTING.md) before you
open a pull request.

## Security

Please don't report vulnerabilities in public issues. See
[SECURITY.md](SECURITY.md) for how to report one privately.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
