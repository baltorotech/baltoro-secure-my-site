![Baltoro Secure My Site: security hardening, two-factor login and owner approval for new admins](.wordpress-org/banner-1544x500.png)

# Baltoro Secure My Site

<!-- When the WordPress.org listing is live, uncomment these badges and the listing link below.
[![WordPress.org version](https://img.shields.io/wordpress/plugin/v/baltoro-secure-my-site)](https://wordpress.org/plugins/baltoro-secure-my-site/)
[![Active installs](https://img.shields.io/wordpress/plugin/installs/baltoro-secure-my-site)](https://wordpress.org/plugins/baltoro-secure-my-site/)
[![Rating](https://img.shields.io/wordpress/plugin/stars/baltoro-secure-my-site)](https://wordpress.org/plugins/baltoro-secure-my-site/reviews/)
-->
[![License: GPL v2 or later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue)](LICENSE)
[![PHP 7.4 to 8.5](https://img.shields.io/badge/PHP-7.4%E2%80%938.5-777bb4)](#requirements)
[![WordPress 6.5+](https://img.shields.io/badge/WordPress-6.5%2B-21759b)](#requirements)

A WordPress security and hardening plugin. It hardens your site against common
attacks, adds two-factor login and login protection, and makes every new admin
or role upgrade wait for the site owner's 2FA-confirmed approval.

This repository holds the free plugin for WordPress.org.
Every feature in it is free, with no locked or expiring features.

**Install:** coming soon to WordPress.org.
<!-- When live, replace the line above with:
**Install:** [Baltoro Secure My Site on WordPress.org](https://wordpress.org/plugins/baltoro-secure-my-site/), or search for "Baltoro Secure My Site" under Plugins > Add New.
-->

**Try it now:** [open a demo site in your browser](https://playground.wordpress.net/?blueprint-url=https://raw.githubusercontent.com/baltorotech/baltoro-secure-my-site/main/.wordpress-org/blueprints/blueprint.json) with WordPress Playground. It runs entirely in your browser, with nothing to install, and resets when you close the tab.

![Approvals: new admins and role upgrades wait until the site owner approves them with an authenticator app](.wordpress-org/screenshot-1.png)

## Features

- **Owner approval for new admins:** every new administrator, and every role upgrade, gets no extra powers until you approve it with a code from your authenticator app.
- **Two-factor login:** authenticator apps, email codes and one-time backup codes, enforced by role.
- **Login protection:** limits failed logins and locks out attackers on every login path, including XML-RPC and application passwords.
- **Safe by design:** every change can be undone, file edits are backed up and checked, and a recovery constant gets you back in if you're locked out.

**Full list:** [everything the plugin protects, in plain words](HARDENING.md).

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

CI also runs the unit tests on every supported PHP version and runs
WordPress's Plugin Check. See [CONTRIBUTING.md](CONTRIBUTING.md) before you
open a pull request.

## Security

Please don't report vulnerabilities in public issues. See
[SECURITY.md](SECURITY.md) for how to report one privately.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
