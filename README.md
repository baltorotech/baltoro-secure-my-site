# Baltoro Secure My Site

A WordPress security and hardening plugin. It hardens your site against common
attacks, adds two-factor login and login protection, and makes every new admin
or role upgrade wait for the site owner's 2FA-confirmed approval.

This repository holds the free plugin, which is published on WordPress.org.
Every feature in it is free, with no locked or expiring features.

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
