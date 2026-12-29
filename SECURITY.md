# Security policy

OpenWAF runs as root inside aaPanel and changes your web server configuration, so security reports are taken seriously.

## Reporting a vulnerability

**Please do not open a public issue.** Report privately through GitHub:
**Security → Report a vulnerability** on <https://github.com/zeeemughal/openwaf-aapanel/security/advisories/new>.

Include the plugin version, aaPanel version, OS, and steps to reproduce. You should get a first answer within 7 days.
Please give us reasonable time to release a fix before disclosing details.

## Scope

In scope: the plugin code in this repository (panel methods, generated Apache/ModSecurity configuration, cron scripts,
install/uninstall). Examples: a way to inject Apache directives through plugin settings, a panel method reachable without
login, cross-site scripting in the plugin UI, a way to make Apache fail to start.

Out of scope: vulnerabilities in ModSecurity, the OWASP Core Rule Set, aaPanel itself or Apache — please report those to
their projects. Rule bypasses that work against the default OWASP CRS belong to the CRS project.

## Updates

*Install update* (see the README) downloads the release zip and its `.sha256` file from this repository's GitHub
release over verified HTTPS. The `.sha256` comes from the same release, so the check detects a damaged download, not
a tampered release: it gives the same trust as downloading the zip by hand. Nothing is installed without an admin's
click and confirmation.

## Supported versions

Only the latest release receives security fixes.
