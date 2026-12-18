=== EasyCloud Exposure Audit ===
Contributors: easycloudsolutions
Tags: security, hardening, xmlrpc, backup, nginx
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.9
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Finds downloadable backups and other classic exposures, hardens what a plugin safely can, and writes the exact server rule for what it can't.

== Description ==

Exposure Audit is honest about what a PHP plugin can and cannot enforce.

= Enforced by the plugin =

These requests pass through WordPress, so Exposure Audit blocks them directly:

* Disable XML-RPC and pingbacks. Requests to `xmlrpc.php` are stopped before the rest of WordPress loads.
* Block `?author=N` username discovery, hide the REST users endpoint from visitors, drop the users sitemap, and remove author details from oEmbed responses.
* Send security headers: `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy`.
* Remove the WordPress version tag.
* Disable the built-in plugin and theme file editors. Updates still work.
* Show one generic login error instead of hints about which part was wrong.

= Found, for you to remove =

Stray copies such as `wp-config.php.bak` or `wp-config.txt`, a public
`debug.log`, and `readme.html` are reported with their location. Exposure Audit
never deletes or changes a file. Remove them over SFTP or with your host's
file manager, then click Scan again.

= Found, with a ready-to-paste server rule =

nginx serves static files without running PHP, so no plugin can block them.
Exposure Audit doesn't pretend otherwise. It finds these exposures and writes the rule
for your server:

* Backup archives that download over the web, from UpdraftPlus, Duplicator, All-in-One WP Migration and BackWPup.
* PHP files in the uploads folder: a FAIL for dangerous calls or request input (possible webshells), a WARN for any other PHP that runs, and a FAIL for a `.htaccess`, `.user.ini` or `php.ini` there that makes PHP run.
* A public `.git` folder.
* Directory listings.

The same rule also blocks more than the scan reports: other dotfiles such as `.env` (it leaves `/.well-known/` open), leftover copies anywhere on the site ending in `.bak`, `.old`, `.sql`, `.sql.gz` or `~`, and anything in the content folder whose name starts with `backup-` or `backup_`.

Exposure Audit tests backup folders by requesting real files inside them, not the
folder. A blank `index.html` can make a folder look safe while its archives
still download by name. It requests one file of each kind, archives first, up to
five per folder and two folder levels down; a folder holding more is reported as
not fully checked, never as clean.

On multisite, the screen is for network administrators only: the scan covers the
whole install, not one site.

Before trusting any result, Exposure Audit requests a core WordPress file that is
always public, with a new query string each scan so a CDN cache cannot answer for
the server. If that request fails, or a CDN or firewall answers it with an
error or a challenge, every web check is marked unknown. Exposure Audit never reports a clean result
for a check it couldn't run.

== Installation ==

1. Install and activate the plugin.
2. Open Tools > EasyCloud Exposure Audit to see the scan.
3. Review the runtime hardening options. All are on by default.
4. If the scan shows a server rule, paste it into your nginx or Apache config, then click Scan again.

== Frequently Asked Questions ==

= Will disabling XML-RPC break anything? =

It stops the WordPress mobile app, Jetpack's older connection features and
other tools that publish over XML-RPC. Turn the option off if you use them.

= Why can't Exposure Audit block backup files itself? =

On nginx, and on Apache for files that exist on disk, the web server returns
static files without running WordPress. Only a server rule can block them.

= Why doesn't Exposure Audit delete stray files for me? =

It reports them and leaves every file alone. Deleting files in the WordPress
root is a job for an administrator who can see what the file is. Remove the
file over SFTP or with your host's file manager, then click Scan again.

= How often does the scan run? =

When you open the screen, and then at most once every 15 minutes. The screen
shows how old the result is. Click Scan again for a fresh one, for example
after you add a server rule or remove a file.

= Does the scan send data anywhere? =

No. Every request goes from your site to its own public URLs, and no scan
data is sent to any third party. On a site behind a CDN, those requests pass
through the CDN, which sees them coming from your server's own address, not
from a visitor.

= The scan says "unknown". What does that mean? =

Your host, CDN or firewall blocks the site from requesting its own URLs.
When a CDN or firewall answered, the scan shows the HTTP status it got. Exposure Audit can't see what visitors
see, so it reports the check as not run. Allow requests from the server to
itself, then scan again.

When Cloudflare answers with a challenge page, the answer says nothing about
the file, so the check is reported as unknown and says so.

A check is also "unknown" when the file's address redirects somewhere else.
The file may be public at the new address, so Exposure Audit names the address and
leaves the verdict to you.

The same goes for a file that WordPress serves from another host, such as a
CDN, for a folder PHP cannot read, for a linked folder inside uploads (the scan
does not follow links), and for an uploads folder too large to scan in full.
A suspicious PHP file found elsewhere in uploads is still reported. Exposure Audit only requests your site's own addresses.

== Changelog ==

= 1.0.9 =
* Fix: the `index.php` that WPForms writes into its cache folders (it only sends a 404) no longer fails the uploads check. Only an exact copy (LF or CRLF line endings) is skipped; any other content is judged as before.

= 1.0.8 =
* Security: the uploads check reads files with PHP's tokenizer, so comments no longer hide a dangerous call, and it knows many more of them (`system`, `exec`, `assert`, `popen`, backticks, `$f()`, `php://input` and others). It reads 1 MB of each file instead of 4 KB, also checks names like `x.php.jpg`, and reports `.htaccess`, `.user.ini` and `php.ini` files in uploads that make the server run PHP. It stops after 10 seconds and says the scan is incomplete.
* Change: other PHP that runs code in uploads is now a WARN. Before, a PHP file with no known pattern read as OK.
* Security: backup folders are tested with up to five files each, one of each kind, archives first, two folder levels down. Before, only the first file was requested, so a blocked log could hide a served archive. A folder with more than that is reported as not fully checked.
* Security: on multisite, the screen, the rescan and the settings need a network administrator.

= 1.0.7 =
* Change: the server rule blocks more than it did. It now covers every dotfile (such as `.env`), not only `.git`, and leaves `/.well-known/` open; files ending in `.old`, `.swo`, `.sql.gz` or `~`; and anything in the content folder whose name starts with `backup-` or `backup_`. The scan checks the same things as before.
* Change: the nginx rule now says to place it above every other regex `location`, not only the PHP one. A static-file or caching `location` placed first would still serve a `.sql.gz` dump or a `.jpg` inside a blocked folder.

= 1.0.6 =
* Fix: on Windows servers the PHP-in-uploads check reported that the uploads folder could not be read and never scanned it. It now scans there as it does on Linux.

= 1.0.5 =
* Fix: a log file in uploads that halts on its first line, such as `<?php exit(0); ?>`, is no longer reported as a possible webshell when its logged text mentions `eval(` or a request variable.
* Fix: when Cloudflare answers the scan with a challenge page, the check is reported as unknown instead of blocked. The core file the scan checks first is requested with a new query string each time, so a cached copy cannot stand in for your server.
* Fix: one unreadable folder in uploads no longer stops the PHP-in-uploads check; the rest is scanned and a suspicious file is still reported. An uploads folder that can be listed but not opened, and a linked folder, are reported as not fully scanned instead of clean.

= 1.0.4 =
* New: the scan result is kept for 15 minutes, with a Scan again button. Opening the screen no longer runs the full scan every time.
* Change: option titles and status words on the screen can be translated.
* Change: Exposure Audit no longer deletes files. Stray `wp-config` copies, a public `debug.log` and `readme.html` are reported for an administrator to remove.
* Fix: BackWPup backup folders are found in BackWPup 5's folder layout as well as the older one, and when the uploads folder is in a custom location. The server rule covers them there.
* Fix: the scan only requests your site's own addresses. When WordPress serves the uploads or content folder from another host, it checks this server's own copy or reports the check as unknown, and it no longer writes an uploads rule that could match the whole site.

= 1.0.3 =
* Change: the plugin is now named EasyCloud Exposure Audit. Checks and hardening are unchanged.

= 1.0.2 =
* Fix: when an address keeps redirecting to itself, the scan result now says so. Before, it said the request went to another address.

= 1.0.1 =
* Security: the author block now covers POST requests and values such as `1,2`. oEmbed responses no longer name the author to visitors.
* Security: the scan follows a redirect only on the same host and path. Any other redirect is reported as "unknown" instead of OK.
* Security: on multisite, deleting files needs a network administrator.
* Fix: the uploads scan counts only PHP-like files toward its limit, and reports "unknown" when the folder is too large to finish.
* Fix: a file starting with `<?php die;` is treated as harmless only when it really halts at once.
* Fix: the server rules also deny `.pht` files in uploads.

= 1.0.0 =
* Initial release: runtime hardening, exposure scan with one-click removal of stray files, and server rules for static exposures.
