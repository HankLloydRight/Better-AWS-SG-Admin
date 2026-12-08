# Better AWS SG Admin

Disclaimer: 100% Claude

A clearer front end for AWS security groups in Virginia (us-east-1), Ohio
(us-east-2) and Oregon (us-west-2).

## Setup on a new server
- `cp pub/.htaccess.example pub/.htaccess` and put your IP(s) on the `Require ip` line.
- `cp sg-admin/lib/config.example.php sg-admin/lib/config.php` and edit regions and labels.
- `cd sg-admin && composer install`
- Both real files are in `.gitignore` because they hold your addresses.

## Before committing (public repo)
`tools/check-private.sh` stops a commit that would publish something private:
files that `.gitignore` excludes (force-added with `git add -f`), a weakened
`.gitignore`, AWS or private keys, and your own strings listed in
`.private-patterns` (an ignored local file: your IPs, email, hostnames). It also
refuses a commit whose author email is in that list.
- Turn on the pre-commit hook once per clone: `git config core.hooksPath .githooks`
- GitHub Actions runs the same check (without `.private-patterns`) on every push.

## Layout
- `pub/` — web root of https://sg.example.com (vhost `/etc/httpd/conf.d/sg.example.com.conf`).
  `index.html`, `app.js` (views), `model.js` (labels, warnings; no DOM), `cidr.js`,
  `app.css`, `api.php` (routes to the code below). `.htaccess` = client-IP allowlist.
- `sg-admin/lib/` — PHP: `config.php` (regions, address labels, Cloudflare ranges,
  sensitive ports), `Inventory.php` (reads AWS), `RuleChanges.php` (validates and
  applies edits), `ChangeLog.php`.
- `sg-admin/bin/expire.php` — removes rules whose `sg-admin:expires` tag has passed.
  Run every 5 min by `sg-admin-expire.timer` (systemd).
- `sg-admin/data/` — `changes.jsonl` (change log), `php-error.log`. Owned by sgadmin.
- `sg-admin/vendor/` — AWS SDK for PHP (composer; `composer update` as web to upgrade).
- `sg-admin/tests/` — `php backend_test.php /home/aws/sg-admin` (fake AWS) and
  `sgmodeltest.py` (model logic, needs the `quickjs` pip package).
- `.aws/` — AWS keys. `bin/aws` — the AWS CLI using those keys.
- `iam-policy.json` — the permissions the tool needs.

## Security
- Cloudflare Access in front, plus `pub/.htaccess` (`Require ip …`). The real client
  IP comes from mod_remoteip (`/etc/httpd/conf.d/00-security.conf`). If your home
  IP changes, edit `pub/.htaccess` (and the label in `config.php`).
- PHP for this site runs in its own php-fpm pool as user `sgadmin`
  (`/etc/php-fpm.d/sgadmin.conf`). Only sgadmin (group) and web can read `.aws`;
  the PHP pool of the other sites on the server (user apache) cannot.
- POSTs need the `X-SG-Admin: 1` header and a JSON body (blocks cross-site forms).
- Every edit checks the group has not changed since the page loaded, adds new
  rules before removing old ones, and is logged in `sg-admin/data/changes.jsonl`.

## AWS credentials
1. IAM user (e.g. `sg-admin`) with the policy in `iam-policy.json`, plus an access key.
2. `sudo -u web /home/aws/bin/aws configure` (region us-west-2, output json)
3. `sudo chmod 640 /home/aws/.aws/config /home/aws/.aws/credentials && sudo chgrp sgadmin /home/aws/.aws/*`
4. `sudo -u web /home/aws/bin/aws sts get-caller-identity`

## Logs
- Apache logs for this site: `/home/aws/logs/{access,error}.log`. httpd runs with
  ProtectHome=read-only, so `/etc/systemd/system/httpd.service.d/home-logs.conf`
  allows writes to that folder only. Rotation: `/etc/logrotate.d/httpd-home`.

## Checks
- `systemctl list-timers sg-admin-expire.timer`, `journalctl -u sg-admin-expire`
