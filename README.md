# Better AWS SG Admin

Disclaimer: 100% Claude

A clearer front end for AWS security groups and EC2 in Virginia (us-east-1),
Ohio (us-east-2) and Oregon (us-west-2).

## EC2 pages
Instances, AMIs, Volumes, Snapshots, Security groups, Elastic IPs, Key pairs and
Network interfaces each have a list and a page per item. Everything is shown by
name, and every detail page has a "How it connects" tree: an instance with its
AMI, key pair, disks (and their latest snapshots), interfaces, Elastic IPs and
groups; an AMI with its snapshots and the instances running it; a snapshot with
its volume, instance, AMI and the volumes made from it; and so on.
- **Suggested names** (italic, marked "suggested"): when AWS has no Name tag, a
  name is worked out from the links, such as `web-1 root disk`, `web-1 uploads
  2026-12-05` for a snapshot of that volume, the AMI name for the snapshots made
  by CreateImage, or `Load balancer prod-alb` for an ELB interface. Save one with
  Rename, or save a whole region's at once with "Name N unnamed … from suggestions".
- **Changes this site makes**: the Name tag on anything, the Description tag
  (shown where AWS has no editable description), a blank AMI or network
  interface description, and Start / Stop / Reboot of an instance (typed
  confirmation; never Stop or Reboot on the server running this site). Every
  change is in the change log.
- **Everything else** (terminate, delete, detach, deregister, release, resize) is
  an "Open in AWS" link to the item's console page. The IAM policy does not
  allow any of it either.
- **Warnings** adds money and tidy-up items: unattached volumes and Elastic IPs
  (with rough monthly cost), snapshots whose volume is gone and that no AMI uses,
  unused AMIs and key pairs, unencrypted volumes, instances without a Name.

**[Try the demo](https://hanklloydright.github.io/Better-AWS-SG-Admin/)**: the real
page with made-up data. Edits work, but stay in your browser.

## Setup on a new server
- `cp pub/.htaccess.example pub/.htaccess` and put your IP(s) on the `Require ip` line.
- `cp sg-admin/lib/config.example.php sg-admin/lib/config.php` and edit regions and labels.
- `cd sg-admin && composer install`
- Set `passkey_rp_id` in `config.php` to the site's host name, then add your first
  passkey (see Passkeys below).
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
  `index.html`, `app.js` (views), `ec2.js` (EC2 lists, detail pages, trees,
  dialogs), `auth.js` (passkey prompts), `model.js` (labels, warnings; no DOM),
  `ec2model.js` (EC2 links, suggested names, warnings, console links; no DOM), `cidr.js`,
  `app.css`, `api.php` (routes to the code below). `.htaccess` = client-IP allowlist.
- `sg-admin/lib/` — PHP: `config.php` (regions, address labels, Cloudflare ranges,
  sensitive ports, `self_instance_id`), `Inventory.php` (reads AWS), `RuleChanges.php`
  (validates and applies rule edits), `Ec2Changes.php` (Name/Description tags, blank
  descriptions, start/stop/reboot), `ChangeLog.php`, `Auth.php` (passkeys and sign-in sessions).
- `sg-admin/bin/passkey.php` — add, list and revoke passkeys; end sessions.
- `sg-admin/bin/expire.php` — removes rules whose `sg-admin:expires` tag has passed.
  Run every 5 min by `sg-admin-expire.timer` (systemd).
- `sg-admin/data/` — `changes.jsonl` (change log), `auth.json` (passkey public keys,
  sessions), `auth.jsonl` (sign-in log), `php-error.log`. Owned by sgadmin.
- `sg-admin/vendor/` — AWS SDK for PHP and lbuchs/webauthn (composer; `composer update`
  as web to upgrade).
- `sg-admin/tests/` — `php backend_test.php /home/aws/sg-admin` (fake AWS),
  `php auth_test.php /home/aws/sg-admin` (software passkey),
  `sgmodeltest.py pub` (model and EC2 model logic) and `demotest.py .` (demo
  backend); the Python ones need the `quickjs` pip package.
- `.aws/` — AWS keys. `bin/aws` — the AWS CLI using those keys.
- `iam-policy.json` — the permissions the tool needs. Tags are limited to the keys
  `Name` and `Description`; instances can be started, stopped and rebooted, never
  terminated; nothing can be deleted. Put your server's public IP in
  `OnlyFromTheServer` (or keep a filled-in copy as `iam-policy.local.json`, which is ignored).

## Demo
`tools/build-demo.sh` builds the page as static files with `demo/mock-api.js`
answering in the browser instead of `api.php`: same actions, same checks
(port ranges, addresses, descriptions, "changed since you opened it"), made-up
data from `demo/data.js` (documentation-only IP ranges and invented ids). A page
marked `data-demo` loads the mock; the live page never does. Visitors' changes are
kept in localStorage until "Reset demo". The `Demo site` GitHub Actions workflow
tests it (`sg-admin/tests/demotest.py`) and publishes it to GitHub Pages on every
push that touches `pub/` or `demo/`. Preview locally:
`tools/build-demo.sh && python3 -m http.server -d dist/demo 8000`.

## Passkeys
Every API call except the sign-in steps needs a passkey sign-in, which lasts
`session_hours` (24) from the moment you sign in; then the page asks again and
carries on where you were. Passkeys can only be added from the server:

    sudo -u sgadmin php /home/aws/sg-admin/bin/passkey.php add "1Password"

It prints a one-time link (10 minutes). Open it in the browser whose password
manager should keep the passkey. Add a second one (another device or a hardware
key) as a spare. Other commands: `list`, `revoke <id>`, `signout` (ends every
session), `log`. Deleting `sg-admin/data/auth.json` removes every passkey.
The server keeps only public keys; nothing in it lets anyone sign in.

## Security
- Passkey sign-in (above), required by the app itself, so it still holds if the
  network rules below are ever opened by mistake.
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
   The `OnlyFromTheServer` statement makes the key useless anywhere but your server's
   IP; the server needs a fixed (Elastic) IP for that.
2. `sudo -u web /home/aws/bin/aws configure` (region us-west-2, output json)
3. `sudo chmod 640 /home/aws/.aws/config /home/aws/.aws/credentials && sudo chgrp sgadmin /home/aws/.aws/*`
4. `sudo -u web /home/aws/bin/aws sts get-caller-identity`

## Logs
- Apache logs for this site: `/home/aws/logs/{access,error}.log`. httpd runs with
  ProtectHome=read-only, so `/etc/systemd/system/httpd.service.d/home-logs.conf`
  allows writes to that folder only. Rotation: `/etc/logrotate.d/httpd-home`.

## Checks
- `systemctl list-timers sg-admin-expire.timer`, `journalctl -u sg-admin-expire`
