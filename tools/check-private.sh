#!/usr/bin/env bash
# Fails if the commit would publish something private. Run by the pre-commit
# hook (.githooks/pre-commit) and by GitHub Actions on every push.
#
#  1. No tracked file may match .gitignore (e.g. a force-added config.php).
#  2. The sensitive paths must still be ignored, so .gitignore can't be
#     weakened by accident.
#  3. No AWS keys or private keys in any tracked file.
#  4. Optional, local only: .private-patterns (itself ignored) lists your own
#     IPs, emails and hostnames, one per line; none may appear in tracked files
#     or in the commit author.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2
fail=0
bad() { echo "check-private: $*" >&2; fail=1; }

# 1. Tracked (staged) files that .gitignore says should not be there.
while IFS= read -r f; do
  [ -n "$f" ] && bad "tracked but ignored by .gitignore: $f (git rm --cached '$f')"
done < <(git ls-files --cached --ignored --exclude-standard)

# 2. Paths that must stay ignored.
for p in .aws/credentials .aws/config pub/.htaccess sg-admin/lib/config.php \
         logs/access.log sg-admin/data/changes.jsonl sg-admin/vendor/autoload.php \
         .env server.pem server.key .private-patterns; do
  git check-ignore -q --no-index "$p" || bad ".gitignore no longer ignores $p"
done

# 3. Secrets by shape, in the staged version of every tracked file.
secret_re='(AKIA|ASIA)[0-9A-Z]{16}|aws_secret_access_key|-----BEGIN [A-Z ]*PRIVATE KEY-----'
if hits=$(git grep --cached -nIE "$secret_re" -- . ':!tools/check-private.sh'); then
  bad "possible secret:"; echo "$hits" >&2
fi

# 4. Your own private strings (local file, never committed).
if [ -f .private-patterns ]; then
  pats=$(grep -vE '^\s*(#|$)' .private-patterns)
  if [ -n "$pats" ]; then
    if hits=$(git grep --cached -nIiF -f <(printf '%s\n' "$pats") -- .); then
      bad "private text found (see .private-patterns):"; echo "$hits" >&2
    fi
    ident=$(git var GIT_AUTHOR_IDENT 2>/dev/null; git var GIT_COMMITTER_IDENT 2>/dev/null)
    if printf '%s\n' "$ident" | grep -qiF -f <(printf '%s\n' "$pats"); then
      bad "commit author/committer contains private text: set git config user.email to your GitHub noreply address"
    fi
  fi
fi

[ "$fail" = 0 ] && echo "check-private: ok"
exit "$fail"
