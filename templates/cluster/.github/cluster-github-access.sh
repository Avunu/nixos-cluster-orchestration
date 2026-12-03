#!/usr/bin/env bash
# The runner's read access to this site's private GitHub repositories, for the rest of
# the job: the same read-only tokens the nodes get (the library's
# modules/github-access.nix), from the same cluster-ci Worker, so that no GitHub App
# key and no personal token is a secret of this repository.
#
#   bash .github/cluster-github-access.sh [BRANCH]
#
# The Worker is asked with a reader's bearer token (its READER_TOKENS; `avc ci reader`
# makes one) that may ask for read tokens and for nothing else. It answers with tokens
# for the repositories `main` uses and, given BRANCH, a branch of this repository, for
# what that branch adds of an owner `main` already reads: a pull request that adds a
# private input is built before it is merged. Which repositories is read by the Worker
# from this repository, never from what is asked.
#
# Written for the steps after this one, through $GITHUB_ENV:
#   NIX_CONFIG       `extra-access-tokens = github.com/<owner>/<repo>=<token> …`, which Nix's
#                    `github:` fetcher reads (one entry per repository: Nix takes the
#                    longest prefix, so a public repository of the same owner is
#                    fetched with no token)
#   GIT_CONFIG_*     a credential helper for https://github.com, with useHttpPath, for
#                    `git+https://` inputs (a project with submodules), where Nix runs
#                    git, which reads no access-tokens
# The tokens are masked in the log, and kept under $RUNNER_TEMP, which the runner
# empties after the job. They last an hour, longer than any job here.
#
# With CLUSTER_CI_URL or CLUSTER_CI_TOKEN unset this does nothing, and the job reads
# public repositories only. A Worker that refuses or is away is a warning, not a
# failure: a job that needs no private repository must not fail for it, and one that
# does fails where it fetches, with GitHub's "not found".
#
# Needs bash, curl and jq (the workflows run it in `nix shell`), and nothing of the job
# but its environment: CLUSTER_CI_URL, CLUSTER_CI_TOKEN, RUNNER_TEMP, GITHUB_ENV.
set -euo pipefail

warn() { echo "::warning title=cluster-github-access::$*"; }

if [ -z "${CLUSTER_CI_URL:-}" ] || [ -z "${CLUSTER_CI_TOKEN:-}" ]; then
  echo "cluster-github-access: CLUSTER_CI_URL or CLUSTER_CI_TOKEN is not set; public repositories only"
  exit 0
fi
: "${RUNNER_TEMP:?}" "${GITHUB_ENV:?}"
branch=${1:-}

# Everything written here is the job's user's alone.
umask 077
dir="$RUNNER_TEMP/cluster-github"
rm -rf "$dir"
case $dir in *"'"*) warn "RUNNER_TEMP has a quote in it: $dir"; exit 0 ;; esac
mkdir -p "$dir/repos"
# The bearer token by file, never on a command line another process could read.
printf 'Authorization: Bearer %s\n' "$CLUSTER_CI_TOKEN" >"$dir/auth"

ask() {
  local body=$1 code
  code=$(curl -sS --max-time 60 --retry 2 --retry-all-errors -o "$dir/answer" -w '%{http_code}' \
    -H @"$dir/auth" -H 'Content-Type: application/json' -H 'User-Agent: cluster-github-access' \
    --data-binary "$body" "${CLUSTER_CI_URL%/}/agent/token") || code=000
  [ "$code" = 200 ] && return 0
  warn "the Worker answered $code for $body: $(head -c 300 "$dir/answer" 2>/dev/null || true)"
  return 1
}

if [ -n "$branch" ]; then
  body=$(jq -cn --arg b "$branch" '{branch: $b}')
  # A branch the Worker cannot read (a tag, a branch with no lock) still gets main's.
  ask "$body" || ask '{}' || exit 0
else
  ask '{}' || exit 0
fi

# Held to its shape: what is written into NIX_CONFIG and the helper's files is tokens
# and repository names, and nothing else the answer might hold.
if ! jq -e '
    (.tokens | type == "array")
    and all(.tokens[]; (.token | type == "string" and test("^[A-Za-z0-9_.~+/=-]+$"))
      and (.repositories | type == "array" and all(.[]; type == "string" and test("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"))))
  ' "$dir/answer" >/dev/null; then
  warn "the Worker's answer is not tokens and repository names"
  exit 0
fi

jq -r '.tokens[].token' "$dir/answer" | while IFS= read -r t; do echo "::add-mask::$t"; done

# One file per repository, named as the set spells it and in lower case: git names
# the repository as the flake's URL spells it, and GitHub does not tell the two apart.
pairs=()
while IFS=' ' read -r repo token; do
  pairs+=("github.com/$repo=$token")
  # Nix matches the key as the lock spells the repository, and case counts there.
  [ "${repo,,}" = "$repo" ] || pairs+=("github.com/${repo,,}=$token")
  for name in "$repo" "${repo,,}"; do
    mkdir -p "$dir/repos/${name%%/*}"
    printf '%s\n' "$token" >"$dir/repos/$name"
  done
done < <(jq -r '.tokens[] | .token as $t | .repositories[] | "\(.) \($t)"' "$dir/answer")

# git's credential helper: the repository it names, its token, or nothing. /bin/sh and
# its builtins, so that it works in any later step, whatever is on its PATH.
cat >"$dir/credential" <<EOF
#!/bin/sh
[ "\$1" = get ] || exit 0
host= path=
while IFS= read -r line && [ -n "\$line" ]; do
  case \$line in
    host=*) host=\${line#host=} ;;
    path=*) path=\${line#path=} ;;
  esac
done
[ "\$host" = github.com ] || exit 0
path=\${path%/}
path=\${path%.git}
case \$path in
  */*/* | */ | /* | .* | *..* | '') exit 0 ;;
  */*) ;;
  *) exit 0 ;;
esac
# Lower case only where tr is on the step's PATH: every spelling the set has is a file.
lower=
command -v tr >/dev/null 2>&1 && lower=\$(printf %s "\$path" | tr '[:upper:]' '[:lower:]')
for f in "$dir/repos/\$path" \${lower:+"$dir/repos/\$lower"}; do
  if [ -f "\$f" ] && IFS= read -r token <"\$f"; then
    printf 'username=x-access-token\npassword=%s\n' "\$token"
    exit 0
  fi
done
EOF
chmod 700 "$dir/credential"

delim="EOF_$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
{
  echo "NIX_CONFIG<<$delim"
  [ -z "${NIX_CONFIG:-}" ] || printf '%s\n' "$NIX_CONFIG"
  # extra-: added to the runner's own (a host-wide github.com token in its nix.conf, for
  # the API's rate limit on public inputs), which Nix then still sends where no
  # repository's entry is a longer match.
  [ "${#pairs[@]}" = 0 ] || echo "extra-access-tokens = ${pairs[*]}"
  echo "$delim"
  # After any GIT_CONFIG_* the job already has. The empty helper first: it clears the
  # helpers the runner's own git configuration names, which git would ask first and
  # stop at, so that for github.com this one is asked alone. As a shell command (`!`),
  # quoted: git runs a helper through the shell, and only a bare absolute path is
  # taken as a path.
  n=${GIT_CONFIG_COUNT:-0}
  echo "GIT_CONFIG_COUNT=$((n + 3))"
  echo "GIT_CONFIG_KEY_$n=credential.https://github.com.useHttpPath"
  echo "GIT_CONFIG_VALUE_$n=true"
  echo "GIT_CONFIG_KEY_$((n + 1))=credential.https://github.com.helper"
  echo "GIT_CONFIG_VALUE_$((n + 1))="
  echo "GIT_CONFIG_KEY_$((n + 2))=credential.https://github.com.helper"
  echo "GIT_CONFIG_VALUE_$((n + 2))=!'$dir/credential'"
} >>"$GITHUB_ENV"

jq -r '
  "cluster-github-access: \(.site) at \(.ref): read tokens for \([.tokens[].repositories[]] | length) repositories",
  (.uncovered // [] | select(length > 0) | "  no installation of the App covers: \(join(" "))"),
  (.refused // [] | select(length > 0) | "  refused, of an owner main does not read: \(join(" "))"),
  (.errors // [] | .[] | "  no token for \(.owner): \(.error)")
' "$dir/answer"
