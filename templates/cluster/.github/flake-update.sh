#!/usr/bin/env bash
# The steps of .github/workflows/flake-update.yml and the `prior` job of merge-gate.yml,
# as one script so they can be tested without GitHub (the library's
# tests/ci-workflows.nix runs them against stub nix and gh, and a local remote).
#
# Every input that follows a branch is its own pull request, from flake-update/<input>,
# which moves that input's lock nodes and nothing else, and merges on its own gate. Which
# to merge is plain from the checks: a green one merges itself; a red one stays open, and
# what the gate found is a comment on that pull request, not an issue or another pull
# request. The next commit upstream, or main moving, makes the branch again and runs the
# gate again, and a pass merges it.
#
#   flake-update.sh plan EVENT [NAMES]  which inputs this run syncs, as a JSON list for
#                                       the workflow's matrix: NAMES (space-separated,
#                                       the Worker's dispatch) when given; on `push`
#                                       (main moved) each input with an open update pull
#                                       request; otherwise (the weekly schedule, or a
#                                       dispatch naming none) every input that follows a
#                                       branch and is not held, and every one with an
#                                       open pull request
#   flake-update.sh sync NAME           one input, on flake-update/NAME, made on main:
#                                       `nix flake update NAME`, then a pull request
#                                       naming the input, its old and new revision and
#                                       the commits between them. A held input's pull
#                                       request is closed, one main already has is
#                                       closed, and one whose branch already holds this
#                                       update on this main is left alone
#   flake-update.sh blame BRANCH SHA RUN_ID RUN_URL
#                                       merge-gate run RUN_ID failed on BRANCH at SHA: a
#                                       comment on the branch's open pull request naming
#                                       the jobs that failed, once per head that failed
#   flake-update.sh carried BRANCH SHA  exit 0, printing the run, when a merge-gate pass
#                                       on the commit SHA names as carried from still
#                                       holds for SHA (below); exit 1 otherwise
#   flake-update.sh merge BRANCH SHA RUN_ID
#                                       merge-gate run RUN_ID passed on BRANCH at SHA:
#                                       its pull request merged, if SHA is still its head
#                                       and up to date with main. Needs no branch
#                                       protection
#   flake-update.sh closure LOCK NAME   NAME's closure in LOCK, as `carried` compares it
#
# A pass that still holds. When main moves, `sync` makes each open update branch again
# on it (a branch merges only up to date, and neither auto-merge nor `merge` updates
# one), and the new head would run the whole gate again. It need not when what the gate
# built is unchanged for this input, and what it is now made on is known to be good:
#   - the new head differs from the old one in flake.lock alone (no .nix, topology,
#     workflow or other file of main's moved), and the input's closure in the lock is the
#     same (its node and every node reachable from it, follows resolved, compared by
#     content, so a node renamed by an unrelated change is still the same node);
#   - the new head is one commit on its parent, changing flake.lock alone and in it this
#     input alone;
#   - and that parent, the main it was made on, passed merge-gate itself in full (every
#     job a success, none skipped): a run on that commit, or on the head of the pull
#     request it was squash-merged from, whose tree is the very same.
# The last is what the first two cannot see. The lock nodes outside the input's closure
# are main's, and when they move (another input merged, the library among them) the
# input's own closure says nothing about whether main still evaluates or builds. A pass
# was once carried onto a main that no longer evaluated, and merged without building.
# So main's part is vouched for by main's own full gate, never by a carried one, and
# never by nobody: a main moved by a push or a merge that skipped the gate carries
# nothing, and every open update builds in full. Of the rules that close that gap this
# is the narrowest that keeps the carry at all: requiring flake.lock unchanged outside
# the closure would allow it only when main had not moved.
#
# Then `sync` writes the old head into the new commit's message
# (`Merge-gate-carried-from: <sha>`), and merge-gate's `prior` job, with main's copy of
# this script, checks all of the above: through git, and through the API a merge-gate
# run of this repository's own pull request (not a fork's, not a dispatch) that
# succeeded on that old head, and main's full pass. Only then are its build jobs skipped,
# which GitHub reports as success to a required check. `merge` checks the same once more
# before it merges a head whose gate skipped anything. The line in the message is only a
# pointer: whoever can push a branch can write it, and gains nothing, since every check
# is made on what git and the API say, never on what the message claims.
#
# What that costs: two inputs that each passed alone are not built together before they
# deploy. The second merges on the gate it passed beside the first's old revision, with
# main after the first's merge known to build. The canary still takes every new boot
# stack first, and an input whose closure shares a node with the other (a project
# following the library's payload, and the library) is gated again, since its closure
# changed.
#
# `.github/flake-update-hold` holds inputs out of the update: one name per line, each
# with a comment saying why (`cluster  # stay on this release`). It is a person's pin,
# written by hand; nothing here writes it. The library's README uses it to keep `cluster`
# on the release a site has. A flake-update-hold/* branch or pull request left by an
# earlier version of this script is never touched: close it by hand.
#
# Run from the repository's root, with git configured to push, GH_TOKEN set, and nix
# and gh on PATH. GH_READ_TOKEN, if set, is used instead for the Actions API (a token
# with actions: read; the job's own).
set -euo pipefail

HOLD=.github/flake-update-hold
BASE=${BASE:-main}
# The library's input, which follows its `release` branch: a pull request of its own
# like every other input, whose body says so.
LIBRARY=${LIBRARY:-cluster}
# merge-gate's workflow file: a carried pass must be one of its runs.
GATE_PATH=${GATE_PATH:-.github/workflows/merge-gate.yml}
TRAILER=Merge-gate-carried-from

die() {
  echo "flake-update: $*" >&2
  exit 1
}

# A flake input's name as this script accepts it: also a branch name's last part, a
# concurrency group's and a matrix entry's, so nothing that git, a shell or GitHub's
# expressions read otherwise, and never a leading `-`, which nix would take for an option.
valid_name() {
  [[ "$1" =~ ^[A-Za-z0-9_][A-Za-z0-9_-]*$ ]]
}

# The names held, one per line: comments and blank lines dropped.
held() {
  [ -f "$HOLD" ] || return 0
  sed -e 's/#.*//' -e 's/[[:space:]]//g' "$HOLD" | grep -v '^$' || true
}

# The root inputs a lock moves on update: each with a node of its own, following a
# branch. An input that follows another (nixpkgs.follows = "cluster/nixpkgs") is a path,
# not a node; one pinned by revision is bumped by hand.
own_inputs() {
  jq -r '.nodes as $n | $n[.root].inputs | to_entries[]
    | select((.value | type == "string") and ($n[.value].original.rev == null)) | .key' "$1" | sort
}

# The root inputs whose locked source differs between two locks.
moved() {
  local before=$1 after=$2 name
  for name in $(own_inputs "$after"); do
    if [ "$(node_of "$before" "$name")" != "$(node_of "$after" "$name")" ]; then
      echo "$name"
    fi
  done
}
node_of() {
  jq -cS --arg n "$2" '(.nodes[.root].inputs[$n]) as $k | if $k == null then null else .nodes[$k].locked end' "$1"
}

# An input's closure in a lock: its node, and every node reachable from it, each input
# that follows a path resolved from the root as Nix does. By content (each node's
# locked, original and flake, and its inputs by name), not by the node's key: keys are
# names the lock makes up (nixpkgs_3), and another input's update can renumber them. A
# node met again on its own path is a cycle, written as such. `null` when the lock has
# no such input.
closure() { # lock, name
  jq -cS --arg n "$2" '
    . as $l
    | def resolve($path):
        reduce $path[] as $seg ($l.root;
          if . == null then null
          else ($l.nodes[.].inputs[$seg] // null) as $r
            | if ($r | type) == "array" then resolve($r) else $r end
          end);
      def key($ref): if ($ref | type) == "array" then resolve($ref) else $ref end;
      def canon($k; $seen):
        if $k == null or $l.nodes[$k] == null then {missing: true}
        elif any($seen[]; . == $k) then {cycle: ($l.nodes[$k].locked // null)}
        else $l.nodes[$k] as $node
          | {locked: ($node.locked // null), original: ($node.original // null), flake: ($node.flake // true),
             inputs: (($node.inputs // {}) | with_entries(.value = canon(key(.value); $seen + [$k])))}
        end;
      ($l.nodes[$l.root].inputs[$n] // null) as $r
      | if $r == null then null else canon(key($r); []) end' "$1"
}

# An open pull request from the branch. Not merely one: `gh pr view` also finds one that
# was closed or merged, and a branch whose pull request a person closed would then never
# get another.
pr_open() {
  [ "$(gh pr view "$1" --json state --jq .state 2>/dev/null)" = OPEN ]
}

# Opened, or, if it is open, its title and body made to say what the branch now holds.
open_pr() { # branch, title, body
  if pr_open "$1"; then
    gh pr edit "$1" --title "$2" --body "$3" || true
  else
    gh pr create --base "$BASE" --head "$1" --title "$2" --body "$3"
  fi
}

# The Actions API: with GH_READ_TOKEN where it is set (the job's own token, given
# actions: read), so that FLAKE_UPDATE_TOKEN needs no permission over Actions.
gh_read() {
  GH_TOKEN="${GH_READ_TOKEN:-${GH_TOKEN:-}}" gh "$@"
}

# ── the pull request's title and body ────────────────────────────────────────
# The input's locked node in a lock, and from it: a short revision, and the GitHub
# repository it comes from (a github: input, or a git+https/ssh one at github.com).
# shellcheck disable=SC2016 # jq's own $variables
JQ_NODE='
  def node($l): $l[0] as $l | ($l.nodes[$l.root].inputs[$n]) as $k
    | if ($k | type) == "string" then $l.nodes[$k].locked // {} else {} end;
  def short: (.rev // (.narHash // "?" | sub("^sha256-"; ""))) | .[0:7];
  def ghrepo:
    if .type == "github" and .owner and .repo then "\(.owner)/\(.repo)"
    elif .type == "git" and ((.url // "") | test("^(https://|ssh://git@)github\\.com[/:]"))
    then (.url | capture("github\\.com[/:](?<o>[^/]+)/(?<r>[^/?#]+?)(\\.git)?/?([?#].*)?$") | "\(.o)/\(.r)")
    else "" end;'

pr_title() { # name, before, after
  jq -rn --arg n "$1" --slurpfile a "$2" --slurpfile b "$3" "$JQ_NODE"'
    "chore(flake): update \($n) (\(node($a) | short) → \(node($b) | short))"'
}

# The commits between the two revisions, from GitHub's compare API: with the cluster-ci
# Worker's read token for that repository where the job has one (a private project, as
# .github/cluster-github-access.sh leaves them under $RUNNER_TEMP), else with GH_TOKEN,
# which reads public repositories. Neither: the revisions and a compare link alone.
# Each subject in a code span, so that nothing an upstream commit says becomes a
# mention, a link to an issue here, or markup.
compare_md() { # repo, old, new
  local repo=$1 old=$2 new=$3 link token="" json="" f
  link="https://github.com/$repo/compare/$old...$new"
  for f in "${RUNNER_TEMP:-/nonexistent}/cluster-github/repos/$repo" \
    "${RUNNER_TEMP:-/nonexistent}/cluster-github/repos/${repo,,}"; do
    if [ -f "$f" ]; then
      token=$(head -n 1 "$f")
      break
    fi
  done
  if [ -n "$token" ]; then
    json=$(GH_TOKEN=$token gh api "repos/$repo/compare/$old...$new" 2>/dev/null) || json=""
  fi
  if [ -z "$json" ]; then
    json=$(gh api "repos/$repo/compare/$old...$new" 2>/dev/null) || json=""
  fi
  if [ -z "$json" ] || ! jq -e '.commits | type == "array"' <<<"$json" >/dev/null 2>&1; then
    echo "Its commits could not be read with this workflow's tokens: [compare]($link)."
    return 0
  fi
  jq -r --arg link "$link" --arg repo "$repo" --argjson max 50 '
    (.commits | length) as $n | (.total_commits // $n) as $t
    | "### Commits (\($t))", "",
      (if .status == "behind" or .status == "diverged"
       then "The new revision does not descend from the old one (`\(.status)`): upstream rewrote its history.", ""
       else empty end),
      (if $t > ([$n, $max] | min) then "The newest \([$n, $max] | min) of \($t):", "" else empty end),
      (.commits[-$max:] | reverse[]
        | "- [`\(.sha[0:7])`](https://github.com/\($repo)/commit/\(.sha)) `\(
            (.commit.message // "" | split("\n")[0] | gsub("`"; "'"'"'") | .[0:120])
            | if . == "" then "(no message)" else . end)`"),
      "", "[Compare](\($link))"' <<<"$json"
}

pr_body() { # name, before, after
  local name=$1 before=$2 after=$3 old new repo
  old=$(jq -rn --arg n "$name" --slurpfile a "$before" "$JQ_NODE"'node($a) | .rev // ""')
  new=$(jq -rn --arg n "$name" --slurpfile b "$after" "$JQ_NODE"'node($b) | .rev // ""')
  repo=$(jq -rn --arg n "$name" --slurpfile b "$after" "$JQ_NODE"'node($b) | ghrepo')
  [[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || repo=""
  if [ "$name" = "$LIBRARY" ]; then
    echo "The library's \`release\` branch moved: a release that passed the library's own CI."
    echo
  fi
  jq -rn --arg n "$name" --arg repo "$repo" --slurpfile a "$before" --slurpfile b "$after" "$JQ_NODE"'
    "Updates the flake input `\($n)`, and only its nodes of the lock: `\(node($a) | short)` → `\(node($b) | short)`"
    + (if $repo != "" then " (github.com/\($repo))." else "." end)'
  echo
  if [ -n "$repo" ] && [ -n "$old" ] && [ -n "$new" ]; then
    compare_md "$repo" "$old" "$new"
  else
    echo "No commit list: not a GitHub repository, or a revision is missing."
  fi
  echo
  echo "Merged at the commit merge-gate passes, once it passes; nothing merges on a red run. Made again on \`$BASE\` whenever \`$BASE\` moves (.github/workflows/flake-update.yml)."
}

# ── merging ──────────────────────────────────────────────────────────────────
# Auto-merge, but only where it waits for the gate. `gh pr merge --auto` merges at once a
# pull request that nothing required is pending on, so in a repository that does not
# require merge-gate on main (no rules, or a plan that offers none for a private
# repository) it would put an untested lock on main, and every node would apply it. There
# the pull request is left to `merge` below, which merges it once merge-gate has passed
# on its head (or to a person, where FLAKE_UPDATE_MERGE is off). The requirement is read
# from the branch's rules, and from its classic protection as GitHub reports it to a
# reader.
GATE=""
gate_required() {
  gh api "repos/{owner}/{repo}/rules/branches/$BASE" 2>/dev/null \
    | jq -e 'any(.[]; .type == "required_status_checks"
        and any(.parameters.required_status_checks[]?; .context == "merge-gate"))' >/dev/null \
    || gh api "repos/{owner}/{repo}/branches/$BASE" 2>/dev/null \
    | jq -e '.protection.required_status_checks.contexts // [] | index("merge-gate") != null' >/dev/null
}
auto_merge() { # branch
  if [ -z "$GATE" ]; then
    GATE=no
    if gate_required; then GATE=yes; fi
  fi
  if [ "$GATE" = yes ]; then
    gh pr merge "$1" --auto --squash
  else
    if merge_off; then
      echo "$1: merge-gate is not a required check on $BASE, so auto-merge would not wait for it; left for a person to merge once merge-gate passes (FLAKE_UPDATE_MERGE is off)"
    else
      echo "$1: merge-gate is not a required check on $BASE, so auto-merge would not wait for it; merged by this workflow once merge-gate passes on its head"
    fi
  fi
}

# FLAKE_UPDATE_MERGE (a repository variable) set to `off` turns `merge` off: then only
# auto-merge, where main requires merge-gate, or a person merges an update.
merge_off() {
  case "${FLAKE_UPDATE_MERGE:-on}" in
    off | OFF | false | no | 0) return 0 ;;
  esac
  return 1
}

# ── plan ─────────────────────────────────────────────────────────────────────
# The open update pull requests' input names, from this repository's branches only.
open_updates() {
  gh pr list --state open --base "$BASE" --json headRefName,isCrossRepository \
    --jq '.[] | select(.isCrossRepository | not) | .headRefName | select(startswith("flake-update/"))' \
    | while IFS= read -r ref; do
      [[ "$ref" == flake-update/* ]] || continue
      if valid_name "${ref#flake-update/}"; then
        echo "${ref#flake-update/}"
      else
        echo "plan: skipped $ref: not one of ours" >&2
      fi
    done
}

cmd_plan() { # event, names
  local event=$1 names=${2:-} name list=()
  local -A own=() hold=() out=()
  [ -f flake.lock ] || die "no flake.lock here"
  for name in $(own_inputs flake.lock); do own[$name]=1; done
  for name in $(held); do hold[$name]=1; done
  if [ "$event" != push ] && [ -n "${names//[[:space:]]/}" ]; then
    read -r -a list <<<"$names"
    for name in "${list[@]}"; do
      valid_name "$name" || die "not a flake input name: $name"
      if [ -z "${own[$name]:-}" ]; then
        echo "plan: $name is not an input of this flake that follows a branch: skipped" >&2
      elif [ -n "${hold[$name]:-}" ] && ! pr_open "flake-update/$name"; then
        echo "plan: $name is held ($HOLD): skipped" >&2
      else
        out[$name]=1
      fi
    done
  else
    if [ "$event" != push ]; then
      for name in "${!own[@]}"; do
        if [ -n "${hold[$name]:-}" ]; then
          echo "plan: $name is held ($HOLD)" >&2
        else
          out[$name]=1
        fi
      done
    fi
    # Each one with an open pull request: made again on main, or closed if it is held
    # now, or no longer an input.
    for name in $(open_updates); do out[$name]=1; done
  fi
  printf '%s\n' "${!out[@]}" | sed '/^$/d' | sort | jq -R . | jq -cs .
}

# ── sync ─────────────────────────────────────────────────────────────────────
cmd_sync() { # name
  local name=$1 branch="flake-update/$1" before title body h0="" waiting=0
  valid_name "$name" || die "not a flake input name: $name"
  git fetch -q origin "$BASE"
  git switch -q -C "$branch" "origin/$BASE"
  if ! own_inputs flake.lock | grep -qx -- "$name"; then
    echo "$name: not an input of this flake that follows a branch"
    if pr_open "$branch"; then
      gh pr close "$branch" --comment "\`$name\` is no longer an input of this flake that follows a branch." || true
    fi
    return 0
  fi
  if held | grep -qx -- "$name"; then
    echo "held: $name ($HOLD)"
    if pr_open "$branch"; then
      gh pr close "$branch" --comment "\`$name\` is held ($HOLD): not updated until the hold is removed." || true
    fi
    return 0
  fi
  nix flake update "$name"
  if git diff --quiet -- flake.lock; then
    echo "$name: $BASE already has its newest"
    if pr_open "$branch"; then
      gh pr close "$branch" --comment "$BASE already has this update." || true
    fi
    return 0
  fi
  if git fetch -q origin "+refs/heads/$branch:refs/remotes/origin/$branch" 2>/dev/null; then
    h0=$(git rev-parse "origin/$branch")
  fi
  # The same update already waiting on its branch, made on this main: pushing it again
  # would only start its merge gate over, and the Worker starts a run for every push to
  # any input's branch. It is still proposed if its pull request is not open (one whose
  # creation failed after the push, or that a person closed without deleting the branch).
  if [ -n "$h0" ] \
    && [ "$(git rev-parse "$h0~1" 2>/dev/null)" = "$(git rev-parse "origin/$BASE")" ] \
    && git diff --quiet "$h0" -- flake.lock; then
    if pr_open "$branch"; then
      git checkout -q -- flake.lock
      echo "$branch already proposes this update"
      return 0
    fi
    waiting=1
    echo "$branch holds this update, but no pull request is open from it: opening one"
  fi
  # Its title and body, from main's lock and the updated one.
  before=$(mktemp)
  git show "origin/$BASE:flake.lock" >"$before"
  title=$(pr_title "$name" "$before" flake.lock)
  body=$(pr_body "$name" "$before" flake.lock)
  rm -f "$before"
  if [ "$waiting" = 1 ]; then
    git checkout -q -- flake.lock
  else
    git commit -q -m "$title" -- flake.lock
    # main moved under an open pull request: if the gate's pass on its old head still
    # holds for the new one, say which head, for merge-gate's `prior` job to check.
    if [ -n "$h0" ] && pr_open "$branch" && same_build "$h0" HEAD "$name"; then
      git commit -q --amend -m "$title" \
        -m "Made again on $BASE, which moved only outside $name's closure: merge-gate's pass on the previous head, if it passed, holds for this one, if $BASE here passed merge-gate in full itself." \
        -m "$TRAILER: $h0"
      echo "$branch: what the gate builds for $name is unchanged since $h0; its pass, if any, is carried"
    fi
    git push -q --force origin "$branch"
  fi
  open_pr "$branch" "$title" "$body"
  auto_merge "$branch"
}

# ── what a gate's pass still holds for ───────────────────────────────────────
# Whether the gate would build the same for NAME at the two commits: no file but
# flake.lock differs, and NAME's closure in the lock is the same. Any failure to tell
# is a no.
same_build() { # old, new, name
  local old=$1 new=$2 name=$3 files a b la lb rc=1
  files=$(git diff --name-only "$old" "$new") || return 1
  if grep -vqx 'flake.lock' <<<"$files"; then
    echo "not carried: besides flake.lock, $(grep -vx 'flake.lock' <<<"$files" | head -n 5 | tr '\n' ' ')changed" >&2
    return 1
  fi
  la=$(mktemp)
  lb=$(mktemp)
  if git show "$old:flake.lock" >"$la" 2>/dev/null && git show "$new:flake.lock" >"$lb" 2>/dev/null \
    && a=$(closure "$la" "$name") && b=$(closure "$lb" "$name"); then
    if [ "$a" = null ] || [ "$b" = null ]; then
      echo "not carried: $name is not an input at both commits" >&2
    elif [ "$a" != "$b" ]; then
      echo "not carried: $name's closure in the lock changed" >&2
    else
      rc=0
    fi
  fi
  rm -f "$la" "$lb"
  return "$rc"
}

# A merge-gate run that succeeded on SHA: the workflow file itself, from a pull request
# of this repository (not a fork's, and not a dispatch, which runs the branch's own copy
# of the workflow). Its URL, or nothing.
passed_run() { # sha
  local runs
  runs=$(gh_read api "repos/{owner}/{repo}/actions/runs?head_sha=$1&status=success&per_page=100") || return 0
  jq -r --arg sha "$1" --arg path "$GATE_PATH" '
    first(.workflow_runs[]?
      | select(.head_sha == $sha and .conclusion == "success" and .event == "pull_request"
          and ((.path // "") | split("@")[0]) == $path
          and .head_repository.full_name == .repository.full_name))
    | .html_url' <<<"$runs" 2>/dev/null || true
}

# A commit by its hash, fetched if it is not here. GitHub serves any commit of the
# repository by hash, a force-pushed branch's old head included. In a shallow clone (the
# gate's checkout) only the commit itself, not all the history under it.
have() { # sha
  local depth=()
  git cat-file -e "$1^{commit}" 2>/dev/null && return 0
  [ "$(git rev-parse --is-shallow-repository)" != true ] || depth=(--depth=1)
  git fetch -q "${depth[@]}" origin "$1"
}

# Every job of run RUN_ID a success: none failed, and none skipped, so it built
# everything and carried nothing.
all_jobs_passed() { # run id
  local jobs
  [[ "$1" =~ ^[0-9]+$ ]] || return 1
  jobs=$(gh_read api "repos/{owner}/{repo}/actions/runs/$1/jobs?per_page=100") || return 1
  jq -e '(.jobs | length) > 0 and all(.jobs[]; .conclusion == "success")' <<<"$jobs" >/dev/null
}

# A merge-gate run that passed on SHA in full: the workflow file itself, this
# repository's own (not a fork's), on a push or a pull request (not a dispatch, which
# runs the branch's own copy of the workflow), every job a success (all_jobs_passed).
# Its URL, or nothing.
full_pass() { # sha
  local runs id url
  runs=$(gh_read api "repos/{owner}/{repo}/actions/runs?head_sha=$1&status=success&per_page=100") || return 0
  while IFS=$'\t' read -r id url; do
    if all_jobs_passed "$id"; then
      echo "$url"
      return 0
    fi
  done < <(jq -r --arg sha "$1" --arg path "$GATE_PATH" '
    .workflow_runs[]?
    | select(.head_sha == $sha and .conclusion == "success"
        and (.event == "push" or .event == "pull_request")
        and ((.path // "") | split("@")[0]) == $path
        and .head_repository.full_name == .repository.full_name)
    | "\(.id)\t\(.html_url)"' <<<"$runs" 2>/dev/null || true)
}

# The main a head was made on, known good: merge-gate passed on it in full, on the
# commit itself or on the head of this repository's pull request it was squash-merged
# from, whose tree is the very same (GitHub runs main's own push gate only after the
# merge, so at first only the pull request's run speaks for it). Prints the run's URL.
base_pass() { # sha
  local base=$1 url head
  url=$(full_pass "$base")
  if [ -n "$url" ]; then
    echo "$url"
    return 0
  fi
  for head in $(gh_read api "repos/{owner}/{repo}/commits/$base/pulls" 2>/dev/null     | jq -r --arg sha "$base" '.[]?
        | select(.merge_commit_sha == $sha and .merged_at != null
            and .head.repo.full_name == .base.repo.full_name)
        | .head.sha' 2>/dev/null); do
    [[ "$head" =~ ^[0-9a-f]{40}$ ]] || continue
    have "$head" || continue
    [ "$(git rev-parse "$head^{tree}")" = "$(git rev-parse "$base^{tree}")" ] || continue
    url=$(full_pass "$head")
    if [ -n "$url" ]; then
      echo "$url"
      return 0
    fi
  done
  return 1
}

# Whether NEW is one commit on BASE that changes flake.lock alone, and in it NAME alone.
one_update() { # base, new, name
  local base=$1 new=$2 name=$3 la lb m rc=0
  if [ "$(git diff --name-only "$base" "$new")" != flake.lock ]; then
    echo "not carried: $new changes more than flake.lock on $base" >&2
    return 1
  fi
  la=$(mktemp)
  lb=$(mktemp)
  if ! git show "$base:flake.lock" >"$la" 2>/dev/null || ! git show "$new:flake.lock" >"$lb" 2>/dev/null; then
    rc=1
  else
    for m in $(moved "$la" "$lb"); do
      if [ "$m" != "$name" ]; then
        echo "not carried: $new moves $m too, not $name alone" >&2
        rc=1
      fi
    done
  fi
  rm -f "$la" "$lb"
  return "$rc"
}

# The pass SHA's message points to, if it holds for SHA (the header): that commit's
# gate succeeded (passed_run), same_build, SHA is NAME's update alone on its parent,
# and that parent passed in full (base_pass). Prints both runs' URLs.
carry_source() { # branch, sha
  local branch=$1 sha=$2 name h0 url base base_url
  name=${branch#flake-update/}
  have "$sha" || return 1
  h0=$(git log -1 --format="%(trailers:key=$TRAILER,valueonly,separator=%x20)" "$sha")
  if ! [[ "$h0" =~ ^[0-9a-f]{40}$ ]]; then
    echo "not carried: $sha names no earlier head" >&2
    return 1
  fi
  have "$h0" || {
    echo "not carried: $h0 cannot be fetched" >&2
    return 1
  }
  same_build "$h0" "$sha" "$name" || return 1
  # Its one parent, from the commit itself: in a shallow checkout git knows no parents.
  base=$(git cat-file -p "$sha" | sed -n 's/^parent //p')
  if ! [[ "$base" =~ ^[0-9a-f]{40}$ ]]; then
    echo "not carried: $sha is not one commit on another" >&2
    return 1
  fi
  have "$base" || {
    echo "not carried: $base cannot be fetched" >&2
    return 1
  }
  one_update "$base" "$sha" "$name" || return 1
  url=$(passed_run "$h0")
  if [ -z "$url" ]; then
    echo "not carried: no merge-gate run of this repository's pull request succeeded on $h0" >&2
    return 1
  fi
  if ! base_url=$(base_pass "$base"); then
    echo "not carried: $base, the $BASE this head is made on, has no merge-gate pass in full of its own (nor its pull request's head): it may not build, so this head builds everything" >&2
    return 1
  fi
  echo "$url, on a $BASE that passed in full ($base_url)"
}

check_branch() { # branch
  case "$1" in
    flake-update/*) valid_name "${1#flake-update/}" || die "not a flake-update branch: $1" ;;
    *) die "not a flake-update branch: $1" ;;
  esac
}

cmd_carried() { # branch, sha
  local url
  check_branch "$1"
  [[ "$2" =~ ^[0-9a-f]{40}$ ]] || die "not a commit: $2"
  if url=$(carry_source "$1" "$2"); then
    echo "$1: merge-gate's pass $url holds for $2: flake.lock alone differs, outside ${1#flake-update/}'s closure"
    return 0
  fi
  return 1
}

# ── merge ────────────────────────────────────────────────────────────────────
# Whether merge-gate run RUN_ID ran on SHA, from merge-gate.yml, with every job a
# success: none skipped, so it built everything and carried nothing.
run_full() { # run id, sha
  local run
  [[ "$1" =~ ^[0-9]+$ ]] || return 1
  run=$(gh_read api "repos/{owner}/{repo}/actions/runs/$1") || return 1
  jq -e --arg sha "$2" --arg path "$GATE_PATH" \
    '.head_sha == $sha and ((.path // "") | split("@")[0]) == $path and .conclusion == "success"' \
    <<<"$run" >/dev/null || return 1
  all_jobs_passed "$1"
}

# merge-gate passed on BRANCH at SHA (run RUN_ID, a workflow_run of it, from this
# repository): its pull request merged here, by squash, at SHA and no other commit, so
# what the gate passed is what merges, and no protection rule has to say so. That is
# what lets a private repository on a plan without rulesets update itself. It merges only
#   - a branch this script makes, flake-update/<input>, and no other;
#   - an open pull request from this repository into $BASE whose head is still SHA. A
#     push after the green run starts another gate, which decides; --match-head-commit
#     has GitHub refuse the merge if the head moves in between;
#   - with SHA up to date with $BASE, so the gate ran on the tree that merges and not
#     on it beside an older main (sync makes the branch again when main moves);
#   - changing flake.lock alone against $BASE, and in it the branch's own input alone,
#     which that input does not have held. So the gate that ran on it was main's own
#     workflow, not one the branch rewrote;
#   - with the gate run having built everything, or, where it carried a pass, that
#     pass checked again here (carry_source), with main's copy of this script.
# A pull request already merged, by auto-merge or another run, is not an error.
cmd_merge() {
  local branch=$1 sha=$2 run_id=$3 prs number fork base_lock after_lock name files url inputs=()
  if merge_off; then
    echo "FLAKE_UPDATE_MERGE is off: $branch is left for a person, or auto-merge, to merge"
    return 0
  fi
  check_branch "$branch"
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || die "not a commit: $sha"
  [[ "$run_id" =~ ^[0-9]+$ ]] || die "not a run: $run_id"

  # By branch name GitHub finds a fork's pull request too: only ours count.
  prs=$(gh pr list --state open --base "$BASE" --head "$branch" \
    --json number,headRefOid,baseRefName,isCrossRepository)
  number=$(jq -r --arg base "$BASE" '[.[] | select(.isCrossRepository == false and .baseRefName == $base)]
    | if length == 1 then .[0].number else "" end' <<<"$prs")
  if [ -z "$number" ]; then
    echo "$branch: no open pull request of ours into $BASE (merged already, or closed): nothing to merge"
    return 0
  fi
  git fetch -q origin "$BASE" "+refs/heads/$branch:refs/remotes/origin/$branch"
  if [ "$(jq -r --argjson n "$number" '.[] | select(.number == $n) | .headRefOid' <<<"$prs")" != "$sha" ] \
    || [ "$(git rev-parse "origin/$branch")" != "$sha" ]; then
    echo "$branch: its head is no longer $sha, which merge-gate passed: the gate on the new head decides"
    return 0
  fi
  if ! git merge-base --is-ancestor "origin/$BASE" "$sha"; then
    echo "$branch: $sha is not up to date with $BASE, so the gate did not pass what would merge; left for sync to make it again"
    return 0
  fi
  files=$(git diff --name-only "origin/$BASE" "$sha")
  if [ "$files" != flake.lock ]; then
    echo "$branch: changes more than flake.lock against $BASE ($(tr '\n' ' ' <<<"$files")): not an update of ours, not merged"
    return 0
  fi
  fork=$(git merge-base "origin/$BASE" "$sha")
  base_lock=$(mktemp)
  after_lock=$(mktemp)
  git show "$fork:flake.lock" >"$base_lock"
  git show "$sha:flake.lock" >"$after_lock"
  mapfile -t inputs < <(moved "$base_lock" "$after_lock")
  rm -f "$base_lock" "$after_lock"
  for name in "${inputs[@]}"; do
    if [ "$name" != "${branch#flake-update/}" ]; then
      echo "$branch: moves $name too, not its input alone: not merged"
      return 0
    fi
    if held | grep -qx -- "$name"; then
      echo "$branch: moves $name, which is held ($HOLD): not merged"
      return 0
    fi
  done
  if run_full "$run_id" "$sha"; then
    :
  elif url=$(carry_source "$branch" "$sha"); then
    echo "$branch: the gate on $sha carried the pass $url, which holds"
  else
    echo "$branch: the gate run $run_id on $sha did not build everything, and no pass it could carry holds: not merged"
    return 0
  fi

  if gh pr merge "$number" --squash --match-head-commit "$sha"; then
    echo "$branch: merged at $sha (${inputs[*]})"
    return 0
  fi
  # Refused. Merged meanwhile is what was wanted; open with auto-merge on, GitHub
  # merges it once what main requires has passed.
  case "$(gh pr view "$number" --json state,autoMergeRequest \
    --jq '.state + (if .autoMergeRequest then "+auto" else "" end)')" in
    MERGED) echo "$branch: merged already" ;;
    OPEN+auto) echo "$branch: GitHub refused the merge for now; auto-merge is on, and merges it once main's rules pass" ;;
    *) die "$branch: the merge was refused (above), and the pull request is not merged" ;;
  esac
}

# ── blame ────────────────────────────────────────────────────────────────────
# merge-gate run RUN_ID failed on flake-update/NAME at SHA: said on that branch's own
# open pull request, which stays open, red. The comment names the jobs that failed (from
# the Actions API), the commit and the run. If SHA does not move NAME (against the commit
# it was made from, not main now, which may have moved since), the failure is not NAME's,
# and the comment says so: main itself, or the gate, is what failed. One comment per head
# that failed, found again by a hidden marker naming the commit, so a re-run of the gate
# on the same head adds none; a new head that fails gets its own. A head that is no longer
# the pull request's gets none: the gate on the newer one decides. Nothing else is
# written: no issue, no branch, no hold.
MARKER=flake-update:merge-gate-failed
cmd_blame() {
  local branch=$1 sha=$2 run_id=$3 url=$4 name prs number fork base_lock after_lock ours=1 jobs failed body
  check_branch "$branch"
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || die "not a commit: $sha"
  [[ "$run_id" =~ ^[0-9]+$ ]] || die "not a run: $run_id"
  [[ "$url" =~ ^https://[A-Za-z0-9./_-]+$ ]] || die "not a run's URL: $url"
  name=${branch#flake-update/}

  # By branch name GitHub finds a fork's pull request too: only ours count.
  prs=$(gh pr list --state open --base "$BASE" --head "$branch" \
    --json number,headRefOid,baseRefName,isCrossRepository)
  number=$(jq -r --arg base "$BASE" '[.[] | select(.isCrossRepository == false and .baseRefName == $base)]
    | if length == 1 then .[0].number else "" end' <<<"$prs")
  if [ -z "$number" ]; then
    echo "$branch: no open pull request of ours into $BASE: nowhere to say it"
    return 0
  fi
  if [ "$(jq -r --argjson n "$number" '.[] | select(.number == $n) | .headRefOid' <<<"$prs")" != "$sha" ]; then
    echo "$branch: its head is no longer $sha: the gate on the new head decides"
    return 0
  fi
  if gh api --paginate "repos/{owner}/{repo}/issues/$number/comments" --jq '.[].body' \
    | grep -qF -- "<!-- $MARKER $sha -->"; then
    echo "$branch: the failure on $sha is said already (#$number)"
    return 0
  fi

  git fetch -q origin "$BASE"
  have "$sha" || die "$sha cannot be fetched"
  fork=$(git merge-base "origin/$BASE" "$sha") || die "$branch has no common history with $BASE"
  base_lock=$(mktemp)
  after_lock=$(mktemp)
  git show "$fork:flake.lock" >"$base_lock"
  git show "$sha:flake.lock" >"$after_lock"
  moved "$base_lock" "$after_lock" | grep -qx -- "$name" || ours=0
  rm -f "$base_lock" "$after_lock"

  # The jobs that failed, each in a code span: a matrix entry's name is the site's own.
  if jobs=$(gh_read api "repos/{owner}/{repo}/actions/runs/$run_id/jobs?per_page=100" 2>/dev/null) \
    && failed=$(jq -r '.jobs[] | select(.conclusion == "failure")
        | "- `\(.name | gsub("`"; "'"'"'"))`" + (if .html_url then " ([log](\(.html_url)))" else "" end)' <<<"$jobs" 2>/dev/null); then
    [ -n "$failed" ] || failed="None reported as failed: a job was cancelled or skipped."
  else
    failed="The jobs could not be read with this workflow's token: see the run."
  fi

  body=$(
    echo "<!-- $MARKER $sha -->"
    echo "**merge-gate failed** on \`${sha:0:7}\` ($sha): [run $run_id]($url)."
    echo
    echo "Failed jobs:"
    echo
    echo "$failed"
    echo
    if [ "$ours" = 1 ]; then
      echo "This head moves \`$name\` against the \`$BASE\` it was made from, so the failure is most likely \`$name\`'s."
    else
      echo "This head does not move \`$name\` against the \`$BASE\` it was made from, so the failure is not \`$name\`'s: \`$BASE\` itself, or the gate, is what failed."
    fi
    echo
    echo "Nothing merges on a red gate. The next commit on \`$name\`'s branch upstream, or \`$BASE\` moving, makes this branch again and runs the gate again; a pass merges it. To keep \`$name\` where it is for longer, pin it in \`$HOLD\` by hand."
  )
  gh pr comment "$number" --body "$body"
  echo "$branch: the failure on $sha is said on #$number"
}

case "${1:-}" in
  plan)
    [ $# -ge 2 ] && [ $# -le 3 ] || die "usage: flake-update.sh plan EVENT [NAMES]"
    cmd_plan "$2" "${3:-}"
    ;;
  sync)
    [ $# -eq 2 ] || die "usage: flake-update.sh sync NAME"
    cmd_sync "$2"
    ;;
  blame)
    [ $# -eq 5 ] || die "usage: flake-update.sh blame BRANCH SHA RUN_ID RUN_URL"
    cmd_blame "$2" "$3" "$4" "$5"
    ;;
  carried)
    [ $# -eq 3 ] || die "usage: flake-update.sh carried BRANCH SHA"
    cmd_carried "$2" "$3"
    ;;
  merge)
    [ $# -eq 4 ] || die "usage: flake-update.sh merge BRANCH SHA RUN_ID"
    cmd_merge "$2" "$3" "$4"
    ;;
  closure)
    [ $# -eq 3 ] || die "usage: flake-update.sh closure LOCK NAME"
    closure "$2" "$3"
    ;;
  *) die "usage: flake-update.sh plan EVENT [NAMES] | sync NAME | blame BRANCH SHA RUN_ID RUN_URL | carried BRANCH SHA | merge BRANCH SHA RUN_ID | closure LOCK NAME" ;;
esac
