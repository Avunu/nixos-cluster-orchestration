#!/usr/bin/env bash
# The steps of .github/workflows/flake-update.yml, as one script so they can be tested
# without GitHub (the library's tests/ci-workflows.nix runs them against stub nix and gh,
# and a local remote).
#
#   flake-update.sh update            every branch-following input but the held ones,
#                                     on flake-auto-update, as one pull request; the
#                                     library alone, on flake-update/cluster
#   flake-update.sh split BRANCH URL  merge-gate failed on BRANCH (run URL): one pull
#                                     request per input that moved there, each on
#                                     flake-update/<input> (git cannot hold a branch
#                                     under flake-auto-update/ beside that branch);
#                                     when only one did, or BRANCH is one of those, an
#                                     issue and a proposed hold
#   flake-update.sh refresh           main moved: each open update pull request
#                                     (flake-update/<input>, then flake-auto-update),
#                                     made again on main. A branch merges only when it
#                                     is up to date (branch protection's rule, and
#                                     `merge`'s below), and auto-merge does not update
#                                     one, so after the first of them merged the others
#                                     would wait forever
#   flake-update.sh merge BRANCH SHA  merge-gate passed on BRANCH at SHA: its pull
#                                     request merged, if SHA is still its head and is
#                                     up to date with main. Needs no branch protection
#
# `.github/flake-update-hold` holds inputs out of the update: one name per line, each
# with a comment saying why (`site-acme  # fails the merge gate: <url>`). Remove the
# line once the input's branch is fixed. The library holds the same way: `cluster` there
# keeps this site on the release it has.
#
# Run from the repository's root, with git configured to push, GH_TOKEN set, and nix
# and gh on PATH.
set -euo pipefail

HOLD=.github/flake-update-hold
BASE=${BASE:-main}
# The library's input, which follows its `release` branch. It never joins the batch: a
# release changes every node's boot stack, so it is one reviewable pull request of its
# own, which the merge gate and then the canary judge by themselves.
LIBRARY=${LIBRARY:-cluster}
CURRENT=0

die() {
  echo "flake-update: $*" >&2
  exit 1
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

# An open pull request from the branch. Not merely one: `gh pr view` also finds one that
# was closed or merged, and a branch whose pull request a person closed would then never
# get another.
pr_open() {
  [ "$(gh pr view "$1" --json state --jq .state 2>/dev/null)" = OPEN ]
}

# Opened, or, if it is open, its body made to say what the branch now holds.
open_pr() { # branch, title, body
  if pr_open "$1"; then
    gh pr edit "$1" --body "$3" || true
  else
    gh pr create --base "$BASE" --head "$1" --title "$2" --body "$3"
  fi
}

# For a pull request's body: each input the working tree's lock moves against HEAD's,
# as `name: old → new` (short revisions, and a compare link for a github input), so a
# person sees what merged without opening the lock.
lock_changes() {
  local before name
  before=$(mktemp)
  git show HEAD:flake.lock >"$before"
  for name in $(moved "$before" flake.lock); do
    jq -rn --arg n "$name" --slurpfile a "$before" --slurpfile b flake.lock '
      def node($l): $l[0] as $l | $l.nodes[$l.nodes[$l.root].inputs[$n]].locked // {};
      def short: (.rev // (.narHash // "?" | sub("^sha256-"; ""))) | .[0:7];
      node($a) as $o | node($b) as $w
      | "- `\($n)`: `\($o | short)` → `\($w | short)`"
        + if $w.type == "github" and $o.rev and $w.rev
          then " ([compare](https://github.com/\($w.owner)/\($w.repo)/compare/\($o.rev)...\($w.rev)))"
          else "" end'
  done
  rm -f "$before"
}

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

cmd_update() {
  local inputs=() library=0 name start
  local -A hold=()
  for name in $(held); do hold[$name]=1; done
  for name in $(own_inputs flake.lock); do
    if [ -n "${hold[$name]:-}" ]; then
      echo "held: $name ($HOLD)"
    elif [ "$name" = "$LIBRARY" ]; then
      library=1
    else
      inputs+=("$name")
    fi
  done
  # The batch and the library each in a subshell of their own, so that one failing (a
  # private input it cannot fetch, a push or a pull request refused) still lets the
  # other be proposed; the run fails at the end if either did.
  start=$(git rev-parse HEAD)
  if [ "$library" = 1 ]; then
    part library_update
  fi
  if [ "${#inputs[@]}" -gt 0 ]; then
    git switch -q --detach "$start"
    part batch_update "${inputs[@]}"
  else
    echo "no project input to update"
  fi
  [ "$FAILED" = 0 ] || die "update: a part failed (above); the other was still proposed"
}

# A step under `set -e`, whose failure sets FAILED instead of ending the run. Never call
# it from `||` or `if`: bash ignores `set -e` in everything such a call runs, the
# subshell's own `set -e` included, so a failed push would pass. The lock is put back,
# so the next step starts clean.
FAILED=0
part() {
  local rc
  set +e
  (
    set -e
    "$@"
  )
  rc=$?
  set -e
  if [ "$rc" != 0 ]; then
    echo "flake-update: $1 failed ($rc)" >&2
    git checkout -q -- flake.lock 2>/dev/null || true
    FAILED=1
  fi
}

library_update() {
  input_pr "$LIBRARY" \
    "The library's \`release\` branch moved. Merged once merge-gate passes on it."
  [ "$CURRENT" = 0 ] || echo "$LIBRARY: $BASE already has its release"
}

# The project inputs, together on flake-auto-update, made from the commit checked out.
# CURRENT=1 when that commit already has what the update would give.
batch_update() {
  local body
  CURRENT=0
  git switch -C flake-auto-update
  nix flake update "$@"
  if git diff --quiet -- flake.lock; then
    echo "flake.lock is current"
    CURRENT=1
    return 0
  fi
  body="Merged once merge-gate passes. Nothing merges on a red run.

$(lock_changes)"
  git commit -m "chore: update flake lock" -- flake.lock
  git push --force origin flake-auto-update
  open_pr flake-auto-update "chore: update flake lock" "$body"
  auto_merge flake-auto-update
}

# One input, on a branch of its own made from main: commit, push, pull request,
# auto-merge. CURRENT=1 when main already has what the update would give. (Not a return
# status: a function tested by `||` runs without `set -e`, and a failed push would pass.)
input_pr() { # name, body
  local name=$1 branch="flake-update/$1" body
  CURRENT=0
  git switch -C "$branch" "origin/$BASE"
  nix flake update "$name"
  if git diff --quiet -- flake.lock; then
    CURRENT=1
    return 0
  fi
  body="$2

$(lock_changes)"
  # The same update already waiting on its branch, made on this main: pushing it again
  # would only start its merge gate over, and the Worker starts a run for every push to
  # any input's branch. It is still proposed if its pull request is not open (one whose
  # creation failed after the push, or that a person closed without deleting the branch).
  if git fetch -q origin "+refs/heads/$branch:refs/remotes/origin/$branch" 2>/dev/null \
    && [ "$(git rev-parse "origin/$branch~1")" = "$(git rev-parse "origin/$BASE")" ] \
    && git diff --quiet "origin/$branch" -- flake.lock; then
    git checkout -q -- flake.lock
    if pr_open "$branch"; then
      echo "$branch already proposes this update"
      return 0
    fi
    echo "$branch holds this update, but no pull request is open from it: opening one"
  else
    git commit -m "chore: update flake input $name" -- flake.lock
    git push --force origin "$branch"
  fi
  open_pr "$branch" "chore: update flake input $name" "$body"
  auto_merge "$branch"
}

cmd_split() {
  local branch=$1 url=$2 name
  case "$branch" in
    flake-auto-update | flake-update/*) ;;
    *) die "not a flake-update branch: $branch" ;;
  esac
  git fetch origin "$BASE" "$branch"
  # What the branch moved, against the commit it was made from, not against main now:
  # by the time one input's pull request fails, its siblings' may have merged, and main
  # would show their moves as this branch's too.
  local fork base_lock after_lock
  fork=$(git merge-base "origin/$BASE" "origin/$branch") || die "$branch has no common history with $BASE"
  base_lock=$(mktemp)
  after_lock=$(mktemp)
  git show "$fork:flake.lock" >"$base_lock"
  git show "origin/$branch:flake.lock" >"$after_lock"
  mapfile -t inputs < <(moved "$base_lock" "$after_lock")
  rm -f "$base_lock" "$after_lock"

  # A branch of one input is never split again, and its pull request is never closed
  # here: that input is the one to blame.
  if [[ "$branch" == flake-update/* ]]; then
    name=${branch#flake-update/}
    if printf '%s\n' "${inputs[@]}" | grep -qx "$name"; then
      blame "$name" "$url"
    else
      echo "$name did not move on $branch: the gate failed for another reason; nothing to blame"
    fi
    return 0
  fi

  case "${#inputs[@]}" in
    0)
      echo "no input moved on $branch: the gate failed for another reason; nothing to split"
      ;;
    1)
      blame "${inputs[0]}" "$url"
      ;;
    *)
      # One pull request per input, each from the deploy branch: the good ones merge
      # on their own gate, and the bad one comes back here alone.
      for name in "${inputs[@]}"; do
        input_pr "$name" \
          "Split from $branch, which failed merge-gate ($url). Merged once merge-gate passes on it."
        [ "$CURRENT" = 0 ] || echo "$name: $BASE already has it"
      done
      gh pr close "$branch" --comment "merge-gate failed ($url): split into one pull request per input (${inputs[*]})." \
        || true
      ;;
  esac
}

# Main moved: each open flake-update/<input> pull request, made again on it. Not one
# whose input is held, or is proposed for a hold: that one waits for a person (a held
# input's pull request is closed), and making it again would only fail the gate again.
# Then the batch's, if it is open, so that it too is up to date when its gate passes.
cmd_refresh() {
  local name ref inputs=()
  local -A hold=()
  git fetch origin "$BASE"
  for name in $(held); do hold[$name]=1; done
  for ref in $(gh pr list --state open --base "$BASE" --json headRefName \
    --jq '.[].headRefName | select(startswith("flake-update/"))'); do
    [[ "$ref" == flake-update/* ]] || continue
    name=${ref#flake-update/}
    case "$name" in
      *[!A-Za-z0-9_-]* | "") echo "skipped: $ref is not one of ours" >&2; continue ;;
    esac
    if [ -n "${hold[$name]:-}" ]; then
      gh pr close "$ref" --comment "\`$name\` is held ($HOLD): not updated until the hold is removed." || true
      continue
    fi
    if [ "$(gh pr view "flake-update-hold/$name" --json state --jq .state 2>/dev/null)" = OPEN ]; then
      echo "$name: a hold is proposed; left for a person"
      continue
    fi
    input_pr "$name" "Made again on $BASE after it moved. Merged once merge-gate passes on it."
    [ "$CURRENT" = 0 ] || gh pr close "$ref" --comment "$BASE already has this update." || true
  done
  pr_open flake-auto-update || return 0
  git switch -q --detach "origin/$BASE"
  for name in $(own_inputs flake.lock); do
    [ -n "${hold[$name]:-}" ] || [ "$name" = "$LIBRARY" ] || inputs+=("$name")
  done
  # In an if's body, not behind `||`, so `set -e` still holds in it.
  if [ "${#inputs[@]}" = 0 ]; then
    CURRENT=1
  else
    batch_update "${inputs[@]}"
  fi
  [ "$CURRENT" = 0 ] || gh pr close flake-auto-update --comment "$BASE already has this update." || true
}

# merge-gate passed on BRANCH at SHA (a workflow_run of it, from this repository): its
# pull request merged here, by squash, at SHA and no other commit, so what the gate
# passed is what merges, and no protection rule has to say so. That is what lets a
# private repository on a plan without rulesets update itself. It merges only
#   - a branch this script makes, never flake-update-hold/* (a hold is a person's call);
#   - an open pull request from this repository into $BASE whose head is still SHA. A
#     push after the green run starts another gate, which decides; --match-head-commit
#     has GitHub refuse the merge if the head moves in between;
#   - with SHA up to date with $BASE, so the gate ran on the tree that merges and not
#     on it beside an older main (refresh makes the branch again when main moves);
#   - moving no input that $BASE now holds.
# A pull request already merged, by auto-merge or another run, is not an error.
cmd_merge() {
  local branch=$1 sha=$2 prs number fork base_lock after_lock name inputs=()
  if merge_off; then
    echo "FLAKE_UPDATE_MERGE is off: $branch is left for a person, or auto-merge, to merge"
    return 0
  fi
  case "$branch" in
    flake-auto-update) ;;
    flake-update/*)
      name=${branch#flake-update/}
      case "$name" in
        *[!A-Za-z0-9_-]* | "") die "not a flake-update branch: $branch" ;;
      esac
      ;;
    *) die "not a flake-update branch: $branch" ;;
  esac
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || die "not a commit: $sha"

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
    echo "$branch: $sha is not up to date with $BASE, so the gate did not pass what would merge; left for refresh to make it again"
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
    if held | grep -qx "$name"; then
      echo "$branch: moves $name, which is held ($HOLD): not merged"
      return 0
    fi
  done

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

# One input fails the gate alone: say so, once, and propose holding it.
blame() {
  local name=$1 url=$2 title number
  title="flake input $name fails the merge gate"
  number=$(gh issue list --state open --search "in:title \"$title\"" --json number,title \
    --jq ".[] | select(.title == \"$title\") | .number" | head -n 1)
  if [ -n "$number" ]; then
    gh issue comment "$number" --body "Failed again: $url"
  else
    gh issue create --title "$title" --body "$(
      cat <<EOF
The flake input \`$name\` fails merge-gate on its own: $url

Until its branch is fixed, a pull request adds it to \`$HOLD\`, so the other inputs keep
deploying. Merge it, fix \`$name\`, then remove the line.
EOF
    )"
  fi
  if held | grep -qx "$name"; then
    return 0
  fi
  git switch -C "flake-update-hold/$name" "origin/$BASE"
  mkdir -p "$(dirname "$HOLD")"
  printf '%s  # fails the merge gate: %s\n' "$name" "$url" >>"$HOLD"
  git add "$HOLD"
  git commit -m "chore: hold flake input $name" -- "$HOLD"
  git push --force origin "flake-update-hold/$name"
  open_pr "flake-update-hold/$name" "chore: hold flake input $name" \
    "\`$name\` fails merge-gate on its own ($url). Holding it lets the other inputs deploy. Not auto-merged: a person decides."
}

case "${1:-}" in
  update) cmd_update ;;
  refresh) cmd_refresh ;;
  split)
    [ $# -eq 3 ] || die "usage: flake-update.sh split BRANCH RUN_URL"
    cmd_split "$2" "$3"
    ;;
  merge)
    [ $# -eq 3 ] || die "usage: flake-update.sh merge BRANCH SHA"
    cmd_merge "$2" "$3"
    ;;
  *) die "usage: flake-update.sh update | refresh | split BRANCH RUN_URL | merge BRANCH SHA" ;;
esac
