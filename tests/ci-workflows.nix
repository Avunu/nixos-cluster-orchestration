# The CI that gates merges (design WS17): what can be proven about it without GitHub.
# actionlint over every workflow, the library's and the template's, with a broken copy
# that it must reject; the properties a merge gate rests on, read from the YAML; and the
# helper scripts against a stub `nix`, for the one thing they exist for: each attribute
# evaluated by its own process, the .drv built, and every failure loud.
#
# What this cannot prove: that GitHub runs it, that a runner has KVM, or that branch
# protection is set. The README and the template say how; a real run is the proof.
{
  pkgs,
  lib,
}:
let
  python = pkgs.python3.withPackages (p: [ p.pyyaml ]);
in
pkgs.runCommand "ci-workflows-checks"
  {
    nativeBuildInputs = [
      pkgs.actionlint
      pkgs.shellcheck
      pkgs.git
      pkgs.jq
      python
    ];
    # A store path's name cannot start with a dot.
    library = builtins.path {
      path = ../.github;
      name = "library-github";
    };
    template = builtins.path {
      path = ../templates/cluster/.github;
      name = "template-github";
    };
    templateReadme = ../templates/cluster/README.md;
    scripts = ../tools/ci;
  }
  ''
    set -euo pipefail
    fail() { echo "FAILED: $*" >&2; exit 1; }
    n=0
    ok() { n=$((n + 1)); echo "ok: $*"; }

    # ── actionlint ──────────────────────────────────────────────────────────
    mkdir -p l && cp -r "$library" l/.github && chmod -R u+w l
    (cd l && actionlint -config-file .github/actionlint.yaml .github/workflows/*.yml) \
      || fail "actionlint: the library's workflows"
    ok "actionlint passes the library's workflows"
    mkdir -p t && cp -r "$template" t/.github && chmod -R u+w t
    (cd t && actionlint -config-file .github/actionlint.yaml .github/workflows/*.yml) \
      || fail "actionlint: the template's workflows"
    ok "actionlint passes the template's workflows"
    # Its positive control: a job that needs one that does not exist.
    mkdir -p b && cp -r "$library" b/.github && chmod -R u+w b
    sed -i 's/needs: \[list, check, outputs\]/needs: [list, check, outputs, no-such-job]/' b/.github/workflows/ci.yml
    grep -q no-such-job b/.github/workflows/ci.yml || fail "the broken copy was not broken"
    if (cd b && actionlint -config-file .github/actionlint.yaml .github/workflows/ci.yml) >/dev/null 2>&1; then
      fail "actionlint accepted a workflow needing a job that does not exist"
    fi
    ok "actionlint rejects a broken workflow"

    # ── what the gate rests on ──────────────────────────────────────────────
    python3 ${./ci-workflows.py} "$library/workflows" "$template/workflows" "$templateReadme"
    ok "the workflows' structure (ci-workflows.py)"

    # ── the scripts ─────────────────────────────────────────────────────────
    shellcheck "$scripts"/*.sh || fail "shellcheck tools/ci"
    ok "shellcheck passes tools/ci"
    if grep -rn 'flake check' "$scripts" | grep -v '^[^:]*:[0-9]*: *#'; then
      fail "tools/ci runs nix flake check"
    fi
    ok "tools/ci never runs nix flake check"

    # A stub nix: `eval` answers from $STUB_EVAL (a line to print, or "fail"), and every
    # call is recorded.
    mkdir -p stub
    cat >stub/nix <<'STUB'
    #!${pkgs.runtimeShell}
    echo "$*" >>"$CALLS"
    case " $* " in
      *" shell "*)
        # `nix shell … --command CMD…`: run CMD, here with the sandbox's own python3.
        while [ "$1" != --command ]; do shift; done
        shift
        exec "$@"
        ;;
      *" eval "*)
        [ "$STUB_EVAL" = fail ] && { echo "error: stub evaluation failed" >&2; exit 1; }
        printf '%s' "$STUB_EVAL"
        ;;
      *" build "*)
        # $STUB_PROBE_SLOT: whether that slot is taken while the build runs.
        if [ -n "''${STUB_PROBE_SLOT:-}" ]; then
          python3 -c '
    import errno, socket, sys
    try:
        socket.socket(socket.AF_UNIX).bind("\0" + sys.argv[1])
        print("probe: slot free")
    except OSError as e:
        print("probe: slot held" if e.errno == errno.EADDRINUSE else f"probe: {e}")
    ' "$STUB_PROBE_SLOT" >>"$CALLS" 2>&1
        fi
        [ "''${STUB_BUILD:-}" = fail ] && { echo "error: stub build failed" >&2; exit 1; }
        exit 0
        ;;
    esac
    STUB
    chmod +x stub/nix
    export PATH="$PWD/stub:$PATH" CALLS="$PWD/calls"
    run() { : >"$CALLS"; rc=0; bash "$scripts/$1" "''${@:2}" >out 2>err || rc=$?; }

    STUB_EVAL=fail run build.sh checks.x86_64-linux.a
    [ "$rc" != 0 ] && ! grep -q ' build ' "$CALLS" || fail "build.sh: a failed evaluation built something or passed"
    ok "build.sh: a check that does not evaluate fails, and nothing builds"

    STUB_EVAL="not a path" run build.sh checks.x86_64-linux.a
    [ "$rc" != 0 ] && ! grep -q ' build ' "$CALLS" || fail "build.sh: built what is not a .drv"
    ok "build.sh: an evaluation that prints no .drv fails"

    STUB_EVAL=/nix/store/aaaa-a.drv run build.sh checks.x86_64-linux.a checks.x86_64-linux.b
    [ "$rc" = 0 ] || fail "build.sh: rc $rc on the good path"
    [ "$(grep -c ' eval ' "$CALLS")" = 2 ] || fail "build.sh: not one evaluation per attribute: $(cat "$CALLS")"
    grep -q 'eval --raw \.#checks\.x86_64-linux\.a\.drvPath' "$CALLS" || fail "build.sh: evaluated something other than the drvPath"
    grep -q 'build --no-link .*/nix/store/aaaa-a\.drv\^\*' "$CALLS" || fail "build.sh: did not build the .drv"
    ! grep -q 'build .*\.#' "$CALLS" || fail "build.sh: built a flake attribute, which holds the evaluator"
    ok "build.sh: one evaluation per attribute, then the .drv is built"

    STUB_EVAL=/nix/store/aaaa-a.drv CI_EVAL_ONLY=1 run build.sh devShells.x86_64-linux.default
    [ "$rc" = 0 ] && ! grep -q ' build ' "$CALLS" || fail "build.sh: CI_EVAL_ONLY built"
    ok "build.sh: CI_EVAL_ONLY evaluates only"

    # A VM test takes one of the host's slots (vm-slot.py); anything else builds directly.
    export CI_VM_SLOT_NAME=ci-workflows-test CI_VM_SLOT_POLL=0.1
    STUB_EVAL=/nix/store/aaaa-vm-test-run-boot.drv run build.sh checks.x86_64-linux.boot
    [ "$rc" = 0 ] || fail "build.sh: a VM test failed through its slot: rc=$rc $(cat out err)"
    grep -q '^shell --inputs-from \. nixpkgs#python3 --command python3 .*/vm-slot\.py 3 ci-workflows-test -- nix build --no-link .*aaaa-vm-test-run-boot\.drv\^\*$' "$CALLS" \
      || fail "build.sh: the VM test was not built inside a slot: $(cat "$CALLS")"
    grep -q '^build --no-link .*aaaa-vm-test-run-boot\.drv\^\*$' "$CALLS" || fail "build.sh: the slot did not run the build: $(cat "$CALLS")"
    grep -q 'slot 1 of 3' out || fail "build.sh: the slot was not reported: $(cat out)"
    STUB_EVAL=/nix/store/aaaa-vm-test-run-boot.drv CI_VM_SLOTS=1 STUB_PROBE_SLOT=ci-workflows-test-0 run build.sh checks.x86_64-linux.boot
    [ "$rc" = 0 ] && grep -qx 'probe: slot held' "$CALLS" || fail "build.sh: the slot was not held while the VM test built: $(cat "$CALLS")"
    STUB_EVAL=/nix/store/aaaa-vm-test-run-boot.drv STUB_BUILD=fail run build.sh checks.x86_64-linux.boot
    [ "$rc" != 0 ] && grep -q '^build --no-link ' "$CALLS" || fail "build.sh: a VM test that failed inside its slot passed: rc=$rc"
    STUB_EVAL=/nix/store/aaaa-a.drv run build.sh checks.x86_64-linux.a
    [ "$rc" = 0 ] && ! grep -q '^shell ' "$CALLS" || fail "build.sh: a check that boots no VM waited for a slot"
    STUB_EVAL=/nix/store/aaaa-vm-test-run-boot.drv CI_VM_SLOTS=0 run build.sh checks.x86_64-linux.boot
    [ "$rc" = 0 ] && ! grep -q '^shell ' "$CALLS" || fail "build.sh: CI_VM_SLOTS=0 still took a slot"
    STUB_EVAL=/nix/store/aaaa-vm-test-run-boot.drv CI_VM_SLOTS=three run build.sh checks.x86_64-linux.boot
    [ "$rc" != 0 ] && ! grep -q ' build ' "$CALLS" || fail "build.sh: a CI_VM_SLOTS that is not a number passed"
    ok "build.sh: a VM test builds inside a host slot, anything else and CI_VM_SLOTS=0 directly"

    # The slot is the host's: while another process holds the only one, the build waits,
    # and starts once it is freed; a dead holder frees it.
    python3 -c 'import socket,time; s=socket.socket(socket.AF_UNIX); s.bind("\0ci-workflows-test-0"); open("held","w").close(); time.sleep(3)' &
    holder=$!
    while [ ! -e held ]; do sleep 0.1; done
    : >"$CALLS"
    start=$SECONDS
    STUB_EVAL=/nix/store/aaaa-vm-test-run-boot.drv CI_VM_SLOTS=1 bash "$scripts/build.sh" checks.x86_64-linux.boot >out 2>err \
      || fail "build.sh: failed waiting for a slot: $(cat out err)"
    wait "$holder"
    grep -q 'all 1 VM slots on this host are taken' out || fail "build.sh: did not wait for the held slot: $(cat out)"
    [ $((SECONDS - start)) -ge 2 ] || fail "build.sh: built while the only slot was held"
    grep -q '^build --no-link ' "$CALLS" || fail "build.sh: did not build once the slot was freed"
    python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.bind("\0ci-workflows-test-0")' \
      || fail "vm-slot.py: the slot stayed taken after the build"
    ok "vm-slot.py: a held slot makes a VM test wait, and the slot is freed after"
    unset CI_VM_SLOT_NAME CI_VM_SLOT_POLL

    STUB_EVAL=/nix/store/aaaa-a.drv run build.sh ""
    [ "$rc" != 0 ] || fail "build.sh: an empty name passed"
    STUB_EVAL=/nix/store/aaaa-a.drv run build.sh
    [ "$rc" != 0 ] || fail "build.sh: no name passed"
    ok "build.sh: no name, or an empty one, fails"

    STUB_EVAL='["a","b"]' run list.sh checks.x86_64-linux
    [ "$rc" = 0 ] && [ "$(cat out)" = '["a","b"]' ] || fail "list.sh: good path rc=$rc out=$(cat out)"
    grep -q 'eval --json \.#checks\.x86_64-linux --apply builtins.attrNames' "$CALLS" || fail "list.sh: $(cat "$CALLS")"
    ok "list.sh: the names, as JSON"
    STUB_EVAL=fail run list.sh checks.x86_64-linux
    [ "$rc" != 0 ] || fail "list.sh: a failed evaluation passed"
    STUB_EVAL='[]' run list.sh checks.x86_64-linux
    [ "$rc" != 0 ] || fail "list.sh: an empty list passed, so a gate could pass with nothing built"
    ok "list.sh: a failed evaluation or an empty list fails"

    # The preflight's thresholds. The sandbox has no /dev/kvm, so it fails anyway: what
    # counts is that it names the RAM or the disk, and that an unreadable value refuses.
    printf 'MemTotal:        8000000 kB\n' >meminfo-small
    printf 'MemTotal:        130000000 kB\n' >meminfo-big
    PREFLIGHT_MEMINFO=$PWD/meminfo-small run preflight.sh
    [ "$rc" != 0 ] && grep -q 'MemTotal is 8000000 kB, under the 15625000 kB' err \
      || fail "preflight.sh: 8 GB of RAM passed: rc=$rc $(cat err)"
    PREFLIGHT_MEMINFO=$PWD/no-such-file run preflight.sh
    [ "$rc" != 0 ] && grep -q 'MemTotal is unreadable kB' err \
      || fail "preflight.sh: unreadable RAM passed: rc=$rc $(cat err)"
    PREFLIGHT_MEMINFO=$PWD/meminfo-big run preflight.sh
    ! grep -q 'MemTotal is' err || fail "preflight.sh: refused 130 GB of RAM: $(cat err)"
    PREFLIGHT_MEMINFO=$PWD/meminfo-big PREFLIGHT_MIN_FREE_GB=100000000 run preflight.sh
    [ "$rc" != 0 ] && grep -q 'free under /nix/store, under the 100000000 GB' err \
      || fail "preflight.sh: too little disk passed: rc=$rc $(cat err)"
    ok "preflight.sh: too little RAM or disk, or a value it can't read, refuses"

    # ── the template's flake-update.sh, against a local remote ──────────────
    # A stub nix whose `flake update <name>` moves that input's rev to $NEW_REV (and,
    # for `cluster`, the payload node under it, as a library release does), or fails
    # when $NIX_FAIL is the name; and a stub gh that records what it is asked and has no
    # pull request, unless $GH_OPEN_PRS names the open pull requests' head branches.
    # main's rules require merge-gate, unless $GH_RULES is `none` (no rules) or
    # `forbidden` (the API refuses, as for a private repository on a plan without
    # rulesets). GitHub's compare answers $GH_COMPARE (none: refused); the Actions API
    # answers $GH_RUNS (runs on a commit), $GH_RUN (one run) and $GH_JOBS_<id>, else
    # $GH_JOBS (a run's jobs); the token each of those is asked with is recorded. The
    # pull requests a commit was merged from are $GH_PULLS. For `merge` and `blame`: `pr
    # list --head` answers $GH_PR_LIST (JSON), `pr merge` fails when $GH_MERGE_FAIL is
    # set, and `pr view <number>` answers $GH_PR_STATE; `pr comment` appends its body to
    # the file $GH_COMMENTS, which is what a pull request's comments read back. The lock: `cluster` (a github input) following
    # the library's `release`, with a `payload` node under it and `nixpkgs` following
    # it; `site-a` following cluster/payload; `site-b` a git+https input at github.com
    # with nothing under it; `site-c`, held; and `tool` pinned by rev.
    fu="$template/flake-update.sh"
    shellcheck "$fu" || fail "shellcheck flake-update.sh"
    ok "shellcheck passes the template's flake-update.sh"
    cat >stub/gh <<'STUB'
    #!${pkgs.runtimeShell}
    echo "$*" >>"$GHCALLS"
    case "$1 $2" in
      "pr list") case " $* " in *" --head "*) echo "''${GH_PR_LIST:-[]}"; exit 0 ;; esac ;;
      "pr merge") [ -n "''${GH_MERGE_FAIL:-}" ] && { echo "stub: merge refused" >&2; exit 1; }; exit 0 ;;
    esac
    case "$1 $2" in
      "pr view")
        case "$3" in [0-9]*) echo "''${GH_PR_STATE:-OPEN}"; exit 0 ;; esac
        for b in ''${GH_OPEN_PRS:-}; do [ "$3" = "$b" ] && { echo OPEN; exit 0; }; done
        exit 1 ;;
      "api "*/rules/branches/main)
        case "''${GH_RULES:-gate}" in
          gate) echo '[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"merge-gate"}]}}]' ;;
          none) echo '[]' ;;
          *) echo '{"message":"Upgrade to GitHub Pro or make this repository public to enable this feature."}'; exit 1 ;;
        esac
        exit 0 ;;
      "api "*/branches/main)
        [ "''${GH_RULES:-gate}" = forbidden ] && exit 1
        echo '{"name":"main","protected":false}'; exit 0 ;;
      "api repos/"*/compare/*)
        echo "compare-token=''${GH_TOKEN:-}" >>"$GHCALLS"
        [ -n "''${GH_COMPARE:-}" ] || { echo '{"message":"Not Found"}'; exit 1; }
        echo "$GH_COMPARE"; exit 0 ;;
      "api "*/actions/runs\?head_sha=*)
        echo "actions-token=''${GH_TOKEN:-}" >>"$GHCALLS"
        if [ -n "''${GH_RUNS:-}" ]; then echo "$GH_RUNS"; else echo '{"workflow_runs":[]}'; fi; exit 0 ;;
      "api "*/actions/runs/*/jobs*)
        echo "actions-token=''${GH_TOKEN:-}" >>"$GHCALLS"
        id=''${2#*/actions/runs/}; id=''${id%%/*}; v=GH_JOBS_$id
        if [ -n "''${!v:-}" ]; then echo "''${!v}"
        elif [ -n "''${GH_JOBS:-}" ]; then echo "$GH_JOBS"; else echo '{"jobs":[]}'; fi; exit 0 ;;
      "api "*/actions/runs/*)
        echo "actions-token=''${GH_TOKEN:-}" >>"$GHCALLS"
        if [ -n "''${GH_RUN:-}" ]; then echo "$GH_RUN"; else echo '{}'; fi; exit 0 ;;
      "api "*/commits/*/pulls)
        echo "pulls-token=''${GH_TOKEN:-}" >>"$GHCALLS"
        echo "''${GH_PULLS:-[]}"; exit 0 ;;
      "api --paginate")
        case "$3" in */issues/*/comments) cat "''${GH_COMMENTS:-/dev/null}" 2>/dev/null; exit 0 ;; esac ;;
      "pr comment") printf '%s\n' "$5" >>"$GH_COMMENTS"; exit 0 ;;
      "pr list") for b in ''${GH_OPEN_PRS:-}; do echo "$b"; done; exit 0 ;;
    esac
    exit 0
    STUB
    chmod +x stub/gh
    cat >stub/nix <<'STUB'
    #!${pkgs.runtimeShell}
    echo "$*" >>"$CALLS"
    [ "$1 $2" = "flake update" ] || exit 1
    [ $# = 3 ] || { echo "error: stub: one input at a time" >&2; exit 1; }
    [ "$3" = "''${NIX_FAIL:-}" ] && { echo "error: stub: cannot fetch $3" >&2; exit 1; }
    jq --arg i "$3" --arg r "$NEW_REV" '.nodes[$i].locked.rev = $r
      | if $i == "cluster" then .nodes.payload.locked.rev = $r else . end' flake.lock >flake.lock.new
    mv flake.lock.new flake.lock
    STUB
    chmod +x stub/nix
    export GHCALLS="$PWD/ghcalls" GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid \
      GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid HOME=$PWD
    git config --global init.defaultBranch main
    git init -q --bare remote.git
    # As GitHub does: any commit by its hash, a force-pushed branch's old head included.
    git -C remote.git config uploadpack.allowAnySHA1InWant true
    git clone -q remote.git work 2>/dev/null
    jq -n '{
      root: "root", version: 7,
      nodes: {
        root: {inputs: {cluster: "cluster", nixpkgs: ["cluster", "nixpkgs"], "site-a": "site-a", "site-b": "site-b", "site-c": "site-c", tool: "tool"}},
        cluster: {inputs: {payload: "payload", nixpkgs: "nixpkgs"}, locked: {type: "github", owner: "Avunu", repo: "nixos-cluster-orchestration", rev: "0"}, original: {ref: "release"}},
        payload: {inputs: {nixpkgs: ["cluster", "nixpkgs"]}, locked: {rev: "0"}, original: {ref: "main"}},
        nixpkgs: {locked: {rev: "0"}, original: {ref: "nixos-unstable"}},
        "site-a": {inputs: {payload: ["cluster", "payload"]}, locked: {rev: "0"}, original: {ref: "main"}},
        "site-b": {locked: {type: "git", url: "https://github.com/example/site-b.git", rev: "0"}, original: {ref: "main"}},
        "site-c": {locked: {rev: "0"}, original: {ref: "main"}},
        tool: {locked: {rev: "0"}, original: {rev: "0"}}
      }}' >work/flake.lock
    mkdir -p work/.github
    printf 'site-c  # broken upstream\n' >work/.github/flake-update-hold
    echo site >work/README.md
    (cd work && git add -A && git commit -qm init && git push -q origin main)
    rev() { git -C work show "origin/$1:flake.lock" | jq -r --arg i "$2" '.nodes[$i].locked.rev'; }
    # Each run from a fresh main, as the workflow checks it out.
    fu_run() {
      : >"$CALLS"; : >"$GHCALLS"; rc=0
      git -C work checkout -q -f -B main origin/main
      (cd work && bash "$fu" "$@") >out 2>err || rc=$?
      git -C work fetch -q --prune origin '+refs/heads/*:refs/remotes/origin/*'
    }
    sha() { git -C work rev-parse "origin/$1"; }
    # A change on main, as a merged pull request would make it.
    on_main() { # message, then a jq filter for the lock, or `file`
      git -C work checkout -q -f -B main origin/main
      if [ "$2" = file ]; then echo "$1" >>work/README.md
      else jq "$2" work/flake.lock >lock.new && mv lock.new work/flake.lock; fi
      git -C work commit -qam "$1"
      git -C work push -q origin main
    }

    # ── plan ──
    fu_run plan schedule ""
    [ "$rc" = 0 ] && [ "$(cat out)" = '["cluster","site-a","site-b"]' ] \
      || fail "plan: the weekly run is not every input that follows a branch but the held one: rc $rc $(cat out) $(cat err)"
    fu_run plan workflow_dispatch ""
    [ "$(cat out)" = '["cluster","site-a","site-b"]' ] || fail "plan: a dispatch naming none is not every input: $(cat out)"
    ok "flake-update.sh plan: weekly, or a dispatch naming none, every input that follows a branch, the held and the pinned left out"
    fu_run plan workflow_dispatch "site-b"
    [ "$rc" = 0 ] && [ "$(cat out)" = '["site-b"]' ] || fail "plan: a dispatch for one input is not that input alone: $(cat out)"
    fu_run plan workflow_dispatch " site-b  nope site-c tool cluster "
    [ "$rc" = 0 ] && [ "$(cat out)" = '["cluster","site-b"]' ] && grep -q 'nope is not an input' err && grep -q 'site-c is held' err \
      || fail "plan: a dispatch's unknown, held or pinned names were not left out: $(cat out) $(cat err)"
    GH_OPEN_PRS=flake-update/site-c fu_run plan workflow_dispatch "site-c"
    [ "$(cat out)" = '["site-c"]' ] || fail "plan: a held input with an open pull request is not synced, to close it: $(cat out)"
    ok "flake-update.sh plan: a dispatch's names alone, less those not to update; a held one with an open pull request, to close it"
    for bad in 'site-a;id' '../x' 'a/b' 'site-a$(id)'; do
      fu_run plan workflow_dispatch "$bad"
      [ "$rc" != 0 ] || fail "plan: took $bad as an input name"
    done
    ok "flake-update.sh plan: refuses a name that is not an input's"
    GH_OPEN_PRS="flake-update/site-b flake-update/x.y avc/x flake-update/tool" fu_run plan push "site-a"
    [ "$rc" = 0 ] && [ "$(cat out)" = '["site-b","tool"]' ] && grep -q 'flake-update/x.y' err \
      || fail "plan: main's push is not each open update pull request: $(cat out) $(cat err)"
    ok "flake-update.sh plan: when main moves, each open update pull request's input, and nothing else"

    # ── sync ──
    NEW_REV=1 fu_run sync site-a
    [ "$rc" = 0 ] || fail "sync: rc $rc: $(cat err)"
    [ "$(cat "$CALLS")" = "flake update site-a" ] || fail "sync: not that input alone: $(cat "$CALLS")"
    [ "$(rev flake-update/site-a site-a)$(rev flake-update/site-a site-b)$(rev flake-update/site-a cluster)$(rev flake-update/site-a payload)" = 1000 ] \
      || fail "sync: flake-update/site-a moves more than site-a"
    [ "$(git -C work rev-parse origin/flake-update/site-a~1)" = "$(sha main)" ] || fail "sync: flake-update/site-a is not one commit on main"
    [ "$(rev main site-a)" = 0 ] || fail "sync: main moved"
    grep -q '^pr create --base main --head flake-update/site-a --title chore(flake): update site-a (0 → 1) --body ' "$GHCALLS" \
      || fail "sync: the pull request's title does not name the input and its revisions: $(cat "$GHCALLS")"
    grep -q 'Updates the flake input `site-a`, and only its nodes of the lock: `0` → `1`\.' "$GHCALLS" \
      && grep -q 'No commit list' "$GHCALLS" || fail "sync: the body of an input not at GitHub: $(cat "$GHCALLS")"
    grep -q '^pr merge flake-update/site-a --auto --squash' "$GHCALLS" || fail "sync: no auto-merge asked: $(cat "$GHCALLS")"
    ! grep -q 'flake-update-hold' "$GHCALLS" || fail "sync: asked after a hold's branch: $(cat "$GHCALLS")"
    [ "$(git -C work log -1 --format=%s origin/flake-update/site-a)" = "chore(flake): update site-a (0 → 1)" ] \
      || fail "sync: the commit does not say what it updates"
    ok "flake-update.sh sync: one input on its own branch, one commit on main, its title naming the revisions, auto-merged"

    GH_COMPARE='{"status":"ahead","total_commits":2,"commits":[
      {"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","commit":{"message":"fix: a thing for @someone, see #12\n\nbody"}},
      {"sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","commit":{"message":"feat: `code` <b>x</b>"}}]}' \
      NEW_REV=1 fu_run sync cluster
    [ "$rc" = 0 ] && [ "$(rev flake-update/cluster cluster)$(rev flake-update/cluster payload)$(rev flake-update/cluster site-a)" = 110 ] \
      || fail "sync: the library's branch is not main with the library, and what is under it, moved: rc $rc $(cat err)"
    grep -q "^api repos/Avunu/nixos-cluster-orchestration/compare/0...1" "$GHCALLS" || fail "sync: no compare asked: $(cat "$GHCALLS")"
    grep -q "The library's \`release\` branch moved" "$GHCALLS" \
      && grep -q '^### Commits (2)$' "$GHCALLS" \
      && grep -qxF -- '- [`bbbbbbb`](https://github.com/Avunu/nixos-cluster-orchestration/commit/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb) `feat: '"'"'code'"'"' <b>x</b>`' "$GHCALLS" \
      && grep -qxF -- '- [`aaaaaaa`](https://github.com/Avunu/nixos-cluster-orchestration/commit/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa) `fix: a thing for @someone, see #12`' "$GHCALLS" \
      && [ "$(grep -n 'bbbbbbb\|aaaaaaa' "$GHCALLS" | head -n 1 | grep -c bbbbbbb)" = 1 ] \
      && grep -qF '[Compare](https://github.com/Avunu/nixos-cluster-orchestration/compare/0...1)' "$GHCALLS" \
      || fail "sync: the body does not list the upstream commits, newest first, each subject inert: $(cat "$GHCALLS")"
    ok "flake-update.sh sync: the body lists the commits between the revisions, from GitHub's compare, each subject in a code span"

    # site-b is private: the Worker's read token for it, where the job has one.
    mkdir -p fu-rt/cluster-github/repos/example
    echo tok-site-b >fu-rt/cluster-github/repos/example/site-b
    RUNNER_TEMP=$PWD/fu-rt GH_TOKEN=tok-update NEW_REV=1 fu_run sync site-b
    [ "$rc" = 0 ] && grep -qx 'compare-token=tok-site-b' "$GHCALLS" && grep -qx 'compare-token=tok-update' "$GHCALLS" \
      && grep -q "could not be read with this workflow's tokens: \[compare\](https://github.com/example/site-b/compare/0...1)" "$GHCALLS" \
      && grep -q 'github.com/example/site-b' "$GHCALLS" \
      || fail "sync: a private input's commits not asked with its read token, or no fallback: rc $rc $(cat "$GHCALLS")"
    GH_OPEN_PRS=flake-update/site-b RUNNER_TEMP=$PWD/fu-rt GH_TOKEN=tok-update NEW_REV=1 \
      GH_COMPARE='{"status":"ahead","total_commits":1,"commits":[{"sha":"cccccccccccccccccccccccccccccccccccccccc","commit":{"message":"x"}}]}' \
      fu_run sync site-b
    [ "$rc" = 0 ] && ! grep -q '^api repos/example/site-b/compare' "$GHCALLS" \
      || fail "sync: an update already waiting asked anything, or failed: $(cat "$GHCALLS")"
    ok "flake-update.sh sync: a private input's commits are read with the Worker's token for it; unreadable, the revisions and a link"

    b_before=$(sha flake-update/site-b)
    GH_OPEN_PRS=flake-update/site-b NEW_REV=1 fu_run sync site-b
    [ "$rc" = 0 ] && [ "$(sha flake-update/site-b)" = "$b_before" ] \
      && ! grep -q '^pr \(create\|edit\|merge\) .*flake-update/site-b' "$GHCALLS" \
      || fail "sync: the same update was pushed or proposed again, which restarts its gate: rc $rc $(cat err) $(cat "$GHCALLS")"
    ok "flake-update.sh sync: an update already waiting on its branch is not pushed again"
    NEW_REV=1 fu_run sync site-b
    [ "$rc" = 0 ] && [ "$(sha flake-update/site-b)" = "$b_before" ] \
      && grep -q '^pr create --base main --head flake-update/site-b ' "$GHCALLS" \
      && grep -q '^pr merge flake-update/site-b --auto --squash' "$GHCALLS" \
      || fail "sync: an update on its branch with no open pull request was not proposed: rc $rc $(cat "$GHCALLS")"
    ok "flake-update.sh sync: an update waiting on its branch with no open pull request gets one"
    GH_OPEN_PRS=flake-update/site-b NEW_REV=2 fu_run sync site-b
    [ "$rc" = 0 ] && [ "$(rev flake-update/site-b site-b)" = 2 ] \
      && grep -q '^pr edit flake-update/site-b --title chore(flake): update site-b (0 → 2) --body ' "$GHCALLS" \
      && ! grep -q '^pr create' "$GHCALLS" \
      || fail "sync: a newer revision did not update the open pull request's title and body: $(cat "$GHCALLS")"
    ok "flake-update.sh sync: a newer revision updates the open pull request, title and body"

    # Where main does not require merge-gate, `gh pr merge --auto` would merge at once.
    for rules in none forbidden; do
      GH_RULES=$rules NEW_REV=3 fu_run sync site-b
      [ "$rc" = 0 ] && ! grep -q '^pr merge' "$GHCALLS" \
        && grep -q 'flake-update/site-b: merge-gate is not a required check on main.*merged by this workflow once merge-gate passes' out \
        || fail "sync: auto-merge asked where main does not require merge-gate ($rules): rc $rc $(cat "$GHCALLS")"
    done
    ok "flake-update.sh sync: no auto-merge where main does not require merge-gate, so nothing merges untested"
    FLAKE_UPDATE_MERGE=off GH_RULES=none NEW_REV=4 fu_run sync site-b
    [ "$rc" = 0 ] && grep -q 'flake-update/site-b: .*left for a person to merge once merge-gate passes (FLAKE_UPDATE_MERGE is off)' out \
      || fail "sync: FLAKE_UPDATE_MERGE=off does not say a person merges: $(cat out)"
    ok "flake-update.sh sync: with FLAKE_UPDATE_MERGE off it says a person merges"

    NEW_REV=1 fu_run sync site-c
    [ "$rc" = 0 ] && [ ! -s "$CALLS" ] && ! git -C work rev-parse -q --verify origin/flake-update/site-c >/dev/null \
      || fail "sync: a held input moved: $(cat "$CALLS")"
    GH_OPEN_PRS=flake-update/site-c NEW_REV=1 fu_run sync site-c
    [ "$rc" = 0 ] && grep -q '^pr close flake-update/site-c ' "$GHCALLS" && [ ! -s "$CALLS" ] \
      || fail "sync: a held input's open pull request was not closed: $(cat "$GHCALLS")"
    git -C work checkout -q -f -B main origin/main
    printf 'cluster  # stay on this release\n' >>work/.github/flake-update-hold
    git -C work commit -qam "chore: hold the library" && git -C work push -q origin main
    NEW_REV=2 fu_run sync cluster
    [ "$rc" = 0 ] && [ ! -s "$CALLS" ] || fail "sync: a held library moved: $(cat "$CALLS")"
    git -C work checkout -q -f -B main origin/main
    sed -i '/^cluster /d' work/.github/flake-update-hold
    git -C work commit -qam "chore: release the library" && git -C work push -q origin main
    ok "flake-update.sh sync: the hold file holds an input, the library too, and closes its open pull request"

    GH_OPEN_PRS=flake-update/site-a NEW_REV=0 fu_run sync site-a
    [ "$rc" = 0 ] && grep -q '^pr close flake-update/site-a --comment main already has this update.' "$GHCALLS" && ! grep -q '^pr merge' "$GHCALLS" \
      || fail "sync: a pull request main already has was left open: $(cat "$GHCALLS")"
    GH_OPEN_PRS=flake-update/gone NEW_REV=1 fu_run sync gone
    [ "$rc" = 0 ] && grep -q '^pr close flake-update/gone ' "$GHCALLS" && [ ! -s "$CALLS" ] \
      || fail "sync: the pull request of an input no longer in the flake was left open: $(cat "$GHCALLS")"
    for bad in 'a/b' '-x' 'x y' '''; do
      NEW_REV=1 fu_run sync "$bad"
      [ "$rc" != 0 ] && [ ! -s "$CALLS" ] || fail "sync: took $bad as an input name"
    done
    ok "flake-update.sh sync: closes a pull request main already has, and one no longer an input; refuses a bad name"
    NIX_FAIL=site-a NEW_REV=2 fu_run sync site-a
    [ "$rc" != 0 ] && ! grep -q '^pr \(create\|edit\|merge\)' "$GHCALLS" || fail "sync: an input that cannot be fetched passed, or was proposed: rc $rc"
    ok "flake-update.sh sync: an input that cannot be fetched fails its own job, and proposes nothing"

    # ── a pass carried, when main moved outside the input ──
    # flake-update/site-b and flake-update/site-a are open, made on main. site-b's gate
    # passed at its head; then site-a's update merges.
    GH_OPEN_PRS=flake-update/site-b NEW_REV=5 fu_run sync site-b
    NEW_REV=5 fu_run sync site-a
    h0b=$(sha flake-update/site-b)
    h0a=$(sha flake-update/site-a)
    on_main "chore(flake): update site-a (#3)" '.nodes["site-a"].locked.rev = "5"'
    passed() { # sha, then jq to change the run: run 42, a pull request's
      jq -cn --arg s "$1" "{workflow_runs: [{id: 42, head_sha: \$s, conclusion: \"success\", event: \"pull_request\",
        path: \".github/workflows/merge-gate.yml\", html_url: \"https://ci.invalid/run/42\",
        head_repository: {full_name: \"o/site\"}, repository: {full_name: \"o/site\"}} | ''${2:-.}]}"
    }
    # main's own gate on a commit: run 43, a push's, its jobs $GH_JOBS_43.
    mainpass() { passed "$1" ".id = 43 | .event = \"push\" | .html_url = \"https://ci.invalid/run/43\" | ''${2:-.}"; }
    both() { jq -cn --argjson a "$1" --argjson b "$2" '{workflow_runs: ($a.workflow_runs + $b.workflow_runs)}'; }
    alljobs='{"jobs":[{"name":"prior","conclusion":"success"},{"name":"boot-install","conclusion":"success"},{"name":"merge-gate","conclusion":"success"}]}'
    skipped='{"jobs":[{"name":"prior","conclusion":"success"},{"name":"boot-install","conclusion":"skipped"},{"name":"merge-gate","conclusion":"success"}]}'
    export GH_JOBS_43=$alljobs
    GH_OPEN_PRS=flake-update/site-b NEW_REV=5 fu_run sync site-b
    h1b=$(sha flake-update/site-b)
    [ "$rc" = 0 ] && [ "$h1b" != "$h0b" ] && [ "$(git -C work rev-parse "$h1b~1")" = "$(sha main)" ] \
      && [ "$(git -C work log -1 --format='%(trailers:key=Merge-gate-carried-from,valueonly)' "$h1b")" = "$h0b" ] \
      || fail "sync: main moved outside site-b, and its new head does not name the old one: rc $rc $(git -C work log -1 --format=%B "$h1b")"
    ok "flake-update.sh sync: main moved outside the input: made again on it, naming the head whose pass still holds"

    m1=$(sha main)
    GH_READ_TOKEN=tok-read GH_TOKEN=tok-update GH_RUNS=$(both "$(passed "$h0b")" "$(mainpass "$m1")") fu_run carried flake-update/site-b "$h1b"
    [ "$rc" = 0 ] && grep -q 'https://ci.invalid/run/42, on a main that passed in full (https://ci.invalid/run/43) holds for' out \
      && grep -q "actions/runs?head_sha=$h0b" "$GHCALLS" && grep -q "actions/runs?head_sha=$m1" "$GHCALLS" \
      && grep -qx 'actions-token=tok-read' "$GHCALLS" && ! grep -q 'actions-token=tok-update' "$GHCALLS" \
      || fail "carried: a pass that holds was not carried, or not asked with the read token: rc $rc $(cat out) $(cat err) $(cat "$GHCALLS")"
    # As merge-gate's prior job runs it: a shallow checkout of main, the commits fetched by hash.
    rm -rf shallow && git clone -q --depth 1 "file://$PWD/remote.git" shallow 2>/dev/null
    (cd shallow && GH_RUNS=$(both "$(passed "$h0b")" "$(mainpass "$m1")") bash "$fu" carried flake-update/site-b "$h1b") >out 2>err \
      || fail "carried: from a shallow checkout: $(cat err)"
    ok "flake-update.sh carried: the new head carries a merge-gate pass of the old one, read with the job's token, from a shallow checkout too"
    for why in \
      "no run|{\"workflow_runs\":[]}" \
      "a failed run|$(passed "$h0b" '.conclusion = "failure"')" \
      "a dispatch|$(passed "$h0b" '.event = "workflow_dispatch"')" \
      "a fork's run|$(passed "$h0b" '.head_repository.full_name = "fork/site"')" \
      "another workflow|$(passed "$h0b" '.path = ".github/workflows/other.yml"')" \
      "a run on another commit|$(passed "$h0a")"; do
      GH_RUNS=$(both "''${why#*|}" "$(mainpass "$m1")") fu_run carried flake-update/site-b "$h1b"
      [ "$rc" != 0 ] || fail "carried: carried with ''${why%%|*}: $(cat out)"
    done
    ok "flake-update.sh carried: not without a successful merge-gate run of this repository's pull request on that commit"

    # A pointer anyone could write: a head that changes another file, or another input's
    # closure, carries nothing, whatever its message says.
    git -C work checkout -q -f -B forged "$h1b"
    echo forged >>work/README.md
    git -C work commit -qam "chore(flake): update site-b" -m "Merge-gate-carried-from: $h0b"
    git -C work push -q -f origin forged:flake-update/site-b
    git -C work fetch -q origin
    GH_RUNS=$(both "$(passed "$h0b")" "$(mainpass "$m1")") fu_run carried flake-update/site-b "$(sha flake-update/site-b)"
    [ "$rc" != 0 ] && grep -q 'besides flake.lock, README.md' err || fail "carried: a head changing another file carried: $(cat out) $(cat err)"
    git -C work checkout -q -f -B forged "$h1b"
    jq '.nodes["site-b"].locked.rev = "6"' work/flake.lock >lock.new && mv lock.new work/flake.lock
    git -C work commit -qam "chore(flake): update site-b" -m "Merge-gate-carried-from: $h0b"
    git -C work push -q -f origin forged:flake-update/site-b
    git -C work fetch -q origin
    GH_RUNS=$(both "$(passed "$h0b")" "$(mainpass "$m1")") fu_run carried flake-update/site-b "$(sha flake-update/site-b)"
    [ "$rc" != 0 ] && grep -q "site-b's closure in the lock changed" err || fail "carried: a head moving the input itself carried: $(cat err)"
    GH_RUNS=$(both "$(passed "$h0b")" "$(mainpass "$m1")") fu_run carried flake-update/site-a "$h1b"
    [ "$rc" != 0 ] || fail "carried: a pass carried for another input's branch"
    git -C work push -q -f origin "$h1b:refs/heads/flake-update/site-b"
    git -C work fetch -q origin
    for bad in "flake-auto-update $h1b" "flake-update/a/b $h1b" "flake-update/site-b main"; do
      # shellcheck disable=SC2086
      fu_run carried $bad
      [ "$rc" != 0 ] || fail "carried: took $bad"
    done
    ok "flake-update.sh carried: a forged pointer carries nothing: another file changed, the input moved, another input's branch, a bad name"

    # main moves under the library: site-a follows its payload, so site-a's pass no
    # longer holds; site-b's does. And a file of main's changing holds no pass at all.
    GH_OPEN_PRS=flake-update/site-a NEW_REV=7 fu_run sync site-a
    h0a=$(sha flake-update/site-a)
    on_main "chore(flake): update cluster (#4)" '.nodes.cluster.locked.rev = "7" | .nodes.payload.locked.rev = "7"'
    GH_OPEN_PRS=flake-update/site-a NEW_REV=7 fu_run sync site-a
    [ "$rc" = 0 ] && [ "$(sha flake-update/site-a)" != "$h0a" ] && grep -q "site-a's closure in the lock changed" err \
      && [ -z "$(git -C work log -1 --format='%(trailers:key=Merge-gate-carried-from,valueonly)' origin/flake-update/site-a)" ] \
      || fail "sync: a pass carried over a change inside the input's closure: $(cat err)"
    GH_OPEN_PRS=flake-update/site-b NEW_REV=5 fu_run sync site-b
    [ "$(git -C work log -1 --format='%(trailers:key=Merge-gate-carried-from,valueonly)' origin/flake-update/site-b)" = "$h1b" ] \
      || fail "sync: the library moving carried no pass for an input outside it: $(cat err)"
    h2b=$(sha flake-update/site-b)

    # The gap a carry once fell through: the library moved under the pull request and main
    # no longer evaluated; site-b's closure was unchanged, its pass was carried onto that
    # main, and it merged without building. Now main's part needs main's own full pass.
    mc=$(sha main)
    [ "$(git -C work rev-parse "$h2b~1")" = "$mc" ] || fail "carried: the test's carry is not on main"
    GH_RUNS=$(passed "$h1b") fu_run carried flake-update/site-b "$h2b"
    [ "$rc" != 0 ] && grep -q "$mc, the main this head is made on, has no merge-gate pass in full" err \
      || fail "carried: a pass carried onto a main with no gate of its own: rc $rc $(cat out) $(cat err)"
    for why in \
      "main's gate failed|$(mainpass "$mc" '.conclusion = "failure"')" \
      "main's gate a dispatch|$(mainpass "$mc" '.event = "workflow_dispatch"')" \
      "main's gate another workflow|$(mainpass "$mc" '.path = ".github/workflows/other.yml"')" \
      "main's gate a fork's|$(mainpass "$mc" '.head_repository.full_name = "fork/site"')" \
      "a gate on another commit|$(mainpass "$m1")"; do
      GH_RUNS=$(both "$(passed "$h1b")" "''${why#*|}") fu_run carried flake-update/site-b "$h2b"
      [ "$rc" != 0 ] || fail "carried: carried onto main with ''${why%%|*}: $(cat out)"
    done
    GH_JOBS_43=$skipped GH_RUNS=$(both "$(passed "$h1b")" "$(mainpass "$mc")") fu_run carried flake-update/site-b "$h2b"
    [ "$rc" != 0 ] || fail "carried: carried onto a main whose own gate carried a pass rather than building: $(cat out)"
    GH_RUNS=$(both "$(passed "$h1b")" "$(mainpass "$mc")") fu_run carried flake-update/site-b "$h2b"
    [ "$rc" = 0 ] && grep -q 'on a main that passed in full (https://ci.invalid/run/43)' out \
      || fail "carried: main passed in full, and the pass was not carried: rc $rc $(cat err)"
    ok "flake-update.sh carried: a pass carries only onto a main that passed merge-gate in full itself, never a red, carried, dispatched or foreign run"

    # main's commit as merged from a pull request: GitHub's own push gate on it comes
    # later, so the pull request's head, with the very same tree, speaks for it.
    pt=$(git -C work commit-tree "$mc^{tree}" -p "$mc~1" -m "the pull request's head")
    git -C work push -q -f origin "$pt:refs/heads/pr-head" && git -C work fetch -q origin
    pulls() { # head, then the head's repository
      printf '[{"number":4,"merge_commit_sha":"%s","merged_at":"2026-01-01T00:00:00Z","head":{"sha":"%s","repo":{"full_name":"%s"}},"base":{"repo":{"full_name":"o/site"}}}]' "$mc" "$1" "''${2:-o/site}"
    }
    GH_READ_TOKEN=tok-read GH_PULLS=$(pulls "$pt") GH_RUNS=$(both "$(passed "$h1b")" "$(mainpass "$pt" '.event = "pull_request"')") \
      fu_run carried flake-update/site-b "$h2b"
    [ "$rc" = 0 ] && grep -q "commits/$mc/pulls" "$GHCALLS" && grep -qx 'pulls-token=tok-read' "$GHCALLS" \
      || fail "carried: main's pull request head, same tree, passed in full, and nothing carried: rc $rc $(cat err) $(cat "$GHCALLS")"
    GH_PULLS=$(pulls "$h1b") GH_RUNS=$(both "$(passed "$h1b")" "$(mainpass "$h1b" '.event = "pull_request"')") \
      fu_run carried flake-update/site-b "$h2b"
    [ "$rc" != 0 ] || fail "carried: a pull request head of another tree spoke for main"
    GH_PULLS=$(pulls "$pt" fork/site) GH_RUNS=$(both "$(passed "$h1b")" "$(mainpass "$pt" '.event = "pull_request"')") \
      fu_run carried flake-update/site-b "$h2b"
    [ "$rc" != 0 ] || fail "carried: a fork's pull request head spoke for main"
    ok "flake-update.sh carried: main's pass may be its pull request head's, of the very same tree, from this repository"

    # A head that is not its input's update alone on its parent carries nothing: main's
    # tree now with site-b's update, made on the older main that passed, so it moves the
    # library too. Its lock against the old head's differs outside site-b alone, so only
    # this rule stops it.
    fg=$(git -C work commit-tree "$h2b^{tree}" -p "$m1" -m "chore(flake): update site-b" -m "Merge-gate-carried-from: $h1b")
    git -C work push -q -f origin "$fg:refs/heads/forged" && git -C work fetch -q origin
    GH_RUNS=$(both "$(passed "$h1b")" "$(mainpass "$m1")") fu_run carried flake-update/site-b "$fg"
    [ "$rc" != 0 ] && grep -q "moves cluster too, not site-b alone" err \
      || fail "carried: a head moving more than its input on its parent carried: rc $rc $(cat out) $(cat err)"
    ok "flake-update.sh carried: a head that is not its input's update alone on its parent carries nothing"

    on_main "docs: a file of main's" file
    GH_OPEN_PRS=flake-update/site-b NEW_REV=5 fu_run sync site-b
    [ "$rc" = 0 ] && grep -q 'besides flake.lock, README.md' err \
      && [ -z "$(git -C work log -1 --format='%(trailers:key=Merge-gate-carried-from,valueonly)' origin/flake-update/site-b)" ] \
      || fail "sync: a pass carried over a change to another file of main's: $(cat err)"
    ok "flake-update.sh sync: no pass carried when main moved inside the input's closure (a library it follows), or changed any other file"

    # Node keys are the lock's own names: renumbered by an unrelated change, a closure is
    # the same.
    git -C work show origin/main:flake.lock >l1.json
    jq '.nodes.payload_2 = .nodes.payload | del(.nodes.payload) | .nodes.cluster.inputs.payload = "payload_2"' l1.json >l2.json
    [ "$(bash "$fu" closure l1.json site-a)" = "$(bash "$fu" closure l2.json site-a)" ] \
      && [ "$(bash "$fu" closure l1.json site-a)" != "$(jq '.nodes.nixpkgs.locked.rev = "9"' l1.json >l3.json && bash "$fu" closure l3.json site-a)" ] \
      && [ "$(bash "$fu" closure l1.json site-b)" = "$(bash "$fu" closure l3.json site-b)" ] \
      && [ "$(bash "$fu" closure l1.json nope)" = null ] \
      || fail "closure: renamed nodes differ, or a follows' change is not in it"
    ok "flake-update.sh closure: by content, through follows, whatever the nodes are named"

    # ── merge ──
    # merge-gate passed on a branch at a commit, in a run. flake-update/site-b is one
    # commit on main; its pull request is number 5.
    pr() { printf '[{"number":5,"headRefOid":"%s","baseRefName":"%s","isCrossRepository":%s}]' "$1" "''${2:-main}" "''${3:-false}"; }
    full() { printf '{"head_sha":"%s","path":".github/workflows/merge-gate.yml","conclusion":"success"}' "$1"; }
    GH_OPEN_PRS=flake-update/site-b NEW_REV=8 fu_run sync site-b
    b=$(sha flake-update/site-b)
    GH_PR_LIST=$(pr "$b") GH_RUN=$(full "$b") GH_JOBS=$alljobs GH_READ_TOKEN=tok-read fu_run merge flake-update/site-b "$b" 77
    [ "$rc" = 0 ] && grep -qx "pr merge 5 --squash --match-head-commit $b" "$GHCALLS" \
      && grep -q '/actions/runs/77$' "$GHCALLS" && grep -qx 'actions-token=tok-read' "$GHCALLS" \
      || fail "merge: a green, up-to-date update was not merged at its commit: rc $rc $(cat out) $(cat err) $(cat "$GHCALLS")"
    ok "flake-update.sh merge: merge-gate built everything on an update branch: merged, by squash, at that commit only"

    GH_PR_LIST=$(pr "$b") GH_RUN=$(full "$b") GH_JOBS=$alljobs GH_MERGE_FAIL=1 GH_PR_STATE=MERGED fu_run merge flake-update/site-b "$b" 77
    [ "$rc" = 0 ] || fail "merge: a pull request merged meanwhile failed the run: $(cat err)"
    GH_PR_LIST=$(pr "$b") GH_RUN=$(full "$b") GH_JOBS=$alljobs GH_MERGE_FAIL=1 GH_PR_STATE=OPEN+auto fu_run merge flake-update/site-b "$b" 77
    [ "$rc" = 0 ] || fail "merge: a pull request auto-merge will merge failed the run: $(cat err)"
    GH_PR_LIST='[]' fu_run merge flake-update/site-b "$b" 77
    [ "$rc" = 0 ] && ! grep -q '^pr merge' "$GHCALLS" || fail "merge: no open pull request, and it merged or failed: $(cat "$GHCALLS")"
    GH_PR_LIST=$(pr "$b") GH_RUN=$(full "$b") GH_JOBS=$alljobs GH_MERGE_FAIL=1 GH_PR_STATE=OPEN fu_run merge flake-update/site-b "$b" 77
    [ "$rc" != 0 ] || fail "merge: a refused merge, still open, passed"
    ok "flake-update.sh merge: one merged already is no failure; one refused and still open is"

    # A gate run that skipped its builds: merged only on a carried pass checked again here.
    on_main "chore(flake): update site-a (#5)" '.nodes["site-a"].locked.rev = "8"'
    GH_OPEN_PRS=flake-update/site-b NEW_REV=8 fu_run sync site-b
    c1=$(sha flake-update/site-b)
    [ "$(git -C work log -1 --format='%(trailers:key=Merge-gate-carried-from,valueonly)' "$c1")" = "$b" ] || fail "merge: the test's carry was not made"
    GH_PR_LIST=$(pr "$c1") GH_RUN=$(full "$c1") GH_JOBS=$skipped GH_RUNS=$(both "$(passed "$b")" "$(mainpass "$(sha main)")") fu_run merge flake-update/site-b "$c1" 78
    [ "$rc" = 0 ] && grep -qx "pr merge 5 --squash --match-head-commit $c1" "$GHCALLS" && grep -q 'carried the pass https://ci.invalid/run/42' out \
      || fail "merge: a carried pass that holds was not merged: rc $rc $(cat out) $(cat err)"
    GH_PR_LIST=$(pr "$c1") GH_RUN=$(full "$c1") GH_JOBS=$skipped fu_run merge flake-update/site-b "$c1" 78
    [ "$rc" = 0 ] && ! grep -q '^pr merge' "$GHCALLS" && grep -q 'did not build everything' out \
      || fail "merge: a run that skipped its builds merged with no pass to carry: $(cat "$GHCALLS")"
    GH_PR_LIST=$(pr "$c1") GH_RUN=$(full "$b") GH_JOBS=$alljobs fu_run merge flake-update/site-b "$c1" 78
    ! grep -q '^pr merge' "$GHCALLS" || fail "merge: merged on a run of another commit"
    GH_PR_LIST=$(pr "$c1") GH_RUN=$(full "$c1" | jq -c '.path = ".github/workflows/x.yml"') GH_JOBS=$alljobs fu_run merge flake-update/site-b "$c1" 78
    ! grep -q '^pr merge' "$GHCALLS" || fail "merge: merged on another workflow's run"
    ok "flake-update.sh merge: a gate that skipped its builds merges only on a carried pass that holds, checked again; never on another commit's or workflow's run"

    m=$(sha main)
    b=$c1
    nomerge() { # why, then the run's arguments
      local why=$1; shift
      GH_RUN=$(full "$3") GH_JOBS=$alljobs fu_run "$@"
      ! grep -q '^pr merge' "$GHCALLS" || fail "merge: merged $why: $(cat "$GHCALLS")"
    }
    FLAKE_UPDATE_MERGE=off GH_PR_LIST=$(pr "$b") nomerge "with FLAKE_UPDATE_MERGE off" merge flake-update/site-b "$b" 77
    [ "$rc" = 0 ] || fail "merge: opted out, and the run failed"
    GH_PR_LIST=$(pr "$b") nomerge "a head that moved after the green run" merge flake-update/site-b "$m" 77
    [ "$rc" = 0 ] && grep -q 'no longer' out || fail "merge: a moved head: rc $rc $(cat out)"
    GH_PR_LIST=$(pr "$m") nomerge "where the pull request's head is not the commit" merge flake-update/site-b "$b" 77
    GH_PR_LIST=$(pr "$b" main true) nomerge "a fork's pull request" merge flake-update/site-b "$b" 77
    GH_PR_LIST=$(pr "$b" other) nomerge "a pull request into another branch" merge flake-update/site-b "$b" 77
    a=$h0a
    git -C work push -q -f origin "$a:refs/heads/flake-update/site-a" && git -C work fetch -q origin
    GH_PR_LIST=$(pr "$a") nomerge "a commit not up to date with main" merge flake-update/site-a "$a" 77
    grep -q 'not up to date' out || fail "merge: $(cat out)"
    GH_PR_LIST=$(pr "$b") nomerge "a hold's branch, left by an earlier template" merge flake-update-hold/site-b "$b" 77
    [ "$rc" != 0 ] || fail "merge: a hold's branch passed"
    GH_PR_LIST=$(pr "$b") nomerge "a branch not its own" merge some-branch "$b" 77
    [ "$rc" != 0 ] || fail "merge: a branch not its own passed"
    GH_PR_LIST=$(pr "$b") nomerge "the old batch branch" merge flake-auto-update "$b" 77
    [ "$rc" != 0 ] || fail "merge: the old batch branch passed"
    GH_PR_LIST=$(pr "$b") nomerge "a branch name that is not an input's" merge flake-update/a/b "$b" 77
    [ "$rc" != 0 ] || fail "merge: a branch name that is not an input's passed"
    GH_PR_LIST=$(pr "$b") nomerge "with no run" merge flake-update/site-b "$b" ""
    [ "$rc" != 0 ] || fail "merge: no run named, and it passed"
    # A branch of ours by name, up to date, green, but not an update of ours: it changes
    # another file (the gate it ran could have been its own), or moves another input, or
    # a held one.
    mk() { # branch, then a jq filter, or `file`
      git -C work checkout -q -f -B "$1" origin/main
      if [ "$2" = file ]; then echo x >>work/.github/workflows-changed; git -C work add -A
      else jq "$2" work/flake.lock >lock.new && mv lock.new work/flake.lock; fi
      git -C work commit -qam "chore: $1"
      git -C work push -q -f origin "$1"
      git -C work fetch -q origin
      x=$(sha "$1")
    }
    mk flake-update/site-b '.nodes["site-b"].locked.rev = "9"'
    git -C work checkout -q -f flake-update/site-b && echo y >work/README.md && git -C work commit -qam more && git -C work push -q -f origin flake-update/site-b && git -C work fetch -q origin
    x=$(sha flake-update/site-b)
    GH_PR_LIST=$(pr "$x") nomerge "a branch changing another file" merge flake-update/site-b "$x" 77
    grep -q 'changes more than flake.lock' out || fail "merge: $(cat out)"
    mk flake-update/site-b '.nodes["site-b"].locked.rev = "9" | .nodes["site-a"].locked.rev = "9"'
    GH_PR_LIST=$(pr "$x") nomerge "a branch moving another input" merge flake-update/site-b "$x" 77
    grep -q 'moves site-a too' out || fail "merge: $(cat out)"
    mk flake-update/site-c '.nodes["site-c"].locked.rev = "9"'
    GH_PR_LIST=$(pr "$x") nomerge "a held input" merge flake-update/site-c "$x" 77
    [ "$rc" = 0 ] && grep -q 'which is held' out || fail "merge: a held input: rc $rc $(cat out)"
    ok "flake-update.sh merge: not when opted out, nor a moved head, a fork's, another base, a stale commit, a hold, a foreign branch, another file, another input or a held one"

    # ── blame ──
    # site-b's branch fails the gate. Its pull request (number 5) stays open, red, and
    # what failed is a comment on it: no issue, no hold. What it moved is against the
    # commit it was made from: main moving since is not its doing.
    export GH_COMMENTS=$PWD/ghcomments
    : >"$GH_COMMENTS"
    mk flake-update/site-b '.nodes["site-b"].locked.rev = "9"'
    b_before=$x
    on_main "chore(flake): update site-a (#6)" '.nodes["site-a"].locked.rev = "10"'
    failjobs='{"jobs":[{"name":"prior","conclusion":"success"},{"name":"boot-install","conclusion":"skipped"},
      {"name":"toplevel (node-`1`)","conclusion":"failure","html_url":"https://ci.invalid/job/9"},{"name":"merge-gate","conclusion":"failure"}]}'
    GH_PR_LIST=$(pr "$x") GH_JOBS_2=$failjobs GH_READ_TOKEN=tok-read GH_TOKEN=tok-update \
      fu_run blame flake-update/site-b "$x" 2 https://ci.invalid/run/2
    [ "$rc" = 0 ] || fail "blame: rc $rc: $(cat err)"
    grep -qx "pr comment 5 --body <!-- flake-update:merge-gate-failed $x -->" "$GHCALLS" \
      || fail "blame: no comment on the input's pull request: $(cat "$GHCALLS")"
    grep -q '/actions/runs/2/jobs' "$GHCALLS" && grep -qx 'actions-token=tok-read' "$GHCALLS" \
      || fail "blame: the failed jobs not read with the job's token: $(cat "$GHCALLS")"
    grep -qxF "**merge-gate failed** on \`''${x:0:7}\` ($x): [run 2](https://ci.invalid/run/2)." "$GH_COMMENTS" \
      && grep -qxF -- "- \`toplevel (node-'1')\` ([log](https://ci.invalid/job/9))" "$GH_COMMENTS" \
      && grep -qxF -- "- \`merge-gate\`" "$GH_COMMENTS" \
      && ! grep -q 'prior\|boot-install' "$GH_COMMENTS" \
      && grep -qF "so the failure is most likely \`site-b\`'s" "$GH_COMMENTS" \
      || fail "blame: the comment does not name the commit, the run and the failed jobs alone: $(cat "$GH_COMMENTS")"
    ! grep -q '^issue\|^pr \(create\|close\|merge\|edit\)' "$GHCALLS" \
      || fail "blame: opened an issue or a pull request, or closed or merged one: $(cat "$GHCALLS")"
    [ "$(sha flake-update/site-b)" = "$b_before" ] || fail "blame: the failed branch was made again"
    ! git -C work rev-parse -q --verify origin/flake-update-hold/site-b >/dev/null \
      && ! git -C work show origin/main:.github/flake-update-hold | grep -q site-b \
      || fail "blame: a hold was written or proposed"
    ok "flake-update.sh blame: a failed gate is a comment on the input's own pull request, naming the commit, the run and the failed jobs; no issue, no hold"

    GH_PR_LIST=$(pr "$x") GH_JOBS_2=$failjobs fu_run blame flake-update/site-b "$x" 2 https://ci.invalid/run/2
    [ "$rc" = 0 ] && ! grep -q '^pr comment' "$GHCALLS" && grep -q 'said already' out \
      && [ "$(grep -c "flake-update:merge-gate-failed $x" "$GH_COMMENTS")" = 1 ] \
      || fail "blame: the gate re-run on the same head commented again: $(cat "$GHCALLS")"
    mk flake-update/site-b '.nodes["site-b"].locked.rev = "11"'
    y=$x
    GH_PR_LIST=$(pr "$b_before") fu_run blame flake-update/site-b "$y" 3 https://ci.invalid/run/3
    [ "$rc" = 0 ] && ! grep -q '^pr comment' "$GHCALLS" && grep -q 'no longer' out \
      || fail "blame: commented on a head that is no longer the pull request's: $(cat "$GHCALLS")"
    GH_PR_LIST=$(pr "$y") GH_JOBS_3='not json' fu_run blame flake-update/site-b "$y" 3 https://ci.invalid/run/3
    [ "$rc" = 0 ] && grep -qx "pr comment 5 --body <!-- flake-update:merge-gate-failed $y -->" "$GHCALLS" \
      && [ "$(grep -c '^<!-- flake-update:merge-gate-failed ' "$GH_COMMENTS")" = 2 ] \
      && grep -qF "The jobs could not be read with this workflow's token: see the run." "$GH_COMMENTS" \
      || fail "blame: a new head that failed got no comment of its own: $(cat "$GHCALLS")"
    GH_PR_LIST='[]' fu_run blame flake-update/site-b "$y" 3 https://ci.invalid/run/3
    [ "$rc" = 0 ] && ! grep -q '^pr comment' "$GHCALLS" || fail "blame: no open pull request, and it commented or failed"
    GH_PR_LIST=$(pr "$y" main true) fu_run blame flake-update/site-b "$y" 3 https://ci.invalid/run/3
    [ "$rc" = 0 ] && ! grep -q '^pr comment' "$GHCALLS" || fail "blame: commented on a fork's pull request"
    ok "flake-update.sh blame: one comment per head that failed, none again for a re-run, none for a stale head, a fork's or none"

    # A branch that does not move its input: the failure is not the input's, and the
    # comment says so (main itself is broken, as when the library moved under it).
    m=$(sha main)
    git -C work push -q -f origin "$m:refs/heads/flake-update/cluster" && git -C work fetch -q origin
    GH_PR_LIST=$(pr "$m") GH_JOBS_4=$failjobs fu_run blame flake-update/cluster "$m" 4 https://ci.invalid/run/4
    [ "$rc" = 0 ] && grep -qx "pr comment 5 --body <!-- flake-update:merge-gate-failed $m -->" "$GHCALLS" \
      && grep -qF "does not move \`cluster\` against the \`main\` it was made from, so the failure is not \`cluster\`'s: \`main\` itself, or the gate, is what failed." "$GH_COMMENTS" \
      || fail "blame: a failure not the input's was not said to be so: $(cat "$GH_COMMENTS")"
    for bad in "some-branch $y 5 https://ci.invalid/run/5" "flake-auto-update $y 5 https://ci.invalid/run/5" \
      "flake-update-hold/site-b $y 5 https://ci.invalid/run/5" "flake-update/a/b $y 5 https://ci.invalid/run/5" \
      "flake-update/site-b main 5 https://ci.invalid/run/5" "flake-update/site-b $y x https://ci.invalid/run/5" \
      "flake-update/site-b $y 5 javascript:x" "flake-update/site-b $y 5"; do
      # shellcheck disable=SC2086
      GH_PR_LIST=$(pr "$y") fu_run blame $bad
      [ "$rc" != 0 ] && ! grep -q '^pr comment' "$GHCALLS" || fail "blame: ran on $bad"
    done
    ok "flake-update.sh blame: says when the failure is not the input's; refuses a branch it did not make, a hold's included, and a bad commit, run or link"

    # GitHub keeps one pending run per concurrency group. Two inputs dispatched together
    # each run, in a group of their own (the matrix and its group are ci-workflows.py's).
    fu_run plan workflow_dispatch "site-a site-b"
    [ "$(cat out)" = '["site-a","site-b"]' ] || fail "plan: two inputs named are not two entries: $(cat out)"
    ok "flake-update.sh plan: inputs dispatched together are each an entry of their own"

    # ── the template's cluster-github-access.sh, against a stand-in Worker ──
    # A stub curl: answers from $CURL_ANSWERS (one "<code> <file>" line per call, in
    # order), and records its arguments and the body it sent.
    ga="$template/cluster-github-access.sh"
    shellcheck "$ga" || fail "shellcheck cluster-github-access.sh"
    ok "shellcheck passes the template's cluster-github-access.sh"
    mkdir -p curlstub
    cat >curlstub/curl <<'STUB'
    #!${pkgs.runtimeShell}
    out= body= n=$(wc -l <"$CURL_CALLS")
    echo "$*" >>"$CURL_CALLS"
    while [ $# -gt 0 ]; do
      case $1 in
        -o) out=$2; shift ;;
        --data-binary) body=$2; shift ;;
        -H) case $2 in @*) cat "''${2#@}" >>"$CURL_HEADERS" ;; esac; shift ;;
      esac
      shift
    done
    echo "$body" >>"$CURL_BODIES"
    line=$(sed -n "$((n + 1))p" "$CURL_ANSWERS")
    cp "''${line#* }" "$out"
    printf '%s' "''${line%% *}"
    STUB
    chmod +x curlstub/curl
    cat >answer.json <<'JSON'
    {"site":"acme/cluster","ref":"feat/erp","tokens":[{"owner":"Acme","token":"ghs_acme","expires_at":"2099-01-01T00:00:00.000Z","repositories":["Acme/Shop","acme/erp"]},{"owner":"cust","token":"ghs_cust","expires_at":"2099-01-01T00:00:00.000Z","repositories":["cust/content"]}],"uncovered":["acme/public"],"errors":[],"refused":["mallory/secret"]}
    JSON
    echo '{"error":"x has no branch v1.0"}' >notfound.json
    jq '.tokens[0].token = "ghs_a\nattack = 1"' answer.json >bad.json
    ga_run() {
      : >"$CURL_CALLS"; : >"$CURL_BODIES"; : >"$CURL_HEADERS"; rm -rf rt; mkdir rt; : >genv
      rc=0
      env -u NIX_CONFIG PATH="$PWD/curlstub:$PATH" RUNNER_TEMP="$PWD/rt" GITHUB_ENV="$PWD/genv" \
        CLUSTER_CI_URL=https://ci.example.com/ "$@" bash "$ga" "''${GA_BRANCH:-}" >out 2>err || rc=$?
    }
    # What a later step's environment is: $GITHUB_ENV read as the runner reads it.
    genv() {
      python3 - "$PWD/genv" "$1" <<'PY'
    import sys
    lines = open(sys.argv[1]).read().split("\n"); env = {}; i = 0
    while i < len(lines):
        l = lines[i]; i += 1
        if "<<" in l and "=" not in l.split("<<")[0]:
            k, d = l.split("<<", 1); v = []
            while lines[i] != d: v.append(lines[i]); i += 1
            i += 1; env[k] = "\n".join(v)
        elif "=" in l:
            k, v = l.split("=", 1); env[k] = v
    print(env.get(sys.argv[2], ""))
    PY
    }
    export CURL_CALLS=$PWD/ccalls CURL_BODIES=$PWD/cbodies CURL_HEADERS=$PWD/cheaders

    echo "200 $PWD/answer.json" >answers; export CURL_ANSWERS=$PWD/answers
    ga_run env CLUSTER_CI_TOKEN=
    [ "$rc" = 0 ] && [ ! -s genv ] && [ ! -s "$CURL_CALLS" ] || fail "cluster-github-access: no token still asked, or wrote: rc $rc"
    ok "cluster-github-access.sh: without CLUSTER_CI_TOKEN it asks nothing and writes nothing"

    GA_BRANCH=feat/erp ga_run env CLUSTER_CI_TOKEN=rdr-secret
    [ "$rc" = 0 ] || fail "cluster-github-access: rc $rc $(cat err)"
    [ "$(cat "$CURL_BODIES")" = '{"branch":"feat/erp"}' ] || fail "cluster-github-access: body $(cat "$CURL_BODIES")"
    grep -q 'https://ci.example.com/agent/token$' "$CURL_CALLS" || fail "cluster-github-access: url $(cat "$CURL_CALLS")"
    ! grep -q rdr-secret "$CURL_CALLS" && grep -qx 'Authorization: Bearer rdr-secret' "$CURL_HEADERS" \
      || fail "cluster-github-access: the bearer token is on curl's command line, or not sent"
    grep -qx '::add-mask::ghs_acme' out && grep -qx '::add-mask::ghs_cust' out || fail "cluster-github-access: tokens not masked: $(cat out)"
    grep -q 'refused, of an owner main does not read: mallory/secret' out || fail "cluster-github-access: refused not said: $(cat out)"
    [ "$(genv NIX_CONFIG)" = "extra-access-tokens = github.com/Acme/Shop=ghs_acme github.com/acme/shop=ghs_acme github.com/acme/erp=ghs_acme github.com/cust/content=ghs_cust" ] \
      || fail "cluster-github-access: NIX_CONFIG $(genv NIX_CONFIG)"
    ok "cluster-github-access.sh: asks for the branch with the bearer token by file; masks the tokens; access-tokens per repository"

    # git, as Nix runs it in a later step: the helper from GIT_CONFIG_*, nothing else.
    cred() {
      printf 'protocol=https\nhost=%s\npath=%s\n\n' "$1" "$2" \
        | env -i PATH="${pkgs.git}/bin" HOME=/nonexistent GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/false \
            GIT_CONFIG_GLOBAL="$PWD/runner-gitconfig" GIT_CONFIG_COUNT="$(genv GIT_CONFIG_COUNT)" \
            GIT_CONFIG_KEY_0="$(genv GIT_CONFIG_KEY_0)" GIT_CONFIG_VALUE_0="$(genv GIT_CONFIG_VALUE_0)" \
            GIT_CONFIG_KEY_1="$(genv GIT_CONFIG_KEY_1)" GIT_CONFIG_VALUE_1="$(genv GIT_CONFIG_VALUE_1)" \
            GIT_CONFIG_KEY_2="$(genv GIT_CONFIG_KEY_2)" GIT_CONFIG_VALUE_2="$(genv GIT_CONFIG_VALUE_2)" \
            git credential fill 2>/dev/null | sed -n 's/^password=//p'
    }
    # The runner's own git configuration has a helper of its own, which must not answer.
    printf '[credential]\n\thelper = "!f() { echo username=u; echo password=runner-own; }; f"\n' >runner-gitconfig
    [ "$(cred github.com Acme/Shop.git)" = ghs_acme ] && [ "$(cred github.com acme/shop)" = ghs_acme ] \
      && [ "$(cred github.com cust/content.git)" = ghs_cust ] || fail "cluster-github-access: the helper did not answer a repository's token"
    # A path out of the helper's directory, asked of the helper itself: git would not
    # take such a URL as github.com's.
    [ -z "$(printf 'host=github.com\npath=../repos/acme/erp\n\n' | rt/cluster-github/credential get)" ] \
      && [ -z "$(printf 'host=github.com\npath=repos/acme\n\n' | rt/cluster-github/credential get)" ] \
      || fail "cluster-github-access: the helper answered a path out of its directory"
    [ -z "$(cred github.com acme/other.git)" ] \
      && [ -z "$(cred github.com acme/erp/x)" ] && [ "$(cred gitlab.com acme/erp)" = runner-own ] \
      || fail "cluster-github-access: the helper answered another repository or a path out of its directory, or the runner's own helper answered github.com or not another host"
    [ "$(stat -c %a rt/cluster-github)" = 700 ] && [ "$(stat -c %a rt/cluster-github/repos/acme/erp)" = 600 ] \
      || fail "cluster-github-access: modes $(stat -c %a rt/cluster-github rt/cluster-github/repos/acme/erp)"
    ok "cluster-github-access.sh: git's helper answers each repository with its token, either spelling, and nothing else; the runner's own helpers keep other hosts"

    printf '404 %s\n200 %s\n' "$PWD/notfound.json" "$PWD/answer.json" >answers
    GA_BRANCH=v1.0 ga_run env CLUSTER_CI_TOKEN=rdr-secret
    [ "$rc" = 0 ] && [ "$(cat "$CURL_BODIES")" = "$(printf '{"branch":"v1.0"}\n{}')" ] \
      && grep -q '::warning.*answered 404.*no branch v1.0' out && [ -n "$(genv NIX_CONFIG)" ] \
      || fail "cluster-github-access: a refused branch did not fall back to main's: rc $rc $(cat "$CURL_BODIES") $(cat out)"
    ok "cluster-github-access.sh: a branch the Worker refuses falls back to main's set, with a warning"

    printf '502 %s\n502 %s\n' "$PWD/notfound.json" "$PWD/notfound.json" >answers
    GA_BRANCH=x ga_run env CLUSTER_CI_TOKEN=rdr-secret
    [ "$rc" = 0 ] && [ ! -s genv ] && grep -q '::warning' out || fail "cluster-github-access: a Worker away failed the job, or wrote: rc $rc"
    echo "200 $PWD/bad.json" >answers
    ga_run env CLUSTER_CI_TOKEN=rdr-secret
    [ "$rc" = 0 ] && [ ! -s genv ] && grep -q 'not tokens and repository names' out \
      || fail "cluster-github-access: an answer of another shape was written: $(cat genv)"
    ok "cluster-github-access.sh: a Worker away, or an answer of another shape, is a warning and writes nothing"

    echo "$n ci-workflows checks passed"
    touch $out
  ''
