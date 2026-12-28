"""What the merge gates rest on, read from the workflow files (tests/ci-workflows.nix).

Usage: ci-workflows.py LIBRARY_WORKFLOWS TEMPLATE_WORKFLOWS TEMPLATE_README
Each property is one function; a failed one names itself and exits 1.
"""

import json
import pathlib
import re
import sys

import yaml

lib_dir, tpl_dir, tpl_readme = (pathlib.Path(a) for a in sys.argv[1:4])
failures = []


def load(path):
    # PyYAML reads the key `on` as True. Nothing below needs the triggers by that name.
    return yaml.safe_load(path.read_text())


def runs(job):
    return "\n".join(step.get("run", "") for step in job.get("steps", []))


def labels(job):
    r = job.get("runs-on", [])
    # The template's: a repository variable's, or else these.
    m = re.fullmatch(r"\$\{\{ fromJSON\(vars\.CI_RUNS_ON \|\| '(\[.*\])'\) \}\}", r) if isinstance(r, str) else None
    if m:
        return json.loads(m.group(1))
    return r if isinstance(r, list) else [r]


def check(name, ok, detail=""):
    print(("ok: " if ok else "FAILED: ") + name + ("" if ok else f" ({detail})"))
    if not ok:
        failures.append(name)


def attr_step(job):
    """The step that builds the job's attribute, found by its ATTR, not by its position."""
    steps = [s for s in job.get("steps", []) if "ATTR" in (s.get("env") or {})]
    return steps[0] if len(steps) == 1 else {}


# Global options may stand between `nix` and its subcommand (`nix --option eval-cores 1
# eval ...` is how these workflows call it), so the patterns allow them.
NIX_OPTS = r"(?:\s+--?[A-Za-z][\w-]*(?:\s+(?!-)[^\s#]+)*)*"
FLAKE_CHECK = re.compile(rf"\bnix{NIX_OPTS}\s+flake\s+check\b")
NIX_BUILD = re.compile(rf"\bnix{NIX_OPTS}\s+build\b(.*)")


def flake_checks(text):
    return [line for line in text.splitlines() if FLAKE_CHECK.search(line)]


def attribute_builds(text):
    """`nix build` lines that name a flake attribute (a `#`) and not a .drv's outputs (`^*`):
    those keep the evaluator's heap for the whole build."""
    out = []
    for line in text.splitlines():
        m = NIX_BUILD.search(line)
        if m and "#" in m.group(1) and "^*" not in m.group(1):
            out.append(line)
    return out


def lost_exit_status(text):
    """A command substitution inside the line that writes $GITHUB_OUTPUT: under `bash -e`
    its failure is lost, because the line's status is echo's."""
    return [line for line in text.splitlines() if "GITHUB_OUTPUT" in line and "$(" in line]


# The patterns themselves, against the forms that got past the earlier ones.
for bad in (
    "nix flake check",
    "nix --option eval-cores 1 flake check -L",
    "nix -L flake check --no-build",
):
    check(f"the flake-check pattern catches `{bad}`", flake_checks(bad) == [bad])
for bad in (
    "nix build .#checks.x86_64-linux.a",
    "nix --option eval-cores 1 build --no-link .#checks.x86_64-linux.boot-install",
    'nix build --no-link "$flake#$attr"',
):
    check(f"the attribute-build pattern catches `{bad}`", attribute_builds(bad) == [bad])
for good in (
    "drv=$(nix --option eval-cores 1 eval --raw .#checks.x86_64-linux.boot-install.drvPath)",
    'nix build --no-link --print-build-logs --max-jobs 1 "$drv^*"',
    'drv=$(nix --option eval-cores 1 eval --raw ".#nixosConfigurations.$NODE.config.system.build.toplevel.drvPath")',
):
    check(f"the patterns pass `{good}`", flake_checks(good) == [] and attribute_builds(good) == [])
check(
    "the exit-status pattern catches a substitution inside echo",
    lost_exit_status('echo "checks=$(tools/ci/list.sh checks.x86_64-linux)" >> "$GITHUB_OUTPUT"') != []
    and lost_exit_status('echo "checks=$checks" >> "$GITHUB_OUTPUT"') == [],
)


ci = load(lib_dir / "ci.yml")
mutants = load(lib_dir / "mutants.yml")
gate = load(tpl_dir / "merge-gate.yml")
update = load(tpl_dir / "flake-update.yml")
everything = {
    "ci.yml": ci,
    "mutants.yml": mutants,
    "template merge-gate.yml": gate,
    "template flake-update.yml": update,
}

# One whole-flake evaluation is 16 to 53 GB; `nix build .#x` keeps its evaluator for the
# whole VM test. Neither belongs on an ordinary runner.
for fname, wf in everything.items():
    for jname, job in wf["jobs"].items():
        text = runs(job)
        check(f"{fname} {jname}: never `nix flake check`", not flake_checks(text), flake_checks(text))
        check(
            f"{fname} {jname}: never `nix build` of a flake attribute",
            not attribute_builds(text),
            attribute_builds(text),
        )
        check(
            f"{fname} {jname}: every output is assigned first, so a failure fails the step",
            not lost_exit_status(text),
            lost_exit_status(text),
        )
        if "self-hosted" in labels(job):
            check(f"{fname} {jname}: a self-hosted job asks for kvm", "kvm" in labels(job), labels(job))
            check(
                f"{fname} {jname}: its runners are the site's to choose, if it is the template's",
                ("CI_RUNS_ON" in job["runs-on"]) == fname.startswith("template"),
                job["runs-on"],
            )
        check(f"{fname} {jname}: has a timeout", isinstance(job.get("timeout-minutes"), int) or "ubuntu-latest" in labels(job))
    check(f"{fname}: read-only token by default", wf.get("permissions") == {"contents": "read"}, wf.get("permissions"))

# The library: every check, each its own job, through tools/ci.
jobs = ci["jobs"]
check(
    "ci.yml lists checks.x86_64-linux",
    "tools/ci/list.sh checks.x86_64-linux" in runs(jobs["list"]),
)
check(
    "ci.yml builds each listed check in its own job",
    jobs["check"]["strategy"]["matrix"]["check"] == "${{ fromJSON(needs.list.outputs.checks) }}"
    and jobs["check"]["strategy"].get("fail-fast") is False
    and 'tools/ci/build.sh "$ATTR"' in runs(jobs["check"])
    and attr_step(jobs["check"]).get("env", {}).get("ATTR") == "checks.x86_64-linux.${{ matrix.check }}",
)
# Each job may land on a different runner.
for fname, wf in (("ci.yml", ci), ("mutants.yml", mutants)):
    for jname, job in wf["jobs"].items():
        if "self-hosted" in labels(job):
            check(f"{fname} {jname}: runs the runner preflight", "tools/ci/preflight.sh" in runs(job))
others = sorted(j for j in jobs if j != "ci-gate")
check(
    "ci.yml's ci-gate needs every other job and runs whatever they did",
    sorted(jobs["ci-gate"]["needs"]) == others and jobs["ci-gate"].get("if") == "always()",
    jobs["ci-gate"].get("needs"),
)
check(
    "ci.yml's ci-gate fails on anything but success",
    'all(.[]; .result == "success")' in runs(jobs["ci-gate"]),
)
check(
    "ci.yml runs no fork's code on the runner by accident",
    "head.repo.full_name == github.repository" in jobs["list"].get("if", ""),
)
check(
    "mutants.yml builds every mutant, each in its own job, by hand only",
    "tools/ci/list.sh legacyPackages.x86_64-linux.mutants" in runs(mutants["jobs"]["list"])
    and attr_step(mutants["jobs"]["mutant"]).get("env", {}).get("ATTR")
    == "legacyPackages.x86_64-linux.mutants.${{ matrix.mutant }}"
    and list(mutants[True]) == ["workflow_dispatch"],
)

# The release: sites follow `release`, so it moves only forward, and only to a tag whose
# tree passed the whole of ci.yml: its own run, or the release pull request's head with the
# same tree. The merge itself runs no VM test. Nothing in it runs Nix, so it never waits
# for a kvm runner.
release = load(lib_dir / "release.yml")
rjobs = release["jobs"]
promote = runs(rjobs["promote"])
check("release.yml: no token by default", release.get("permissions") == {}, release.get("permissions"))
check(
    "release.yml: no workflow-level concurrency, so a run whose jobs skip cancels nothing",
    "concurrency" not in release
    and all(rjobs[j]["concurrency"]["cancel-in-progress"] is False for j in ("release-please", "promote")),
)
check(
    "release.yml: every job on the hosted runner, with a timeout",
    all(labels(j) == ["ubuntu-latest"] and isinstance(j.get("timeout-minutes"), int) for j in rjobs.values()),
    {k: labels(v) for k, v in rjobs.items()},
)
check(
    "release.yml: runs again whenever ci.yml finishes, and never promotes for a pull request's run",
    release[True]["workflow_run"] == {"workflows": ["ci"], "types": ["completed"]}
    and "github.event.workflow_run.event != 'pull_request'" in rjobs["promote"]["if"]
    and "github.event_name != 'workflow_run'" in rjobs["release-please"]["if"],
)
check(
    "release.yml: promote moves release only by fast-forward, to a tag on main with its version, whose tree passed ci.yml",
    '-F force=false' in promote
    and "force=true" not in promote
    and 'compare/$sha...main' in promote
    and 'compare/$current...$sha' in promote
    and 'contents/version.txt?ref=$sha' in promote
    and '"v$version" != "$tag"' in promote
    # The vouching runs: ci.yml's own, never a pull_request run, and successful.
    and 'actions/workflows/ci.yml/runs?head_sha=$c' in promote
    and 'select(.event != "pull_request")' in promote
    and 'select(.conclusion == "success")' in promote
    # The release pull request's head speaks only for its own squash merge, tree for tree.
    and '.merge_commit_sha == \\"$sha\\"' in promote
    and '.head.repo.full_name == \\"$REPO\\"' in promote
    and '-q .tree.sha)" = "$tree" ]' in promote
    and 'gh workflow run ci.yml -R "$REPO" --ref "$tag"' in promote
    and '"$now" != "$sha"' in promote,
)
dispatch = runs(rjobs["dispatch-ci"])
check(
    "release.yml: the release pull request gets every workflow main requires a check of, ci.yml run on its head itself",
    "for pair in ci-gate=ci.yml lockfile=actions-lock.yml; do" in dispatch
    and 'check_name=$check' in dispatch
    and 'select(.event != "pull_request" and .conclusion != "cancelled")' in dispatch
    and 'gh workflow run "$workflow" -R "$REPO" --ref "$branch"' in dispatch
    and "workflow_dispatch" in ci[True]
    and "workflow_dispatch" in load(lib_dir / "actions-lock.yml")[True]
    and "lockfile" in load(lib_dir / "actions-lock.yml")["jobs"],
)
# A release's merge changes only release-please's files, and a push of only those runs no
# check: the release pull request's run has already seen that tree. Nothing else is skipped.
rp_files = {"CHANGELOG.md", "version.txt", ".release-please-manifest.json"}
check(
    "ci.yml: a push of only release-please's files runs nothing; pull requests and dispatches run everything",
    set(ci[True]["push"].get("paths-ignore", [])) == rp_files
    and "paths" not in ci[True]["push"]
    and not any(isinstance(v, dict) and ("paths-ignore" in v or "paths" in v)
                for k, v in ci[True].items() if k != "push"),
    ci[True],
)
check(
    "ci.yml: a newer head cancels the run on a pull request or the release pull request's branch, never on main or a tag",
    ci["concurrency"]["cancel-in-progress"]
    == "${{ github.event_name == 'pull_request' || startsWith(github.ref, 'refs/heads/release-please--') }}",
    ci["concurrency"],
)

# The template: the boot tests at the site's lock, and a gate over everything.
gjobs = gate["jobs"]
for name in ("boot-install", "boot-fallback"):
    check(
        f"merge-gate.yml {name} builds the re-exported check's .drv",
        f".#checks.x86_64-linux.{name}.drvPath" in runs(gjobs[name]) and '"$drv^*"' in runs(gjobs[name]),
        runs(gjobs.get(name, {})),
    )
gothers = sorted(j for j in gjobs if j != "merge-gate")
check(
    "merge-gate.yml's merge-gate needs every other job and fails on anything but success, or prior's carried pass",
    sorted(gjobs["merge-gate"]["needs"]) == gothers
    and gjobs["merge-gate"].get("if") == "always()"
    and 'all(.[]; .result == "success")' in runs(gjobs["merge-gate"])
    and '.prior.result == "success" and .prior.outputs.carried == "true"' in runs(gjobs["merge-gate"]),
)
# A carried pass (flake-update.sh `carried`): prior decides, with the base's copy of the
# script, only for this repository's own flake-update/* pull requests, and every build job
# waits for it and skips only on its word. A job that needs a skipped one skips too.
prior = gjobs["prior"]
pstep = [s for s in prior["steps"] if s.get("id") == "carry"][0]
builds = [j for j in gjobs if j not in ("prior", "merge-gate")]
check(
    "merge-gate.yml: every build job waits for prior and skips only when it carried a pass",
    all(
        (gjobs[j].get("needs") == "prior" and gjobs[j].get("if") == "needs.prior.outputs.carried != 'true'")
        or ("prior" not in str(gjobs[j].get("if", "")) and gjobs[j].get("needs") in [n for n in builds if n != j])
        for j in builds
    )
    and sum(1 for j in builds if gjobs[j].get("needs") == "prior") >= 6,
    {j: (gjobs[j].get("needs"), gjobs[j].get("if")) for j in builds},
)
check(
    "merge-gate.yml prior: main's script, this repository's flake-update/* pull requests only, a failure is no carry",
    prior["steps"][0].get("with", {}).get("ref") == "${{ github.event.pull_request.base.sha || github.sha }}"
    and prior.get("permissions") == {"contents": "read", "actions": "read", "pull-requests": "read"}
    and pstep["env"]["OWN"] == "${{ github.event.pull_request.head.repo.full_name == github.repository }}"
    and pstep["env"]["SHA"] == "${{ github.event.pull_request.head.sha }}"
    and '"pull_request true flake-update/"*)' in pstep["run"]
    and 'flake-update.sh carried "$BRANCH" "$SHA"; then' in pstep["run"]
    and pstep["run"].startswith("carried=false"),
    prior,
)
check(
    "merge-gate.yml holds github-repos.json to what the site fetches",
    ".#checks.x86_64-linux.github-repos.drvPath" in runs(gjobs["github-repos"]) and '"$drv^*"' in runs(gjobs["github-repos"]),
    runs(gjobs.get("github-repos", {})),
)
check(
    "merge-gate.yml holds flake.nix to the inputs apps/*.json declare",
    ".#checks.x86_64-linux.app-inputs.drvPath" in runs(gjobs["project-inputs-follow"]),
    runs(gjobs.get("project-inputs-follow", {})),
)
check(
    "merge-gate.yml builds every node's system",
    "nixosConfigurations.$NODE.config.system.build.toplevel.drvPath" in runs(gjobs["toplevel"]),
)
check(
    "merge-gate.yml runs on pull requests, pushes and the merge queue",
    {"pull_request", "push", "merge_group"} <= set(gate[True]),
)
# The runner's read access: every job that evaluates the flake asks the Worker first,
# right after its checkout; the gate for the run's branch, the updates for main's. No
# personal token is a secret any more.
def access_step(job):
    steps = job.get("steps", [])
    i = next((n for n, st in enumerate(steps) if "cluster-github-access.sh" in st.get("run", "")), None)
    return (i, steps[i] if i is not None else {})


ACCESS_ENV = {"CLUSTER_CI_URL": "${{ vars.CLUSTER_CI_URL }}", "CLUSTER_CI_TOKEN": "${{ secrets.CLUSTER_CI_TOKEN }}"}
bad = []
for name, job in gjobs.items():
    if name in ("merge-gate", "prior"):
        continue
    i, st = access_step(job)
    if not (i == 1 and job["steps"][0].get("uses", "").startswith("actions/checkout@")
            and st.get("env") == {**ACCESS_ENV, "BRANCH": "${{ github.head_ref || github.ref_name }}"}
            and st["run"].endswith('bash .github/cluster-github-access.sh "$BRANCH"')):
        bad.append(name)
for name in ("sync",):
    i, st = access_step(update["jobs"][name])
    if not (i == 1 and st.get("env") == ACCESS_ENV and st["run"].endswith("bash .github/cluster-github-access.sh")):
        bad.append(f"flake-update {name}")
check(
    "every template job that evaluates the flake asks the cluster-ci Worker for read access first, and none reads NIX_ACCESS_TOKENS",
    not bad
    and "NIX_ACCESS_TOKENS" not in (tpl_dir / "merge-gate.yml").read_text() + (tpl_dir / "flake-update.yml").read_text()
    and all(access_step(update["jobs"][j])[0] is None for j in ("plan", "blame", "merge")),
    bad,
)
ujobs = update["jobs"]
script = (tpl_dir.parent / "flake-update.sh").read_text()
alltext = "\n".join(runs(j) for j in ujobs.values())
check(
    "flake-update.yml runs its script's steps, and the script never pushes to main and merges only by auto-merge or at the gate's commit",
    'flake-update.sh plan "$EVENT" "$INPUTS")' in runs(ujobs["plan"])
    and 'bash .github/flake-update.sh sync "$INPUT"' in runs(ujobs["sync"])
    and 'bash .github/flake-update.sh blame "$BRANCH" "$SHA" "$RUN_ID" "$RUN_URL"' in runs(ujobs["blame"])
    and not re.search(r"push[^\n]*(\bmain\b|\$BASE\b)", script + alltext)
    # One branch per input, never a batch.
    and "flake-auto-update" not in script + alltext
    and 'local name=$1 branch="flake-update/$1"' in script
    and 'git push -q --force origin "$branch"' in script
    # Two merges: auto-merge, behind the check that main requires merge-gate, and the
    # merge of the commit merge-gate passed; the stub-gh tests show when each happens.
    and re.findall(r"^\s*(?:if )?(gh pr merge[^\n;]*)", script, re.M)
    == ['gh pr merge "$1" --auto --squash', 'gh pr merge "$number" --squash --match-head-commit "$sha"']
    and 'auto_merge "$branch"' in script
    # A failed gate is a comment on the input's own pull request: nothing writes a hold,
    # proposes one, or opens an issue. The hold file is a person's pin.
    and "flake-update-hold/" not in re.sub(r"^\s*#.*$", "", script, flags=re.M)
    and "gh issue" not in script
    and 'gh pr comment "$number" --body "$body"' in script,
    alltext,
)
check(
    "flake-update.yml: plan on schedule, dispatch and main's push; one sync per input; blame and merge after merge-gate, on its own branches, from this repository",
    update[True]["workflow_run"]["workflows"] == ["merge-gate"]
    and ujobs["plan"]["if"]
    == "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' || github.event_name == 'push'"
    and update[True]["push"] == {"branches": ["main"]}
    and ujobs["sync"]["needs"] == "plan"
    and ujobs["sync"]["strategy"]["matrix"] == {"input": "${{ fromJSON(needs.plan.outputs.inputs) }}"}
    and ujobs["sync"]["strategy"]["fail-fast"] is False
    and "needs.plan.outputs.inputs != '[]'" in ujobs["sync"]["if"]
    and "github.event.workflow_run.conclusion == 'failure'" in ujobs["blame"]["if"]
    and "startsWith(github.event.workflow_run.head_branch, 'flake-update/')" in ujobs["blame"]["if"]
    and "head_repository.full_name == github.repository" in ujobs["blame"]["if"],
)
# The dispatch's names reach the script through the environment, held to input names
# first, and once more per matrix entry.
pstep = [s for s in ujobs["plan"]["steps"] if s.get("id") == "plan"][0]
sstep = [s for s in ujobs["sync"]["steps"] if "INPUT" in (s.get("env") or {})][0]
check(
    "flake-update.yml: input names only through the environment, each held to [A-Za-z0-9_-]",
    pstep["env"]["INPUTS"] == "${{ inputs.inputs }}"
    and "*[!A-Za-z0-9_\\ -]*)" in pstep["run"]
    and sstep["env"]["INPUT"] == "${{ matrix.input }}"
    and '"" | -* | *[!A-Za-z0-9_-]*)' in sstep["run"]
    and "${{" not in pstep["run"] + sstep["run"]
    and "valid_name \"$name\" || die" in script,
    pstep["run"] + sstep["run"],
)
# Every merge-gate run in the repository starts flake-update.yml. A workflow-level group
# would let one whose jobs all skip cancel a pending sync or blame; a skipped job takes no
# group. The sync's group is the input's own: GitHub keeps one pending run per group, so
# one group for all would drop all but the newest of a burst for different inputs.
check(
    "flake-update.yml has no workflow-level concurrency; a group per input, per failed branch, per merged branch, one at a time",
    "concurrency" not in update
    and "concurrency" not in ujobs["plan"]
    and ujobs["sync"]["concurrency"] == {"group": "flake-update-input-${{ matrix.input }}", "cancel-in-progress": False}
    and ujobs["blame"]["concurrency"]
    == {"group": "flake-update-blame-${{ github.event.workflow_run.head_branch }}", "cancel-in-progress": False},
    {k: v.get("concurrency") for k, v in ujobs.items()} | {"workflow": update.get("concurrency")},
)
mjob = ujobs["merge"]
mstep = [s for s in mjob["steps"] if "run" in s][0]
check(
    "flake-update.yml merges only after merge-gate succeeded on one of its own branches, from this repository, at that commit",
    "github.event.workflow_run.conclusion == 'success'" in mjob["if"]
    and "startsWith(github.event.workflow_run.head_branch, 'flake-update/')" in mjob["if"]
    and "head_repository.full_name == github.repository" in mjob["if"]
    and "hold" not in mjob["if"]
    and mstep["env"]["SHA"] == "${{ github.event.workflow_run.head_sha }}"
    and mstep["env"]["RUN_ID"] == "${{ github.event.workflow_run.id }}"
    and mstep["env"]["GH_TOKEN"] == "${{ secrets.FLAKE_UPDATE_TOKEN }}"
    and mstep["env"]["GH_READ_TOKEN"] == "${{ github.token }}"
    and mstep["env"]["FLAKE_UPDATE_MERGE"] == "${{ vars.FLAKE_UPDATE_MERGE }}"
    and 'bash .github/flake-update.sh merge "$BRANCH" "$SHA" "$RUN_ID"' in mstep["run"]
    and mjob.get("permissions") == {"contents": "read", "actions": "read", "pull-requests": "read"}
    and mjob["steps"][0].get("with", {}).get("ref") == "main"
    and mjob["concurrency"]
    == {"group": "flake-update-merge-${{ github.event.workflow_run.head_branch }}", "cancel-in-progress": False},
    mjob,
)

bjob = ujobs["blame"]
bstep = [s for s in bjob["steps"] if "run" in s][0]
check(
    "flake-update.yml blame: main's script, read-only checkout, the failed run's commit and id, a comment and nothing pushed",
    bjob.get("permissions") == {"contents": "read", "actions": "read"}
    and bjob["steps"][0].get("with", {}).get("ref") == "main"
    and "token" not in bjob["steps"][0].get("with", {})
    and bstep["env"]["SHA"] == "${{ github.event.workflow_run.head_sha }}"
    and bstep["env"]["RUN_ID"] == "${{ github.event.workflow_run.id }}"
    and bstep["env"]["RUN_URL"] == "${{ github.event.workflow_run.html_url }}"
    and bstep["env"]["GH_READ_TOKEN"] == "${{ github.token }}"
    and "git push" not in runs(bjob) and "git config" not in runs(bjob),
    bjob,
)

readme = tpl_readme.read_text()
for name in ("merge-gate", "boot-install", "boot-fallback"):
    check(f"the template README names `{name}` as a required status check", f"`{name}`" in readme)
# The protection model: nobody bypasses the gate, the flake-update token least of all,
# and avc does not need to, because it opens a pull request for every change and has no
# push to the deploy branch. tools/avc/tests/test_ship.py proves that part, against a
# remote that refuses such a push.
check(
    "the template README leaves the bypass list empty and says how avc lives with that",
    "Bypass list: empty" in readme
    and "not the account behind `FLAKE_UPDATE_TOKEN`" in readme
    and "`avc` has no push to `main`" in readme
    and "What that costs" in readme
    and '"Allow auto-merge"' in readme
    and "bypass list: the operators" not in readme.lower(),
)

if failures:
    sys.exit(1)
