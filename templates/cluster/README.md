# My cluster

A private flake on top of [nixos-cluster-orchestration](https://github.com/Avunu/nixos-cluster-orchestration). The library holds the modules; everything specific to this site lives here. The library's docs, which the steps below point at, are at [docs.avunu.net/nixos-cluster-orchestration](https://docs.avunu.net/nixos-cluster-orchestration/).

## What goes where

| Path | What it holds |
| --- | --- |
| `flake.nix` | The library at its `release` branch, your project flakes, and the `mkCluster` call with the operators' keys |
| `topology.nix` | Nodes, roles, VLANs, object storage, backup target, alert addresses |
| `apps/<name>.nix` or `.json` | One file per app |
| `hosts/<node>.nix` | Optional per-node hardware quirks |
| `secrets/shared/`, `secrets/per-machine/<node>/` | One file per secret, age-encrypted to the operators' master identities, and public values in the clear. Committed |
| `secrets/rekeyed/<node>/` | What `nix run .#agenix -- rekey` made of them for each node: the files a node decrypts with its TPM. Committed with the secret they came from |
| `secrets/recipients/<node>.pub` | Each node's age recipient: `age1pq1…`, a post-quantum identity sealed by its TPM, which `avc boot install` makes and writes; or `age1tag1…` on a node installed before that (`avc boot identity <node> --pq` moves it, the library docs' "Post-quantum") |
| `github-repos.json` | The GitHub repositories this site fetches that `flake.lock` does not name. Written by `avc ci repos`, held to the flake by the merge gate, read by the cluster-ci Worker. Absent when there are none |
| `secrets/identities/<node>.age` | Only for an `age1tag1…` node: its identity file, a handle to the key in its TPM, encrypted to the operators. A reinstall on the same machine puts it back. A sealed identity has no copy anywhere but on its node |

Keep this repository private: it names your addresses and customers, and it holds your encrypted secrets.

## First steps

1. Run `nix flake lock`: it pins the library's newest release, which the `cluster` input follows ("Updating the library", below).
2. The operators' keys are two YubiKeys. On each: `age-plugin-yubikey --generate --type tagpq` once (age-plugin-yubikey 0.6: `nix run .#age-plugin-yubikey --`), then `age-plugin-yubikey --identity > secrets/master/yubikey-<n>.pub`. That file holds no private key and is committed. Name both in `masterIdentities` in `flake.nix`, each with its `age1tagpq1…` recipient as `pubkey`: every secret is encrypted to both, and either reads them. `tagpq` is post-quantum (the library's docs, "Post-quantum").
3. Put your SSH public keys in `admins` in `flake.nix`. `ed25519-sk` keys (on the same YubiKeys) work everywhere, the initrd included.
4. Replace every example value in `topology.nix`: `deploy.flakeUrl` to this repository's URL, `backup.repoSalt` (`openssl rand -hex 16`), and per node `initrdNicModules`. A node refuses to evaluate until its boot fields are real.
5. `nix develop`, generate the secrets, and install the first node with the library's docs, "Installing a node" (S0 to S8), as far as its Secure Boot keys. Nobody types a disk key at any step:

   ```sh
   git add -A                       # flakes only see tracked files
   avc secrets provision            # every machine; prompts for what third parties issue, then
                                    # commits secrets/ on a branch and opens the pull request
   avc secrets check                # every declared secret is generated; nothing is rekeyed yet:
                                    # a node has a recipient once it is installed
   avc boot preflight node1
   avc boot install node1 root@<rescue-address>
                                    # from the provider's rescue system: makes node1's post-quantum age
                                    # identity, sealed by its TPM, rekeys its secrets to it, formats and
                                    # installs. Each disk
                                    # gets a TPM slot and a slot for the recovery key, which stays in
                                    # this repository as ciphertext. Ships what it wrote under secrets/
   avc boot status node1            # first boot, by itself: Setup Mode, TPM slots not sealed yet
   avc boot enroll node1            # own Secure Boot keys
   avc boot reboot node1            # enforcing, still by itself
   ```

6. Deploy the watchdog Worker, set `alerting.heartbeatUrl` and `alerting.auditUrl` in `topology.nix`, and push its `AUDIT_TOKENS` (`avc audit tokens`). The first sealed boot is next, and its boot report and the `booted (tpm)` email that says S7 worked both go there. Do it the same day: until the bind below, the node's TPM opens its disks for any boot of the machine.
7. Bind and reboot (S6, S7):

   ```sh
   avc boot bind node1              # each leg's TPM slot replaced by one sealed to PCR 7
   avc boot reboot node1            # nobody types; expect the Worker's email
   ```

After that, every node rebuilds itself from `main` on a timer. `avc` is the guided way to do day-to-day operations. It never pushes to `main`: it puts each change on a branch of its own, opens a pull request and waits for it to merge (see "Merging safely"). Run `gh auth login` once so that it can.

## Keep an offline kit

Off the cluster and away from your laptop: the second YubiKey (and the offline age identity, if `extraRecipients` names one), a dated `git bundle create site-<date>.bundle --all` of this repository, and copies of `restic/password`, `juicefs-rsa/rsa.pem` and `juicefs-rsa/rsa-passphrase`, the S3 and backup-target keys (and the state backup target's), and `backup.repoSalt`. No disk secret goes in it: a node's recovery key (`luks/passphrase`) is in the bundle as ciphertext, and `avc secrets reveal <node>:luks/passphrase` with a YubiKey reads it. The library's docs, "The offline kit", says what each restores. Refresh the bundle whenever `secrets/` changes. Name a second person who can unlock a node.

## Secrets policy

`secrets/policy.toml` tells `avc secrets rotate` which secrets it may regenerate. The ones bound to disks or data (`luks`, `volume-identity`, `juicefs-rsa`, `restic`) are refused whatever it says (`avc secrets replace` is the one way to a new `juicefs-rsa` or `restic`, after a node left your control: the library's docs, Recovery); the ones whose rotation needs both sides of something at once (`nomad-ca`, `nomad-ca-next`, `nomad-jwt`, `wg-ctrl`, the mesh links' `wg-ctrl-psk-*`, `juicefs-pg`, `juicefs-patroni`) are manual; a new Nomad CA goes through `security.nomadCaRollover`, in three deploys with no cut (the library's docs, Upgrading a running cluster). Never regenerate `luks` or `volume-identity` for an installed node: `avc secrets rotate` and `avc secrets provision` both refuse to. `avc secrets check` says whether a deploy would give every node its secrets, and `avc deploy ship` asks it first.

## Nodes that already run an earlier library

The first deploy of a library version with boot security waits on every such node: its running closure has no boot contract, so the deploy is refused until `/run/cluster-upgrade.approve` on that node lists the new closure's basename (`journalctl -u cluster-upgrade` names it). It has no boot stack either, so every node but the canary also waits until the canary has rebooted into the new closure. Read "Upgrading a running cluster" in the library's docs before you deploy it to a live fleet: several changes there are hard cuts.

## Adding an app

Write `apps/<name>.nix`, `git add` it, and run `avc secrets provision`: it generates the app's secrets, rekeys them for the nodes and ships the lot. An app with files on JuiceFS also needs its bucket's S3 pair: with `topology.cloud`, `avc cloud apply` makes the bucket and writes the pair to the same branch. The merge gate refuses the app until every secret it reads is here, and names each one and the command that makes it. To give it ingress, create its Cloudflare tunnel and set `tunnel.id`. The library's docs have the full steps and the list of kinds.

## GitHub access, deploying on merge, and previews

One GitHub App and its Worker (`workers/cluster-ci` in the library) are all of this site's GitHub access. Set `ci.url` in `topology.nix`; the library's docs, "Previews and continuous deployment", has the setup, the security model and what a preview is trusted with.

- **The nodes read this repository through it.** No node holds a GitHub credential that lasts: each asks the Worker and is handed read-only tokens, good for an hour, for this repository, the github.com inputs in `flake.lock` and what `github-repos.json` names. If this repository or any input is private, the Worker has to be up before the first node pulls, and stay up: `GitHubTokenStale` says when a node stops getting answers. `avc ci installations` shows which repositories the App's installations cover.
- **A merge deploys at once**, where without the Worker it waits for the nodes' next timer, and a project's new commits reach this repository's lock when they are pushed, not once a week. `.github/workflows/flake-update.yml` is what the Worker starts when a project's branch moves, so keep its file name, or set the Worker's `FLAKE_UPDATE_WORKFLOW`.
- **A pull request of a project gets a container** of its own on a copy of production: `preview` on an app.

**An app whose project belongs to another organization:** that organization installs the App on the repository, you add the input and the app here and run `avc ci repos`, and after the merge the Worker gives the nodes a token for that repository and no other of theirs. The library's docs, "Onboarding an app from another organization".

## Updating the library

The `cluster` input follows the library's `release` branch, which moves only to a release that passed the library's own CI. `flake.lock` pins the release this site runs, and `.github/workflows/flake-update.yml` proposes each new one as a pull request of its own, `flake-update/cluster`, with nothing else in it, as it does every input: weekly, and at once when the cluster-ci Worker sees `release` move. It merges only once the merge gate below passes on it, because nodes apply `main` within minutes. A release that changes the boot stack (what a reboot runs and a switch does not: the kernel, the initrd, the bootloader, the boot units; `boot-stack` in each closure) goes to the canary first: the other nodes wait until you reboot the canary into it ("The canary", below). One that leaves the boot stack alone, as most do, every node switches to at once, with no reboot, and so does a commit of yours that adds an app or a secret. A release this site cannot take, a new major whose migration it has not done included, stays a red pull request, and the workflow says on it which jobs failed; the next release makes it again and runs the gate again.

To stay on a release, hold `cluster` in `.github/flake-update-hold`, by hand: nothing writes that file for you. To go back to one, set the input to its tag (`github:Avunu/nixos-cluster-orchestration/v1.2.3`), lock, and merge that by pull request; set it back to `/release` to follow again. Read the library's `CHANGELOG.md` before you merge a major: its BREAKING CHANGE notes say what this repository has to change.

## Merging safely

Every node rebuilds itself from `main` and first runs a new kernel and initrd at its next reboot. So a lock that cannot boot an encrypted node would pass every build, reach every node, and stop them all at their next reboots. Two things stop that: a merge gate, and a canary node.

**The merge gate.** `.github/workflows/merge-gate.yml` builds, at this repository's own `flake.lock`, which is what the nodes run: the library's `boot-install` and `boot-fallback` VM tests (re-exported as `checks.x86_64-linux` in `flake.nix`), a check that this flake's nixpkgs is the library's, a check that `github-repos.json` names what the site fetches from GitHub outside the lock (`avc ci repos` writes it), the library's `wordpress-site-smoke` (one Bedrock site booted with this lock's wordpress-nix, the one every WordPress site here is built with), a check that every project input follows the library's payload flake and brings no nixpkgs of its own (`project-inputs-follow`), and every node's system. A node's system does not build while a secret it is given is not in this repository, or not rekeyed for a node that has a recipient: the `toplevel` job's log names each file and the command that makes it (`avc secrets provision`, `avc cloud apply` for what `topology.cloud` issues, `avc secrets rekey`), read from the repository with no key. It needs a self-hosted runner labelled `kvm`: Nix with flakes, a nix-daemon with `system-features = kvm nixos-test` (the daemon runs the VMs, so the runner itself needs no `/dev/kvm`), and 16 GB of RAM. The two boot tests take about 6 and 17 minutes.

Set a ruleset (or branch protection) on `main`, in the repository's settings:

- Require a pull request before merging.
- Require status checks to pass, and require these: `merge-gate`, `boot-install`, `boot-fallback`. `merge-gate` fails unless every job in the workflow succeeded; naming the boot tests as well keeps them required if someone edits it.
- Require branches to be up to date before merging, so the checks ran on the lock that merges.
- Block force pushes and deletion.
- **Bypass list: empty.** Not the operators, not the account behind `FLAKE_UPDATE_TOKEN`, not an app, and not "Repository admin" as a role that anyone with admin rights inherits.

Under "Require a pull request", ask for no approvals unless you want a second person on every operation: nobody can approve their own pull request, and `avc` waits until someone else has.

Nothing needs a bypass, because `avc` has no push to `main`. Everything it ships (vars and secrets after a provision or a rotation, `topology.nix`, apps, a break-glass fix, a rollback's revert, a lock or library bump) is committed on a branch named `avc/<time>-<subject>`, pushed, and opened as a pull request with auto-merge asked for. It does that as the operator, through the GitHub CLI: run `gh auth login` once, and have write access to the repository. Then it waits for the merge, deploys, and only after that runs its post-actions (restarts, revoking an old credential). If a check fails, the wait is interrupted (Ctrl-C, or an hour without a merge) or `gh` is not there, nothing has reached `main` and the post-actions are kept: `avc deploy ship` picks up from wherever it stopped, whether the pull request is still open or has merged since. Without `gh` it pushes the branch and asks you to open the pull request yourself.

In the repository's settings, turn on "Allow auto-merge" and allow squash merging. `avc` and `flake-update.yml` both ask for a squash.

What that costs: every operation waits for the gate. The two boot tests are built from the lock and the library, not from your vars or apps, so on a runner that keeps its Nix store a pull request that leaves `flake.lock` alone finds them already built and waits for the evaluation and each node's system. One that changes the lock waits for the boot tests too, about 20 minutes. And while the runner is down nothing merges at all. For a fix that cannot wait for that, `avc deploy break-glass <node>` applies the working tree to one node and holds the node there until the pull request has merged. That hold does not survive a reboot.

With those rules auto-merge is safe: GitHub merges a pull request only once the required checks pass, and never on a red or skipped run. Without them it is not: `gh pr merge --auto` merges at once a pull request that nothing required is pending on. `.github/workflows/flake-update.yml` updates the lock one input at a time, each on a branch of its own, `flake-update/<input>`, as a pull request titled `chore(flake): update <input> (<old> → <new>)` whose body lists the upstream commits between the two revisions (GitHub's compare; a private project's are read with the cluster-ci Worker's read token for it). It merges that pull request itself, and needs no rule to do it safely: when `merge-gate` succeeds on one of its own branches (`flake-update/<input>`, and no other), from this repository and not a fork, its `merge` job squash-merges the open pull request from that branch into `main` at the exact commit the gate passed (`gh pr merge --match-head-commit`), and only if that commit is still the pull request's head, is up to date with `main` (so the gate ran on the tree that merges), changes `flake.lock` alone and in it that input alone (so the gate that ran was `main`'s own workflow), and moves no input held in `.github/flake-update-hold`. A push after the green run is never merged: its own gate decides. So a private repository on GitHub's Free plan, which can have neither rules nor branch protection, still takes updates unattended, and only those whose build passed. Where `main`'s rules (or its branch protection) do require `merge-gate`, the workflow asks for auto-merge as well; whichever merges first, the other finds nothing to do. To merge updates by hand instead, set the repository variable `FLAKE_UPDATE_MERGE` to `off` (auto-merge, where `merge-gate` is required, still merges). Whenever `main` moves it makes each open one again on `main`: neither merge brings a branch up to date, so without that only the first would merge. It needs a `FLAKE_UPDATE_TOKEN` secret (contents and pull-requests write), not the built-in token, whose pull requests start no workflows and whose merges start no push runs; squash merging allowed; and "Allow auto-merge" turned on where `merge-gate` is required. If your project flakes are private, the runner reads them as the nodes do, with short-lived read-only tokens from the cluster-ci Worker (`.github/cluster-github-access.sh`, the library's docs, "GitHub access"): set the repository variable `CLUSTER_CI_URL` to `ci.url` and the secret `CLUSTER_CI_TOKEN` to `avc ci reader secret`, and put `avc ci reader worker` in the Worker's `READER_TOKENS`. The merge gate asks for its branch too, so a pull request adding a private input of an owner the site already reads is built before it merges. A site whose workflows came from an earlier template read a `NIX_ACCESS_TOKENS` secret instead; these do not, so set the three above before copying them in, then delete that secret and revoke its token. A host-wide `access-tokens = github.com=<token>` in the runner's own `nix.conf`, for GitHub's rate limit on public inputs, is kept: the Worker's tokens are added to it. An auto-merge that pushes to `main` itself, or merges without these checks, is exactly the gap this closes: replace it.

Each input that follows a branch is a pull request of its own, except those listed in `.github/flake-update-hold` (one per line, with a comment saying why): weekly for every input, and when the cluster-ci Worker sees a project's branch move, for that project's input alone. Each input's job runs in a concurrency group of its own, so a burst of dispatches for different inputs loses none (GitHub keeps one pending run per group), and one broken project holds up no other. Which to merge is plain from the checks: a green pull request merges itself, and a red one stays open. When the gate fails on one, the workflow's `blame` job says so on that pull request, as a comment naming the commit, the run and the jobs that failed, once for each head that failed (a re-run of the gate on the same head adds none). If that head does not move its input at all, the comment says the failure is not the input's: `main` itself, or the gate, is what failed. There is no issue and no other pull request. The next commit upstream, or `main` moving, makes the branch again and runs the gate again, and a pass merges it. The hold file is a person's pin, for an input to stay where it is for longer (the library on a release, say); nothing writes it automatically. A `flake-update-hold/<input>` branch or pull request left by an earlier template is never touched: close it by hand.

**A pass carried forward.** When `main` moves, every open update is made again on it, and would wait for the whole gate again. It does not when what the gate builds for that input is unchanged and the `main` it is now made on is known to build: the new head differs from the old one in `flake.lock` alone (any change of `main`'s to another file, a `.nix` file, `topology.nix` or a workflow, means a new gate), the input's closure in the lock (its node and every node reachable from it, follows resolved, compared by content) is the same, the new head is that input's update alone on its parent, and that parent, `main`, passed `merge-gate` in full itself, every job built and none skipped (on its own commit, or on the head of the pull request it was squash-merged from, with the very same tree). The last is because the rest of the lock is `main`'s: when another input moves it, the library among them, the input's own closure says nothing about whether `main` still evaluates. A `main` with no full pass of its own (pushed to directly, merged past the gate, or merged on a carried pass) carries nothing, and every open update builds in full. Then the new commit names the old head (`Merge-gate-carried-from: <sha>`), and `merge-gate`'s first job, `prior`, checks that with `main`'s copy of `.github/flake-update.sh`: the content as above, and through the API that `merge-gate` succeeded on that very commit, in a run of this repository's own pull request (not a fork's, not a dispatch), and `main`'s full pass. Only then does it skip the build jobs, which GitHub reports to a required check as success, and `merge-gate` passes. The `merge` job checks the same again before it merges a head whose gate skipped anything. The commit message is only a pointer, and forging it gains nothing: every check is made on what git and GitHub's API say. What that costs: two inputs that each passed alone are not built together before they deploy; the second merges on the gate it passed beside the first's old revision, onto a `main` with the first that passed in full. An input whose closure the other moved (a project that follows the library's payload, when the library moves) is gated again, and the canary still takes every new boot stack first.

**The canary.** One node, `canary = true` in `topology.nix`, takes each new boot stack first: a nixpkgs, kernel, Lanzaboote, agenix or library bump that changes what a boot runs. A new app, a secret added or rotated, a topology edit is not one, and every node switches to it at once; the site's first app is the exception, once, because it puts Nomad's job registration under the secrets gate. The others build it and wait (`DeployWaitingForCanary` after a day) until the canary has been rebooted into it and unlocked from the TPM on its own. Reboot it with `avc boot reboot <canary>` and watch the console; if it fails to come back, nothing else has the bad stack as its boot entry. If the canary cannot be rebooted, list the closure in `/run/cluster-upgrade.skip-canary` on each node you accept it on. A site of one node needs no canary; a site of more needs one, or `deploy.withoutCanary = "<reason>"`.
