---
title: "Releases"
description: "How a release is cut, what a breaking change is, and how a site follows releases."
order: 1
---

# Releases

The library is released with [release-please](https://github.com/googleapis/release-please), as nix-devops, frappe-nix and odoo-nix are. A release is a `vX.Y.Z` tag on `main`, a GitHub release, and an entry in `CHANGELOG.md`. The `release` branch carries every release, and nothing else: it is what a site follows.

## How a release is cut

`.github/workflows/release.yml` runs on every push to `main`. release-please keeps one release pull request open, `chore(main): release X.Y.Z`, which moves `version.txt`, `.release-please-manifest.json` and `CHANGELOG.md`. The release pull request is pushed with `GITHUB_TOKEN`, and a push made with it starts no workflow, so `release.yml` dispatches the workflows of the checks `main` requires on its branch, `ci.yml` (`ci-gate`) and `actions-lock.yml` (`lockfile`), whenever its head has no run of them yet. For `ci.yml` only that dispatched run counts, not a `pull_request` run, which tests the pull request merged into `main` rather than its head. Every push to `main` rewrites that branch, and the newer dispatch cancels the older `ci.yml` run, so it costs one run at a time. It merges on those checks, like any other pull request. **The release pull request is where the whole of `ci.yml`, VM tests included, runs for a release.** Its own `pull_request` run waits for approval (`action_required`, since a bot opened it): leave it unapproved, because nothing reads it and it would take the `kvm` runners for two hours. Run `mutants.yml` on its branch first (`gh workflow run mutants.yml --ref <the release branch>`) when the release changes a control a mutant guards: it is about four hours of VM time, too slow to require.

Merging it tags `vX.Y.Z` on the merged commit, and the merge itself stays light. Its push to `main` changes only release-please's three files, which `ci.yml` ignores on a push, so no VM test runs again. `release.yml` then moves `release` to that tag, whatever its major, once it has checked the release's own mechanics:

- the tag is on `main`, and ahead of `release`, which only fast-forwards (`force=false`), or is created on the first release;
- `version.txt` at the tag is the tag's version;
- the whole of `ci.yml` passed on the tag's tree. A squash merge is a new commit, but when the tag is the release pull request's squash merge and has the same tree as the pull request's head, it is the same content byte for byte, and the head's dispatched run speaks for it. A tag whose tree no passing run has seen (`main` moved under the pull request, or a tag made by hand) gets `ci.yml` dispatched on the tag itself.

It never waits inside a job: every `ci.yml` run that finishes outside a pull request starts it again, the release pull request's dispatched run included, and so does a daily cron. `release.yml` never moves `release` any other way: not backwards, not to a commit that is not on `main`, and not to a tag whose tree failed `ci.yml`. The ruleset on `release` refuses a force push and a deletion, but `GITHUB_TOKEN` can be given no bypass, so it cannot also refuse a fast-forward that someone with write access pushes by hand. That `release` carries only releases rests on nobody doing that. A failed one leaves `release` where it was, and the next release, or `gh workflow run ci.yml --ref <tag>` when the failure was the runner's, moves it on. Not a re-run on the release branch: its concurrency group would cancel the next release pull request's run.

The version comes from the commits merged since the last release, by their conventional-commit titles (the squash merge takes the pull request's):

- `fix:` makes a patch release, and `feat:` a minor one.
- A breaking change makes a major one: `!` after the type, and a `BREAKING CHANGE:` footer that says what a site does about it.
- `docs:`, `ci:`, `chore:`, `refactor:`, `test:` and `style:` release nothing by themselves. Dependabot's nix entry is `fix(deps)`, because a site's nixpkgs follows the library's and so a bump of the lock reaches every node; its other entries are `chore(deps)`. samba-nix and nixos-common are locked at their `release` branches, so each of their releases comes as a pull request of its own at the next weekday's run, without the seven-day cooldown. nixos-common's is also how nixpkgs, disko, Lanzaboote and agenix move here ([Testing](testing.md#the-pins-shared-with-nixos-common)).
- A `Release-As: X.Y.Z` footer sets the version outright.

The first release is `v1.0.0`, set by the `Release-As: 1.0.0` footer of the commit that added releases. The library already runs in production and has had breaking changes (`feat!:`), so a `0.x` line, where a breaking change rides in a minor, would say less than the version should.

## What a breaking change is

Anything a site has to change to keep evaluating or keep running as it did: a topology field or an app option renamed or removed, a `lib.mkCluster` argument, a secret's generator or path, a `kind`'s parameters, a hard cut like those in [Upgrading a running cluster](../operations/upgrading.md), or a check a site's merge gate re-exports. Its `BREAKING CHANGE:` footer is the site's migration note, and becomes its changelog entry.

## Following a release

A site follows the `release` branch, never a commit of `main`:

```nix
cluster.url = "github:Avunu/nixos-cluster-orchestration/release";
```

Its `flake.lock` pins the release it runs, and it moves only by pull request. The template's `flake-update.yml` updates `cluster` alone, on `flake-update/cluster`, as it does each input: weekly, and at once when the [cluster-ci Worker](../operations/previews.md) sees `release` move, since `cluster` is then an input that follows a branch. That pull request merges only once the site's merge gate passes on it, at the site's own lock, a new major included: the workflow's `merge` job merges it at the commit the gate passed, if that commit is up to date with `main` and `cluster` is not held, with or without branch protection (and by auto-merge too, where the site's `main` requires `merge-gate`). A site whose repository variable `FLAKE_UPDATE_MERGE` is `off` merges it by hand. A release the site cannot evaluate or boot stays a red pull request, with a comment on it naming the jobs that failed, and never reaches a node; the next release makes it again and runs the gate again. Once merged it is a new boot stack, so the canary takes it first: the other nodes build it and wait until a person has rebooted the canary into it (`avc boot reboot <canary>`, [Deploying](../operations/deploying.md)).

A site that wants to stay on a release holds `cluster` in `.github/flake-update-hold`, by hand (nothing writes that file automatically), or pins its tag (`/v1.2.3`); one pinned by revision is never moved. Going back is the site's own: pin an earlier release's tag and merge that, as a pull request through the gate. Tags are never moved or deleted, and a bad release is fixed by the next one.
