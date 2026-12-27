---
title: "Previews and continuous deployment"
description: "The cluster-ci GitHub App and Worker: the nodes' GitHub access, immediate deploys and pull request previews."
order: 3
---

# Previews and continuous deployment

All of a cluster's GitHub access is one GitHub App. It is how the nodes read the site's repository and its private inputs ([GitHub access](#github-access), below), and it closes the two gaps the pull loop leaves: the wait between a merge and the nodes' next tick, and having nowhere to look at a pull request before it merges. Its endpoint is a Cloudflare Worker, [`workers/cluster-ci`](../../workers/cluster-ci), because a node accepts nothing inbound. Every node runs an agent (`modules/ci-agent.nix`, on once `ci.url` is set) that asks the Worker what to do, with a token of its own, and the Worker holds each request until it has an answer.

**A merge deploys at once.** Three pushes matter, and GitHub tells the Worker of each:

1. A push to a branch one of your flake inputs follows (a project's `main`, or the library's `release`). The Worker reads your site's `flake.lock`, finds the inputs that follow that branch, and starts the site's `flake-update.yml` for those inputs alone (its `inputs`, space-separated). Updating a lock takes Nix, so the workflow does it, one input per branch (`flake-update/<input>`), each as a pull request of its own that names the upstream commits it brings, and merges that pull request itself once the [merge gate](../../templates/cluster/README.md) has passed on it: at the very commit the gate passed, only while that commit is up to date with `main`, and with no branch protection needed (the template's README, "Merging safely", has the exact rule and the `FLAKE_UPDATE_MERGE` opt-out). A red gate merges nothing: the workflow says on that pull request which jobs failed, and the input's next commit makes it again and runs the gate again.
2. The merge of that pull request, or of any other, into the branch `deploy.flakeUrl` names. The Worker answers every node's held request, and each starts `cluster-upgrade.service`: the same tick as the timer's, with every gate above.
3. Nothing else. The timer stays, so a push the Worker never heard of deploys within `deploy.pullInterval` as before.

**A pull request is told when it is in production.** Each node reports the commit of the site's repository it runs, once a tick has activated it cleanly (`/var/lib/cluster-upgrade/deployed`). When every node in `AGENT_TOKENS` reports the same new commit, the Worker comments "In production" on the pull request that made it, and on the one that made the new revision of each input whose lock moved with it, wherever the App is installed. For a project that releases through release-please, that is the release's pull request.

- **Every node** means what it says: a new boot stack is not in production until the canary has booted it and the others have followed, and a node that is down, held, or failing its switch holds the comment back until it catches up. A comment that never comes is a deploy that never finished (`avc deploy watch <node>`).
- **An app that did not take its deploy holds it back too.** A guest whose own switch failed (a migration, say) does not fail the node's, so the node does not report the commit while such an app runs on it (`AppDeployDegraded`).
- **Activated is not rebooted.** A new kernel counts as deployed while the nodes still owe the reboot that starts it.
- **Only the newest is told.** When two merges reach the nodes together, or an input moves by several pull requests at once, the last one is told and the others are not. Nor is a commit that was pushed without a pull request.
- **It names nothing of the site.** An input's repository may be public or a customer's, so the comment has that repository's own commit and no cluster, node or site repository.
- What the nodes run when the Worker first hears of it is taken as known, so the first comment is for the deploy after that. While GitHub does not answer, the Worker tries again every minute for an hour.

**A pull request gets a container.** `preview.slots` on an app declares that many more containers, `<app>-pv1` to `<app>-pvN`, of the same kind with the same parameters:

```nix
# apps/shop.nix
preview = {
  slots = 2;                       # branches previewed at once
  input = "my-odoo-project";       # the flake input its package comes from
  repo = "OWNER/my-odoo-project";  # whose pull requests get previews
};
```

An app whose JSON has a [`source`](../reference/kinds.md#an-apps-source) needs only `slots`: the rest comes from the source.

A slot is dormant like every container, and everything the host decides about one (mounts, memory limit, addresses, firewall) is fixed at evaluation and merged like the rest of the site. What a pull request supplies is what runs inside. When one opens on a branch of `repo`, and at each push to it:

1. The Worker makes the branch a tunnel and a hostname of its own, `<branch>-<app>.<PREVIEW_DOMAIN>`, and gives the preview to the node with the fewest previews. Every node can take one, since each holds a copy of the app's data.
2. The agent builds your site's flake with `input` at the pull request's commit, for one free slot's container.
3. The first time, it gives the slot a copy of production: a ZFS clone of the node's copy of the app's dataset, at its newest snapshot (the app's own of the last minute, or a replica's), so the database comes up as after a power cut, and a `juicefs clone` of the app's files. Neither copies a block until one side writes, so the size of the database does not matter.
4. It starts the container on that closure. The kind's own units migrate the copy before the app starts, exactly as a deploy migrates production. A later push keeps the copy and migrates it again.
5. It asks the hostname for the kind's health path, and the Worker writes the result as one comment on the pull request, edited in place, and as the commit status `preview/<app>`, which a branch ruleset can require.

One preview per app and branch, whatever the number of pull requests on the branch. It goes when the last of them closes or the branch is deleted: container stopped, clone destroyed, files removed, then tunnel and DNS record deleted. `/preview reset` in a comment on the pull request, from someone with write access, starts again from a fresh copy. With every slot taken, a new branch waits and says so.

**What a preview is trusted with.** A copy of the app's data and the app's own secrets, running code that has not been reviewed. So:

- **Forks get nothing.** Only a pull request from a branch of the repository itself is previewed, which takes write access to push. That is in the Worker's code, not its configuration.
- **A copy does not act as production.** An `odoo` slot runs Odoo's `neutralize` on its copy before anything else, which turns off its mail servers, scheduled actions and payment providers, and does not start if that fails (Odoo 16 and later). A `frappe` slot sets `mute_emails` and `pause_scheduler`, and is not given the app's `cloud-storage` settings: the bucket is production's, so a preview's attachments are missing rather than writable.
- **The preview's own sign-in is all that guards it.** It is production's data at a hostname anyone can ask for. Put the preview zone behind Cloudflare Access.
- **Use a zone that serves nothing else** for `PREVIEW_DOMAIN`: unreviewed code at a subdomain of a production zone can set cookies for it.
- **A slot is not backed up**, is no Nomad job, and stays on the node that seeded it, where its clone is. Its logs are with every app's, under its slot's name. A build's last lines and the names of failed units go to the pull request; a guest's log never does, since it is a copy of production speaking.

Setting it up, once per site:

1. Create **one** GitHub App, under the account that owns the site's repository, from [`workers/cluster-ci/app-manifest.json`](../../workers/cluster-ci/app-manifest.json): repository permissions contents read, metadata read, pull requests write, commit statuses write, actions write; events pull request, push, delete, issue comment. Make it **public** ("Any account" may install it): GitHub lets a private App be installed on its owner's account only, and an app whose project belongs to another organization is onboarded by that organization installing this App. Being public gives nobody anything: see [GitHub access](#github-access). Generate a private key and note the App ID.
2. Set `ci.url` in `topology.nix` to where the Worker will answer, and run `avc secrets provision`: it asks for the App ID and the private key (paste the `.pem`), generates the webhook secret and each node's `ci/token`, and ships them. The key is then in the repository, encrypted to the operators, and on no node. A key with anything but base64 between its BEGIN and END lines is refused, naming the line and the character, because the Worker cannot read it: a terminal can type a control character into a paste (Ctrl-S has). `avc secrets set github-app/private-key` stores it from the file instead.
3. Fill in `wrangler.toml` (`PREVIEW_DOMAIN`, `CF_ACCOUNT_ID`, `CF_ZONE_ID`, `GITHUB_APP_ID`, and `SITE_FLAKE`, the same value as `deploy.flakeUrl`), then:
   ```sh
   cd workers/cluster-ci
   wrangler deploy
   avc ci app private-key    | wrangler secret put GITHUB_APP_PRIVATE_KEY   # one YubiKey touch
   avc ci app webhook-secret | wrangler secret put GITHUB_WEBHOOK_SECRET    # one touch
   avc ci tokens             | wrangler secret put AGENT_TOKENS             # one touch per node
   avc ci reader worker      | wrangler secret put READER_TOKENS            # one touch; with ci.reader
   wrangler secret put CF_API_TOKEN          # Cloudflare Tunnel: Edit, and DNS: Edit on the preview zone
   ```
   A secret put after the first deploy needs `wrangler deploy` again: the Worker's one Durable Object reads its secrets when it starts, and the nodes' agents keep it from ever idling out, so until a deploy restarts it, it goes on using the old value.
   In the App's settings, point its webhook at the Worker's `/webhook/github` and paste the webhook secret (`avc ci app webhook-secret`).
   The site's CI runners read its private repositories the same way (below): set `ci.reader = true` beside `ci.url`, run `avc secrets provision`, and give the site's GitHub repository the reader token and the Worker's address.
   ```sh
   avc ci reader secret | gh secret set CLUSTER_CI_TOKEN --repo OWNER/site   # one touch
   gh variable set CLUSTER_CI_URL --repo OWNER/site --body <ci.url>
   ```
4. Install the App on the site's repository and on each private repository the site uses, then `avc ci installations`: it lists who has installed the App and, for every repository the site uses, whether an installation covers it (one touch: it signs in as the App with the private key, on your machine, and only reads).
5. Add `preview` to an app and ship it. The slots exist once the nodes have deployed.

The agent exports `cluster_ci_last_sync_timestamp_seconds` and `cluster_ci_previews` by `state`; no alert rule reads those yet. The token refresh exports `cluster_github_token_last_success_timestamp_seconds`, `cluster_github_token_expiry_timestamp_seconds`, `cluster_github_token_repositories` and `cluster_github_token_uncovered_repositories`, and `GitHubTokenStale` reads the first.

## GitHub access

No node holds a GitHub credential that lasts, and no personal access token exists anywhere. The App's private key is in two places: the Worker, and the site's repository, encrypted to the operators (`github-app`). A node asks the Worker, with its own `ci/token`, and is handed installation tokens that GitHub itself has narrowed:

- **read-only:** contents and metadata, whatever else the App is permitted;
- **the site's repositories only:** one token per owner, naming each repository;
- **one hour:** the Worker hands out nothing with under half an hour left, and a node asks every ten minutes and before each pull.

**Which repositories is never the node's to say.** The Worker reads it from the site's repository, at the branch the nodes deploy (`SITE_FLAKE`): that repository itself, every github.com input in its `flake.lock`, and `github-repos.json` at its root, for what no lock names (a WordPress site's content repository, an app's `preview.repo`, and whatever a site adds to `cluster.github.repositories`, such as a project's private submodules). That file is not written by hand: `avc ci repos` writes it from the flake, and the template's merge gate fails when the committed file differs (`checks.github-repos`), so the list changes by a merge, like the lock. A repository of the set that no installation covers is named in the Worker's answer and in the node's log (`journalctl -u cluster-github-token`): a public one needs no token, a private one is waiting for its owner to install the App.

On the node, `cluster-github-token.service` (`modules/github-access.nix`) writes two files under `/run/cluster-github`, root's alone, each replaced whole: a `nix.conf` fragment with `access-tokens` per repository, which Nix's `github:` fetcher reads, and the tokens for git's credential helper, which answers `git+https://` inputs and `builtins.fetchGit` with the token of the repository git names, or with nothing. A refresh that fails keeps every token that is still good.

**The site's CI runners ask the same way.** A runner is no node: it asks with a reader's bearer token (the Worker's `READER_TOKENS`, `avc ci reader`; the site repository's `CLUSTER_CI_TOKEN`), which is answered at `/agent/token` and nowhere else, so it reports nothing and is given no preview. Each job of the template's merge gate and flake update that evaluates the flake runs `.github/cluster-github-access.sh` first, which writes the same `access-tokens` and credential helper for the rest of the job. The gate names the branch it runs for, and is handed `main`'s set together with what that branch's `flake.lock` and `github-repos.json` add, so that a pull request adding a private input is built before it merges. The branch is one of the site repository's own, looked up by name (`/branches/<name>`), never a commit, which GitHub also serves from a fork; writing one already takes write access to the site's repository. And a branch reaches no new owner: a repository of an owner `main` does not already read is refused, and becomes readable once a merge puts it on `main`. A pull request from a fork is given no secret by GitHub, and reads public repositories only. No personal access token is needed, nor the App's key in a repository secret.

**The Worker is therefore required** for the pull loop of a site with private repositories. `GitHubTokenStale` fires after 25 minutes without an answer, while the tokens a node holds are still good. A site with only public repositories and no `ci.url` runs with no tokens at all. A site with private repositories and no `ci.url` evaluates (whether a repository is private cannot be known at evaluation) and fails at the fetch, in `cluster-upgrade`'s log, with GitHub's "not found".

**The App is public, and that gives nobody anything.** Anyone can install it on their own repositories; what that does is nothing. The Worker's site is its own configuration, not what installs the App and not what a node reports; a webhook about a repository outside the site's set makes no preview, starts no workflow and moves no deploy; and no token is ever made for a repository outside the set, since GitHub is asked for each by name.

| Who is compromised | What they reach at GitHub |
| --- | --- |
| A node | Read access to the repositories the site uses, for at most an hour after its `ci/token` is taken out of `AGENT_TOKENS`. That is what the node could already read: the site's repository holds every secret as ciphertext, and the node's own as files it can decrypt. No write, no other repository of the same owner, and nothing that renews without the Worker. |
| The site's CI reader token (`CLUSTER_CI_TOKEN`: a workflow of the site's repository, or anyone who can read its secrets) | Read access to the repositories the site uses, and to those of the same owners that a branch of the site's repository names, which takes write access to that repository to make. For at most an hour after the token is taken out of `READER_TOKENS` (`avc secrets rotate ci-reader`, then both `avc ci reader` lines again). Nothing else at the Worker: no report, no preview, no deploy. |
| The Worker (its secrets, or the Cloudflare account) | The App itself: on every repository of every installation, read contents, write pull requests and commit statuses, start workflows (`actions: write`). Not push: the App holds no `contents: write`, so nothing merges that the merge gate did not pass, though a workflow it starts runs with that repository's own secrets. Also the preview tunnels, and each node's `ci/token`. Replace the App's private key at GitHub, then `avc secrets rotate github-app` and the `wrangler secret put` lines again. |
| An operator's YubiKey | Everything in the repository, the App's key included. See [A node left your control](../nodes/recovery.md#a-node-left-your-control) for the rest. |

## Onboarding an app from another organization

A customer's project stays in the customer's organization. What the cluster needs is to read it, and to comment on its pull requests if it gets previews:

1. **The customer installs the App** on that repository: its public page, `https://github.com/apps/<app>/installations/new`, "Only select repositories". Nothing happens yet: the site does not name the repository, so the Worker gives it nothing.
2. **Add it to the site:** the app in `apps/`, with the project as its `source` (`avc app inputs` makes it a flake input) (with `preview.repo` if it gets previews), then `avc ci repos`, which rewrites `github-repos.json` when the app fetches something the lock does not name. `avc ci installations` should show the repository as covered.
3. **Ship it** (`avc deploy ship`). Your own workstation and the merge gate's runner need their own read access to the customer's repository to lock and build it; the nodes do not use yours.
4. **After the merge** the Worker reads the new lock and file from the deploy branch, and its next answer to each node includes a token for the customer's organization that names that repository and no other. From then on a push to the branch the input follows starts the lock update, and a pull request gets its preview.

If the customer removes the installation, the nodes' tokens for it are not renewed, the next pull that has to fetch the repository fails, and the running system stays as it is.

**What is proven.** `checks.cluster-ci` runs the Worker's decisions (which webhook makes, moves, resets or removes a preview, what a node's report does to the pull request, which push deploys and which updates a lock, and which pull requests are told they are in production, and when) with GitHub and Cloudflare stood in for. It also runs what a node is handed for GitHub: that only a node's bearer token is answered, that GitHub is asked for read-only tokens naming the site's repositories, where that set comes from, what a stranger's installation causes (nothing), and when a token is replaced. `checks.github-access` runs the node's refresh against a stand-in Worker (files whole and root's alone, a failed refresh keeping what is still good) and asks git itself what the credential helper answers for each repository. `checks.ci-agent` runs the agent as a process against a stand-in Worker and stand-in `nix`, `zfs`, `juicefs` and `systemd`, and holds it to what it asks of them and in which order. A slot's container and its host evaluate on the fixture cluster. Nothing here has met GitHub, Cloudflare or a node: no installation token has been narrowed by the real API, no Nix on a node has fetched with one, no slot has been started, no clone taken, no copy migrated. The first preview on a real site is that test.
