// What reached production, and which pull requests to say it on.
//
// A node reports the commit of the site's repository it runs (modules/ci-agent.py). Once
// every node reports the same one, that commit is in production, and so is each input of
// its flake.lock at the revision locked there. The pull request that made the site's
// commit is told, and so is the one that made each input's new revision: for a project
// that releases through release-please, that is the release's pull request.
//
// Only the newest is told. A commit that no moment saw on every node, and the pull
// requests between an input's old revision and its new one, went out with it unmentioned.

import { githubRepo } from "./access.ts";
import type { FlakeLock } from "./access.ts";

// A commit of a repository, whose pull request is to be told.
export interface Landed {
  repo: string;
  sha: string;
}
// What is kept of it, in the pipeline's state.
export interface Production {
  // The site's commit every node was last seen on.
  rev: string;
  // Its root inputs at GitHub: name -> what is locked.
  pins: Record<string, Landed>;
  // Not told yet, since when each is owed.
  owed: (Landed & { since: number })[];
}

// GET /repos/{owner}/{repo}/commits/{sha}/pulls
export interface CommitPull {
  number: number;
  merged_at: string | null;
  merge_commit_sha: string | null;
}

// Between two tries at GitHub, and when a pull request is given up on.
export const RETRY_MS = 60 * 1000;
export const GIVE_UP_MS = 60 * 60 * 1000;

export const isCommit = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{40}$/.test(v);

// The commit every one of `nodes` runs, or null while they differ or one has not said.
export function everywhere(nodes: string[], agents: Record<string, { deployed?: string | null }>): string | null {
  const first = agents[nodes[0] ?? ""]?.deployed;
  return first && nodes.every((n) => agents[n]?.deployed === first) ? first : null;
}

export function rootPins(lock: FlakeLock): Record<string, Landed> {
  const out: Record<string, Landed> = {};
  for (const [name, ref] of Object.entries(lock.nodes?.[lock.root]?.inputs ?? {})) {
    if (typeof ref !== "string") continue;
    const locked = lock.nodes![ref]?.locked;
    const repo = githubRepo(locked);
    if (repo && isCommit(locked?.rev)) out[name] = { repo, sha: locked.rev };
  }
  return out;
}

// What `after` locks that `before` did not, each commit once.
export function moved(before: Record<string, Landed>, after: Record<string, Landed>): Landed[] {
  const out = new Map<string, Landed>();
  for (const [name, pin] of Object.entries(after)) {
    if (before[name]?.sha !== pin.sha) out.set(`${pin.repo.toLowerCase()}@${pin.sha}`, pin);
  }
  return [...out.values()];
}

// The pull request a commit came from: the one whose merge made it, or else a merged one
// that contains it. An open one that has the commit on its branch did not put it there.
export function merged(pulls: CommitPull[], sha: string): number | null {
  const done = pulls.filter((p) => p.merged_at);
  return (done.find((p) => p.merge_commit_sha === sha) ?? done[0])?.number ?? null;
}

// Read by whoever reads that repository, which may be public or a customer's: it names
// neither the site, nor its nodes, nor its repository.
export function renderProduction(sha: string): string {
  return [
    "<!-- cluster-ci:production -->",
    "### In production",
    "",
    `Every node of the cluster now runs \`${sha.slice(0, 7)}\`.`,
  ].join("\n");
}
