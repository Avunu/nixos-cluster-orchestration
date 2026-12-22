// What a node may read at GitHub, and the tokens that let it.
//
// The App's key is here and on no node. A node asks, with its own bearer token, and is
// handed installation tokens GitHub itself has narrowed: contents and metadata, read,
// on named repositories, for an hour. Which repositories is never the node's to say.
// It is read from the site's repository, at the branch the nodes deploy:
//
//   the site's repository itself
//   flake.lock           every node of it that is a github.com repository
//   github-repos.json    what the site fetches outside the lock (a preview's
//                        repository, a private submodule). The
//                        library renders it from the site's configuration and the
//                        site's merge gate fails when the committed file differs
//                        (lib/github-repos.nix), so it changes only by a merge.
//
// The App is public, so anyone can install it anywhere. An installation is only ever
// looked at for a repository in that set, and a token is only ever minted for the
// repositories of the set an installation covers. The same set says which
// repositories' webhooks mean anything (src/core.ts).
//
// Kept in the Durable Object's storage, under its own key: the set (re-read when the
// site's branch moves, and every few minutes regardless), which installation covers
// which repository, and one token per owner, replaced when it has under half an hour
// left or when the repositories it should name change.
//
// ── a branch of the site's repository ────────────────────────────────────────
// The site's merge gate builds a pull request before it is merged, and a pull request
// may add an input the deployed branch does not have yet. Its runner is no node, and
// asks with a reader's bearer token (READER_TOKENS, src/http.ts), naming a branch of
// the site's repository. It is handed the deployed branch's set together with that
// branch's, read the same way at the branch's head. Still never the asker's to say:
// a branch is in the site's repository, so writing one already takes write access to
// it, and only the repository's branches are taken (`/branches/<name>`), never a
// commit, which GitHub also serves from a fork. And a branch reaches no owner the
// deployed set does not already read: a repository of another owner is `refused`, and
// becomes readable once a merge puts it on the deployed branch.

import type { Site } from "./core.ts";
import type { Installation, RepositoryAnswer, ScopedToken } from "./github.ts";
import type { Storage, Thrown } from "./types.ts";

// A flake reference as flake.lock writes it (a node's `locked` or `original`), as far
// as it is read.
export interface FlakeRef {
  type?: string;
  host?: string;
  owner?: string;
  repo?: string;
  url?: string;
  ref?: string;
  rev?: string;
  [other: string]: unknown;
}
export interface FlakeLockNode {
  inputs?: Record<string, string | string[]>;
  locked?: FlakeRef;
  original?: FlakeRef;
}
export interface FlakeLock {
  root: string;
  nodes?: Record<string, FlakeLockNode>;
}

// What is asked of GitHub here (src/github.ts, GitHub), which the tests stand in for.
export interface AccessGitHub {
  api(repo: string, method: string, path: string): Promise<unknown>;
  readFile(repo: string, path: string, ref?: string): Promise<string>;
  installations(): Promise<Installation[]>;
  repoInstallation(repo: string): Promise<number | null>;
  scopedToken(installation: number, repositories: string[], permissions: Record<string, string>): Promise<ScopedToken>;
}

// What is kept in the Durable Object's storage, under "access".
export interface Allow {
  at: number;
  ref: string;
  repos: string[];
  stale?: boolean;
}
export interface Cover {
  at: number;
  by: Record<string, number>;
  stale?: boolean;
}
export interface HeldToken {
  names: string;
  token: string;
  expiresAt: number;
}
export interface AccessState {
  allow: Allow | null;
  cover: Cover | null;
  tokens: Record<string, HeldToken>;
  // A reader's tokens for a set the deployed branch's is not (a branch's), by owner,
  // installation and names: apart, so that one never replaces what the nodes hold.
  branchTokens?: Record<string, HeldToken>;
}

// What POST /agent/token answers. `refused`: what the asked-for branch names, of an
// owner the deployed branch does not read (above); there for a reader's answer only.
export interface NodeToken {
  owner: string;
  token: string;
  expires_at: string;
  repositories: string[];
}
export interface TokensAnswer {
  site: string;
  ref: string;
  tokens: NodeToken[];
  uncovered: string[];
  errors: { owner: string; error: string }[];
  refused?: string[];
}

// What is refused for what the asker said, not for GitHub or the Worker failing: a
// branch name that is no branch of the site's repository, or a branch whose lock
// cannot be read. Answered as a value (`TokensRefused`), since an error thrown across
// the Durable Object's stub keeps its message and loses the rest; http.ts answers it
// with its own status, not 502.
export interface TokensRefused {
  refused: { status: number; error: string };
}
export class Refused extends Error {
  declare status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export interface AccessOptions {
  storage: Storage;
  github: AccessGitHub;
  site: Site | null;
  now?: () => number;
  log?: (message: string) => void;
}

class NotAList extends Error {}

const NAME = /^[A-Za-z0-9_.-]+$/;
// A branch as it may be asked for: what git allows, less what a URL or a log would
// make something else of. Checked again by GitHub, which knows the repository's
// branches.
const BRANCH = /^(?!-)(?!.*\.\.)(?!.*\/\/)(?!.*\.lock$)[A-Za-z0-9_.\/-]{1,200}(?<![./])$/;
const lc = (s: string) => s.toLowerCase();

// What nodes are given. GitHub refuses a permission the App does not have, and these
// two it has.
export const PERMISSIONS = { contents: "read", metadata: "read" };

// A token handed out has at least this long left: a node refreshes every ten minutes,
// so it always holds one good for a build.
export const MIN_LEFT_MS = 30 * 60 * 1000;
// A token that could not be replaced is still handed out down to this.
export const FLOOR_LEFT_MS = 15 * 60 * 1000;
// How long the site's set, and what the installations cover, are believed without a
// webhook saying they changed. A push the Worker never heard of is the reason.
export const ALLOW_TTL_MS = 5 * 60 * 1000;
export const COVER_TTL_MS = 10 * 60 * 1000;

function named(owner?: unknown, repo?: unknown): string | null {
  if (typeof owner !== "string" || typeof repo !== "string") return null;
  repo = repo.replace(/\.git$/, "");
  // A string by the line above: TypeScript does not narrow an `unknown` it sees assigned.
  return NAME.test(owner) && NAME.test(repo as string) && repo !== "." && repo !== ".." ? `${owner}/${repo}` : null;
}

// The github.com repository a flake reference (a lock node's `locked` or `original`)
// names, or null. `github:`, git over https or ssh, and GitHub's own tarballs.
export function githubRepo(ref: FlakeRef | null | undefined): string | null {
  if (!ref || typeof ref !== "object") return null;
  if (ref.type === "github") return (ref.host ?? "github.com") === "github.com" ? named(ref.owner, ref.repo) : null;
  if (ref.type !== "git" && ref.type !== "tarball") return null;
  const m =
    /^(?:git\+)?(?:https|ssh|git):\/\/(?:[^@/]+@)?(?:github\.com|api\.github\.com\/repos)\/([^/?#]+)\/([^/?#]+)/.exec(ref.url ?? "") ??
    /^(?:[^@/]+@)?github\.com:([^/?#]+)\/([^/?#]+)/.exec(ref.url ?? "");
  return m ? named(m[1], m[2]) : null;
}

// Every repository the site uses: sorted, each once, spelled as first written. GitHub
// does not tell `Acme/Shop` from `acme/shop`; Nix does, so the spelling is kept.
export function siteRepos(site: string, lock: Pick<FlakeLock, "nodes"> | null | undefined, extra: unknown[] = []): string[] {
  const out = new Map<string, string>();
  const add = (name: string | null) => {
    if (name && !out.has(lc(name))) out.set(lc(name), name);
  };
  // A tuple for the spread: anything past the second part is not looked at.
  add(named(...(site.split("/") as [string?, string?])));
  for (const node of Object.values(lock?.nodes ?? {})) {
    add(githubRepo(node.locked));
    add(githubRepo(node.original));
  }
  for (const name of extra) {
    if (typeof name !== "string" || name.split("/").length !== 2) continue;
    add(named(...(name.split("/") as [string?, string?])));
  }
  return [...out.values()].sort((a, b) => (lc(a) < lc(b) ? -1 : 1));
}

export class Access {
  declare storage: Storage;
  declare github: AccessGitHub;
  declare site: Site | null;
  declare now: () => number;
  declare log: (message: string) => void;
  declare state: AccessState | null;
  declare tail: Promise<unknown>;

  // `site` is { repo, ref } (src/core.ts, parseFlakeUrl) or null: the Worker's own
  // configuration, SITE_FLAKE, and never what a node reported.
  constructor({ storage, github, site, now = Date.now, log = console.error }: AccessOptions) {
    Object.assign(this, { storage, github, site, now, log });
    this.state = null;
    this.tail = Promise.resolve();
  }

  // One at a time, apart from the pipeline's own lock: minting waits on GitHub, and a
  // webhook must not wait on that.
  locked<T>(fn: (s: AccessState) => T | Promise<T>): Promise<T> {
    const run = this.tail.then(async () => {
      this.state ??= (await this.storage.get<AccessState>("access")) ?? { allow: null, cover: null, tokens: {} };
      try {
        return await fn(this.state);
      } finally {
        await this.storage.put("access", this.state);
      }
    });
    this.tail = run.catch(() => {});
    return run;
  }

  // The site's branch moved (`allow`), or an installation changed (`cover`): read again
  // at the next question.
  invalidate(what: "allow" | "cover"): Promise<void> {
    return this.locked((s) => {
      if (s[what]) s[what].stale = true;
    });
  }

  async readAllow(s: AccessState): Promise<Allow> {
    if (!this.site) throw new Error("SITE_FLAKE is not set: the Worker does not know which repository is the site's");
    if (s.allow && !s.allow.stale && this.now() - s.allow.at < ALLOW_TTL_MS) return s.allow;
    try {
      const { repo } = this.site;
      const ref = this.site.ref ?? ((await this.github.api(repo, "GET", "")) as RepositoryAnswer).default_branch;
      const repos = await this.readSet(ref);
      if (!s.allow || repos.join(" ") !== s.allow.repos.join(" ")) s.cover = null;
      s.allow = { at: this.now(), ref, repos };
    } catch (e) {
      // GitHub being away must not take a set that was read and merged with it. A set
      // never read is no set.
      if (!s.allow) throw new Error(`the site's repositories could not be read: ${(e as Thrown).message}`);
      this.log(`cluster-ci: the site's repositories could not be read again: ${(e as Thrown).message}`);
    }
    return s.allow;
  }

  // The set as the site's repository has it at `ref`: a branch, or a commit.
  async readSet(ref: string): Promise<string[]> {
    const { repo } = this.site!;
    const lock = JSON.parse(await this.github.readFile(repo, "flake.lock", ref)) as FlakeLock;
    let extra: unknown[] = [];
    try {
      // A list is what the next line holds it to.
      extra = JSON.parse(await this.github.readFile(repo, "github-repos.json", ref)) as unknown[];
      if (!Array.isArray(extra)) throw new NotAList("github-repos.json is not a list");
    } catch (e) {
      // A site that fetches nothing outside its lock has no such file.
      if ((e as Thrown).status !== 404) throw e;
    }
    return siteRepos(repo, lock, extra);
  }

  // What a branch of the site's repository adds to the deployed set: its own set, read
  // at the commit the branch is at now, less what the deployed set has, and split by
  // whether the deployed set already reads that owner. Nothing is kept: a branch moves.
  async readBranch(branch: string, allow: Allow): Promise<{ added: string[]; refused: string[] }> {
    if (!BRANCH.test(branch)) throw new Refused(400, `not a branch name: ${JSON.stringify(branch.slice(0, 200))}`);
    let sha: string;
    try {
      sha = ((await this.github.api(this.site!.repo, "GET", `/branches/${encodeURIComponent(branch)}`)) as { commit: { sha: string } }).commit.sha;
    } catch (e) {
      if ((e as Thrown).status === 404) throw new Refused(404, `${this.site!.repo} has no branch ${branch}`);
      throw e;
    }
    let repos: string[];
    try {
      repos = await this.readSet(sha);
    } catch (e) {
      // GitHub away is GitHub's; a branch with no lock, or a broken one, is the branch's.
      if ((e as Thrown).status === 404 || e instanceof SyntaxError || e instanceof NotAList) {
        throw new Refused(422, `${branch}: the site's repositories could not be read: ${(e as Thrown).message}`);
      }
      throw e;
    }
    const known = new Set(allow.repos.map(lc));
    const owners = new Set(allow.repos.map((r) => lc(r.split("/")[0]!)));
    const fresh = repos.filter((r) => !known.has(lc(r)));
    return {
      added: fresh.filter((r) => owners.has(lc(r.split("/")[0]!))),
      refused: fresh.filter((r) => !owners.has(lc(r.split("/")[0]!))),
    };
  }

  // Whether `repo` is one the site uses. What a webhook about any other repository
  // causes is nothing.
  allows(repo: string | null | undefined): Promise<boolean> {
    return this.locked(async (s) => (await this.readAllow(s)).repos.some((r) => lc(r) === lc(repo ?? "")));
  }

  // Whether `repo` is one the site uses and the App is installed on.
  covers(repo: string): Promise<boolean> {
    return this.locked(async (s) => {
      const allow = await this.readAllow(s);
      return allow.repos.some((r) => lc(r) === lc(repo)) && Boolean((await this.readCover(s, allow))[lc(repo)]);
    });
  }

  // repository (lower case) -> the id of the installation that covers it. Only owners
  // with an installation are asked about, so a lock full of public repositories costs
  // one request.
  async readCover(s: AccessState, allow: Allow): Promise<Record<string, number>> {
    if (s.cover && !s.cover.stale && this.now() - s.cover.at < COVER_TTL_MS) return s.cover.by;
    try {
      const owners = new Set((await this.github.installations()).map((i) => lc(i.account?.login ?? "")));
      const by: Record<string, number> = {};
      await Promise.all(
        allow.repos
          .filter((r) => owners.has(lc(r.split("/")[0]!)))
          .map(async (r) => {
            const id = await this.github.repoInstallation(r);
            if (id) by[lc(r)] = id;
          }),
      );
      s.cover = { at: this.now(), by };
    } catch (e) {
      if (!s.cover) throw new Error(`the App's installations could not be read: ${(e as Thrown).message}`);
      this.log(`cluster-ci: the App's installations could not be read again: ${(e as Thrown).message}`);
    }
    return s.cover.by;
  }

  // What a node is handed. One token per owner; a repository of the set that no
  // installation covers is named, since a public one needs no token and a private one
  // is waiting for its owner to install the App.
  //
  // `branch`, for a reader only (src/http.ts): the deployed set and what that branch
  // of the site's repository adds to it (above).
  tokens(branch?: string): Promise<TokensAnswer> {
    return this.locked(async (s) => {
      const allow = await this.readAllow(s);
      const by = { ...(await this.readCover(s, allow)) };
      let repos = allow.repos;
      let refused: string[] | undefined;
      if (branch !== undefined && branch !== allow.ref) {
        const got = await this.readBranch(branch, allow);
        refused = got.refused;
        if (got.added.length) {
          repos = [...allow.repos, ...got.added].sort((a, b) => (lc(a) < lc(b) ? -1 : 1));
          // Not kept in `cover`: that is the deployed set's, and a branch's lasts a run.
          const installed = new Set((await this.github.installations()).map((i) => lc(i.account?.login ?? "")));
          await Promise.all(
            got.added
              .filter((r) => installed.has(lc(r.split("/")[0]!)))
              .map(async (r) => {
                const id = await this.github.repoInstallation(r);
                if (id) by[lc(r)] = id;
              }),
          );
        }
      }
      const owners = new Map<string, { owner: string; installation: number; repositories: string[] }>();
      for (const r of repos) {
        const id = by[lc(r)];
        if (!id) continue;
        const key = `${lc(r.split("/")[0]!)}#${id}`;
        if (!owners.has(key)) owners.set(key, { owner: r.split("/")[0]!, installation: id, repositories: [] });
        owners.get(key)!.repositories.push(r);
      }
      // readAllow has answered, so there is a site.
      const out: TokensAnswer = {
        site: this.site!.repo,
        ref: branch ?? allow.ref,
        tokens: [],
        uncovered: repos.filter((r) => !by[lc(r)]),
        errors: [],
        ...(refused ? { refused } : {}),
      };
      // The deployed set's tokens are the nodes': one per owner, and one not asked for
      // again is dropped. A branch's are the nodes' for an owner the branch adds
      // nothing to, and otherwise held apart, by their names too, so that one never
      // replaces what the nodes hold; those are dropped only once spent.
      const own = repos === allow.repos;
      const nodes = new Map<string, string[]>();
      if (!own) {
        for (const r of allow.repos) {
          const id = by[lc(r)];
          if (!id) continue;
          const key = `${lc(r.split("/")[0]!)}#${id}`;
          nodes.set(key, [...(nodes.get(key) ?? []), r]);
        }
      }
      const kept: Record<string, HeldToken> = {};
      const apart: Record<string, HeldToken> = {};
      for (const [k, t] of Object.entries(s.branchTokens ?? {})) if (t.expiresAt - this.now() >= FLOOR_LEFT_MS) apart[k] = t;
      for (const [key, want] of owners) {
        const names = want.repositories.join(" ");
        const shared = own || nodes.get(key)?.join(" ") === names;
        const store = shared ? s.tokens : apart;
        const slot = shared ? key : `${key} ${names}`;
        let held = store[slot]?.names === names ? store[slot] : null;
        if (!held || held.expiresAt - this.now() < MIN_LEFT_MS) {
          try {
            const made = await this.github.scopedToken(
              want.installation,
              want.repositories.map((r) => r.split("/")[1]!),
              PERMISSIONS,
            );
            held = { names, token: made.token, expiresAt: made.expiresAt };
          } catch (e) {
            this.log(`cluster-ci: a token for ${want.owner}: ${(e as Thrown).message}`);
            out.errors.push({ owner: want.owner, error: (e as Thrown).message });
            if (held && held.expiresAt - this.now() < FLOOR_LEFT_MS) held = null;
          }
        }
        if (!held) continue;
        if (own) kept[slot] = held;
        else store[slot] = held;
        out.tokens.push({
          owner: want.owner,
          token: held.token,
          expires_at: new Date(held.expiresAt).toISOString(),
          repositories: want.repositories,
        });
      }
      if (own) s.tokens = kept;
      s.branchTokens = apart;
      return out;
    });
  }
}
