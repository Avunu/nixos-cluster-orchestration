// What a node may read at GitHub (src/access.ts), and what a stranger's installation of
// the public App causes: nothing.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { FLOOR_LEFT_MS, MIN_LEFT_MS, PERMISSIONS, githubRepo, siteRepos } from "../src/access.ts";
import type { FlakeLock, TokensAnswer } from "../src/access.ts";
import { GitHub } from "../src/github.ts";
import { handle } from "../src/http.ts";
import { SITE, harness } from "./harness.ts";
import type { Harness } from "./harness.ts";

const MIN = 60 * 1000;
const ENV = { AGENT_TOKENS: JSON.stringify({ "tok-1": "node1" }), GITHUB_WEBHOOK_SECRET: "hook" };

const ask = (h: Harness, { token = "tok-1", body = {} }: { token?: string | null; body?: unknown } = {}) =>
  handle(
    new Request("https://ci.example.com/agent/token", {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: JSON.stringify(body),
    }),
    ENV,
    h.pipeline,
  );

test("only a node's own bearer token is answered, and nothing it says is read", async () => {
  const h = harness();
  assert.equal((await ask(h, { token: null })).status, 401);
  assert.equal((await ask(h, { token: "tok-2" })).status, 401);
  assert.deepEqual(h.calls, []);
  const res = await ask(h, { body: { repositories: ["mallory/secret"], site: "mallory/cluster", permissions: { contents: "write" } } });
  assert.equal(res.status, 200);
  const got = (await res.json()) as TokensAnswer;
  assert.equal(got.site, SITE);
  assert.deepEqual(
    got.tokens.map((t) => t.repositories),
    [["acme/cluster", "acme/other", "acme/shop"]],
  );
  assert.doesNotMatch(JSON.stringify(h.calls), /mallory/);
});

test("the token is narrowed by GitHub: read-only, and the site's repositories of that owner", async () => {
  const h = harness({ installs: { acme: 1, customer: 2 }, extra: ["customer/content"] });
  const got = await h.pipeline.tokens();
  // Names without the owner, as GitHub takes them, and the two permissions and no more.
  assert.deepEqual(h.of("mint"), [
    ["mint", 1, ["cluster", "other", "shop"], { contents: "read", metadata: "read" }],
    ["mint", 2, ["content"], { contents: "read", metadata: "read" }],
  ]);
  assert.deepEqual(PERMISSIONS, { contents: "read", metadata: "read" });
  assert.deepEqual(got, {
    site: SITE,
    ref: "main",
    tokens: [
      {
        owner: "acme",
        token: "ghs_1_1",
        expires_at: new Date(h.clock.t + 60 * MIN).toISOString(),
        repositories: ["acme/cluster", "acme/other", "acme/shop"],
      },
      { owner: "customer", token: "ghs_2_2", expires_at: new Date(h.clock.t + 60 * MIN).toISOString(), repositories: ["customer/content"] },
    ],
    uncovered: [],
    errors: [],
  });
  // Read from the site's repository, at the branch the nodes deploy.
  assert.deepEqual(h.of("read"), [
    ["read", SITE, "flake.lock", "main"],
    ["read", SITE, "github-repos.json", "main"],
  ]);
});

test("the set is the site, its lock's github.com repositories and its github-repos.json", () => {
  const f = JSON.parse(readFileSync(new URL("./site-repos.json", import.meta.url))) as {
    site: string;
    lock: FlakeLock;
    extra: string[];
    expect: string[];
  };
  assert.deepEqual(siteRepos(f.site, f.lock, f.extra), f.expect);
  assert.deepEqual(siteRepos("acme/cluster", {}, undefined), ["acme/cluster"]);
  assert.equal(githubRepo({ type: "github", owner: "a", repo: "b" }), "a/b");
  assert.equal(githubRepo({ type: "git", url: "https://github.com/a/b.git?ref=x" }), "a/b");
  assert.equal(githubRepo({ type: "git", url: "https://evil.example.net/github.com/a/b" }), null);
  assert.equal(githubRepo({ type: "indirect", id: "nixpkgs" }), null);
  assert.equal(githubRepo(undefined), null);
});

test("a repository no installation covers is named, not dropped, and gets no token", async () => {
  const lock = {
    root: "root",
    nodes: {
      shop: { locked: { type: "github", owner: "acme", repo: "shop" } },
      other: { locked: { type: "github", owner: "acme", repo: "other" } },
      app: { locked: { type: "github", owner: "customer", repo: "app" } },
      nixpkgs: { locked: { type: "github", owner: "NixOS", repo: "nixpkgs" } },
    },
  };
  // acme chose repositories, and `other` is not one of them; customer has not installed.
  const h = harness({ lock, uncoveredRepos: ["acme/other"] });
  const got = await h.pipeline.tokens();
  assert.deepEqual(got.uncovered, ["acme/other", "customer/app", "NixOS/nixpkgs"]);
  assert.deepEqual(got.tokens.map((t) => [t.owner, t.repositories]), [["acme", ["acme/cluster", "acme/shop"]]]);
  assert.deepEqual(h.of("mint"), [["mint", 1, ["cluster", "shop"], PERMISSIONS]]);
  // Only an owner with an installation is asked about.
  assert.deepEqual(h.of("covers").map((c) => c[1]).sort(), ["acme/cluster", "acme/other", "acme/shop"]);

  // The customer installs the App: GitHub says so, and the next answer has its token.
  h.state.installs = { acme: 1, customer: 5 };
  assert.equal(await h.pipeline.webhook("installation", { action: "created", installation: { id: 5 } }), "noted");
  const next = await h.pipeline.tokens();
  assert.deepEqual(next.uncovered, ["acme/other", "NixOS/nixpkgs"]);
  assert.deepEqual(next.tokens.map((t) => t.owner), ["acme", "customer"]);
});

test("a stranger's installation of the public App causes nothing", async () => {
  const h = harness({ installs: { acme: 1, mallory: 66 } });
  // No token, and its installation is not even asked about.
  const got = await h.pipeline.tokens();
  assert.deepEqual(got.tokens.map((t) => t.owner), ["acme"]);
  assert.doesNotMatch(JSON.stringify([got, h.calls]), /mallory|66/);

  // Its webhooks: a push, a pull request, a deleted branch, a comment, an installation.
  h.calls.length = 0;
  await h.agent();
  assert.equal(await h.push("mallory/secret"), "ignored: not a repository of this site");
  assert.equal(await h.pr("opened", { repo: "mallory/secret" }), "ignored: no app previews this repository");
  const hook = (event: string, extra: object) => h.pipeline.webhook(event, { repository: { full_name: "mallory/secret" }, ...extra });
  assert.equal(await hook("delete", { ref_type: "branch", ref: "feat-x" }), "ignored");
  assert.equal(
    await hook("issue_comment", { action: "created", issue: { number: 7, pull_request: {} }, comment: { body: "/preview reset", author_association: "OWNER" } }),
    "ignored",
  );
  assert.equal(await h.pipeline.webhook("installation_repositories", { action: "added", installation: { id: 66 } }), "noted");
  assert.deepEqual(h.calls, []);
  assert.deepEqual(h.stored.state!.previews, {});
  assert.equal(h.stored.state!.deploySeq, 0);

  // Even when a node says one of its apps previews the stranger's repository: what
  // the site uses is read from the site, not from a node.
  await h.agent([], 0, "node1", "mallory/secret");
  assert.equal(await h.pr("opened", { repo: "mallory/secret" }), "ignored: not a repository of this site");
  assert.deepEqual(h.of("tunnel"), []);
  assert.deepEqual(h.of("comment"), []);
  assert.deepEqual(h.of("dispatch"), []);
  assert.deepEqual(h.stored.state!.previews, {});
});

test("a node's report of its flake does not say which repository is the site's", async () => {
  const h = harness();
  await h.pipeline.sync("node1", { version: 0, flake: "github:mallory/cluster", apps: [], previews: [] });
  // Not a deploy, and the stranger's lock is never read nor its workflow started.
  assert.equal(await h.push("mallory/cluster"), "ignored: not a repository of this site");
  assert.equal(await h.push("acme/shop"), "update shop");
  assert.deepEqual(h.of("dispatch").map((c) => c[1]), [SITE]);
  assert.doesNotMatch(JSON.stringify(h.of("read")), /mallory/);
  assert.equal((await h.pipeline.tokens()).site, SITE);

  // And a Worker that was not told has no site at all.
  const bare = harness({ site: null });
  await bare.agent();
  assert.equal(await bare.push(SITE), "ignored: SITE_FLAKE is not set");
  const res = await ask(bare);
  assert.equal(res.status, 502);
  assert.match(((await res.json()) as { error: string }).error, /SITE_FLAKE/);
  assert.deepEqual(bare.calls, []);
});

test("a token is minted once and handed out until it has under half an hour left", async () => {
  const h = harness();
  const first = (await h.pipeline.tokens()).tokens[0]!;
  h.clock.t += 20 * MIN;
  assert.deepEqual((await h.pipeline.tokens()).tokens[0]!, first);
  h.clock.t += 10 * MIN - 1;
  assert.deepEqual((await h.pipeline.tokens()).tokens[0]!, first);
  assert.equal(h.of("mint").length, 1);
  // Thirty minutes left is the last it is handed out with.
  h.clock.t += 2;
  const second = (await h.pipeline.tokens()).tokens[0]!;
  assert.equal(second.token, "ghs_1_2");
  assert.equal(h.of("mint").length, 2);
  for (const t of [first, second]) assert.ok(Date.parse(t.expires_at) - h.clock.t >= MIN_LEFT_MS - 2);
  // Kept in storage, so a Durable Object that was put to sleep does not mint again.
  assert.equal(h.stored.access!.tokens["acme#1"]!.token, "ghs_1_2");
});

test("GitHub refusing a new token leaves the old one, down to a quarter of an hour", async () => {
  const h = harness();
  await h.pipeline.tokens();
  h.fail.mint = true;
  h.clock.t += 60 * MIN - FLOOR_LEFT_MS;
  const held = await h.pipeline.tokens();
  assert.equal(held.tokens[0]!.token, "ghs_1_1");
  assert.deepEqual(held.errors.map((e) => e.owner), ["acme"]);
  h.clock.t += 1;
  const gone = await h.pipeline.tokens();
  assert.deepEqual(gone.tokens, []);
  assert.match(gone.errors[0]!.error, /HTTP 500/);
  h.fail.mint = false;
  assert.equal((await h.pipeline.tokens()).tokens[0]!.token, "ghs_1_2");
});

test("the set follows the site's branch: at its push, and every few minutes without one", async () => {
  const h = harness();
  await h.pipeline.tokens();
  const more = structuredClone(h.state.lock);
  more.nodes!.extra = { locked: { type: "github", owner: "acme", repo: "addons" } };
  h.state.lock = more;
  // Not read again on every question.
  h.calls.length = 0;
  assert.deepEqual((await h.pipeline.tokens()).tokens[0]!.repositories, ["acme/cluster", "acme/other", "acme/shop"]);
  assert.deepEqual(h.calls, []);
  // The merge is a push to the site's branch.
  assert.equal(await h.push(SITE), "deploy");
  const got = await h.pipeline.tokens();
  assert.deepEqual(got.tokens[0]!.repositories, ["acme/addons", "acme/cluster", "acme/other", "acme/shop"]);
  // A token names its repositories, so a new set is a new token.
  assert.equal(got.tokens[0]!.token, "ghs_1_2");
  // A repository that left the site leaves the next token, with no push heard of.
  h.state.lock = { root: "root", nodes: {} };
  h.clock.t += 5 * MIN;
  assert.deepEqual((await h.pipeline.tokens()).tokens[0]!.repositories, ["acme/cluster"]);
});

test("GitHub being away keeps the set that was read, and a set never read is an error", async () => {
  const h = harness();
  h.fail.site = true;
  const res = await ask(h);
  assert.equal(res.status, 502);
  assert.match(((await res.json()) as { error: string }).error, /could not be read/);
  assert.equal(await h.push("acme/shop"), "error");
  h.fail.site = false;
  await h.pipeline.tokens();
  h.fail.site = true;
  h.clock.t += 10 * MIN;
  const got = (await (await ask(h)).json()) as TokensAnswer;
  assert.deepEqual(got.tokens[0]!.repositories, ["acme/cluster", "acme/other", "acme/shop"]);
});

test("what the App asks of GitHub for a narrowed token", async () => {
  const { privateKey } = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign"],
  );
  const pem = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(await crypto.subtle.exportKey("pkcs8", privateKey)).toString("base64")}\n-----END PRIVATE KEY-----`;
  const seen: [string, string, unknown, string][] = [];
  const gh = new GitHub({
    appId: 42,
    privateKey: pem,
    now: () => 1_700_000_000_000,
    fetch: async (url, init) => {
      const u = new URL(url);
      seen.push([init.method, u.pathname + u.search, init.body ? JSON.parse(init.body) : null, init.headers.Authorization]);
      if (u.pathname === "/app/installations") {
        const page = Number(u.searchParams.get("page"));
        return new Response(JSON.stringify(Array.from({ length: page === 1 ? 100 : 3 }, (_, i) => ({ id: page * 1000 + i, account: { login: `o${i}` } }))));
      }
      if (u.pathname === "/repos/acme/shop/installation") return new Response(JSON.stringify({ id: 9 }));
      if (u.pathname.endsWith("/installation")) return new Response("{}", { status: 404 });
      return new Response(JSON.stringify({ token: "ghs_n", expires_at: "2023-11-14T23:13:20Z" }));
    },
  });
  assert.equal((await gh.installations()).length, 103);
  assert.equal(await gh.repoInstallation("acme/shop"), 9);
  assert.equal(await gh.repoInstallation("acme/none"), null);
  assert.deepEqual(await gh.scopedToken(9, ["shop"], PERMISSIONS), { token: "ghs_n", expiresAt: Date.parse("2023-11-14T23:13:20Z") });
  assert.deepEqual(
    seen.map((s) => s.slice(0, 3)),
    [
      ["GET", "/app/installations?per_page=100&page=1", null],
      ["GET", "/app/installations?per_page=100&page=2", null],
      ["GET", "/repos/acme/shop/installation", null],
      ["GET", "/repos/acme/none/installation", null],
      ["POST", "/app/installations/9/access_tokens", { repositories: ["shop"], permissions: { contents: "read", metadata: "read" } }],
    ],
  );
  // As the App, with one signature for all of it.
  assert.equal(new Set(seen.map((s) => s[3])).size, 1);
  assert.equal(seen[0]![3].split(".").length, 3);
});

// ── a reader: a CI runner, which asks for a branch of the site's repository ──

const READER_ENV = { ...ENV, READER_TOKENS: JSON.stringify({ "ci-1": "merge-gate" }) };
const read = (h: Harness, body: unknown, { token = "ci-1", path = "/agent/token" }: { token?: string; path?: string } = {}) =>
  handle(
    new Request(`https://ci.example.com${path}`, { method: "POST", headers: { Authorization: `Bearer ${token}` }, body: JSON.stringify(body) }),
    READER_ENV,
    h.pipeline,
  );
const NEW_LOCK: FlakeLock = {
  root: "root",
  nodes: {
    root: { inputs: { shop: "shop", erp: "erp", stranger: "stranger" } },
    shop: { original: { type: "git", url: "https://github.com/acme/shop.git", ref: "main", submodules: true } },
    erp: { original: { type: "git", url: "https://github.com/acme/erp.git", ref: "main", submodules: true } },
    stranger: { original: { type: "github", owner: "mallory", repo: "secret" } },
  },
};

test("a reader asks for tokens and for nothing else, and a node's body is still not read", async () => {
  const h = harness({ installs: { acme: 1, mallory: 6 }, branches: { "feat/erp": { lock: NEW_LOCK } } });
  assert.equal((await read(h, {}, { token: "nope" })).status, 401);
  // A reader is no node: no report, no previews.
  assert.equal((await read(h, { version: 0, apps: [], previews: [] }, { path: "/agent/sync" })).status, 401);
  // A node naming a branch is answered as a node: the deployed set.
  const node = (await (await ask(h, { body: { branch: "feat/erp" } })).json()) as TokensAnswer;
  assert.equal(node.ref, "main");
  assert.deepEqual(node.tokens.map((t) => t.repositories), [["acme/cluster", "acme/other", "acme/shop"]]);
  assert.equal(h.of("api").filter((c) => c[3].startsWith("/branches/")).length, 0);
  // A reader naming no branch is answered as a node is, with the nodes' own token.
  const plain = (await (await read(h, {})).json()) as TokensAnswer;
  assert.deepEqual(plain.tokens, node.tokens);
  assert.equal(h.of("mint").length, 1);
});

test("a branch adds its repositories of an owner the site reads, and no other owner's", async () => {
  const h = harness({ installs: { acme: 1, mallory: 6 }, branches: { "feat/erp": { lock: NEW_LOCK } } });
  const nodes = await h.pipeline.tokens();
  const res = await read(h, { branch: "feat/erp" });
  assert.equal(res.status, 200);
  const got = (await res.json()) as TokensAnswer;
  assert.equal(got.ref, "feat/erp");
  assert.deepEqual(got.tokens.map((t) => t.repositories), [["acme/cluster", "acme/erp", "acme/other", "acme/shop"]]);
  assert.deepEqual(got.refused, ["mallory/secret"]);
  // Read at the branch's head, never at a name the asker could make a commit of.
  assert.deepEqual(h.of("read").slice(-2), [
    ["read", SITE, "flake.lock", "sha-feat/erp"],
    ["read", SITE, "github-repos.json", "sha-feat/erp"],
  ]);
  // Another owner's installation is not asked about, nor minted for.
  assert.doesNotMatch(JSON.stringify([h.of("covers"), h.of("mint")]), /mallory|,6,/);
  assert.deepEqual(h.of("mint").at(-1), ["mint", 1, ["cluster", "erp", "other", "shop"], PERMISSIONS]);
  // The nodes' token is theirs still: the next node is handed it, and nothing is minted.
  const mints = h.of("mint").length;
  assert.deepEqual((await h.pipeline.tokens()).tokens, nodes.tokens);
  assert.equal(h.of("mint").length, mints);
  // And the branch's is held apart, until it is spent.
  assert.deepEqual(((await (await read(h, { branch: "feat/erp" })).json()) as TokensAnswer).tokens, got.tokens);
  assert.equal(h.of("mint").length, mints);
  h.clock.t += 31 * MIN;
  await read(h, { branch: "feat/erp" });
  // Replaced at under half an hour left, as the nodes' is: theirs is not touched.
  assert.equal(h.of("mint").length, mints + 1);
  assert.equal(Object.keys(h.stored.access!.branchTokens ?? {}).length, 1);
  // Spent, it is dropped at the next question, whoever asks.
  h.clock.t += 50 * MIN;
  await h.pipeline.tokens();
  assert.deepEqual(h.stored.access!.branchTokens, {});
});

test("a branch that adds nothing is handed the nodes' token", async () => {
  const h = harness({ branches: { "flake-update/cluster": {} } });
  const nodes = await h.pipeline.tokens();
  const got = (await (await read(h, { branch: "flake-update/cluster" })).json()) as TokensAnswer;
  assert.deepEqual(got.tokens, nodes.tokens);
  assert.deepEqual(got.refused, []);
  assert.equal(h.of("mint").length, 1);
});

test("what is no branch of the site's repository is refused, and GitHub away is not that", async () => {
  const h = harness({ branches: { "no-lock": { lock: null }, "bad-list": { extra: { not: "a list" } as unknown as unknown[] } } });
  for (const [branch, status] of [
    ["nope", 404],
    ["../main", 400],
    ["-x", 400],
    ["a//b", 400],
    ["x.lock", 400],
    ["no-lock", 422],
    ["bad-list", 422],
  ] as const) {
    const res = await read(h, { branch });
    assert.equal(res.status, status, branch);
    assert.match(((await res.json()) as { error: string }).error, /./);
  }
  for (const body of [[], "main", { branch: 7 }]) assert.equal((await read(h, body)).status, 400, JSON.stringify(body));
  // Only the site's repository's branches are looked up, and none of the refused names.
  assert.deepEqual(
    h.of("api").filter((c) => c[3].startsWith("/branches/")).map((c) => [c[1], c[3]]),
    [[SITE, "/branches/nope"], [SITE, "/branches/no-lock"], [SITE, "/branches/bad-list"]],
  );
  assert.equal(h.of("mint").length, 0);
  await h.pipeline.tokens();
  h.fail.site = true;
  h.clock.t += 6 * MIN;
  assert.equal((await read(h, { branch: "no-lock" })).status, 502);
});
