import assert from "node:assert/strict";
import { test } from "node:test";
import type { FlakeLock } from "../src/access.ts";
import { nodesOf } from "../src/auth.ts";
import { GIVE_UP_MS, RETRY_MS, merged, moved, renderProduction, rootPins } from "../src/production.ts";
import { harness, REPO, SITE } from "./harness.ts";
import type { HarnessOptions } from "./harness.ts";

const sha = (c: string) => c.repeat(40);
const [R0, R1, R2] = [sha("0"), sha("1"), sha("2")];
const [SHOP_OLD, SHOP_NEW] = [sha("a"), sha("b")];

const lock = (shop: string, nixpkgs = sha("c")): FlakeLock => ({
  root: "root",
  nodes: {
    root: { inputs: { shop: "shop", nixpkgs: "nixpkgs", follows: ["shop", "nixpkgs"] } },
    shop: { locked: { type: "git", url: "https://github.com/acme/shop.git", rev: shop } },
    nixpkgs: { locked: { type: "github", owner: "NixOS", repo: "nixpkgs", rev: nixpkgs } },
  },
});
const pull = (number: number, merge: string) => [{ number, merged_at: "2026-12-22T00:00:00Z", merge_commit_sha: merge }];

// A site of two nodes. `run` is a node's report that it runs a commit.
function site(options: HarnessOptions = {}) {
  const h = harness({
    nodes: ["node1", "node2"],
    lock: lock(SHOP_OLD),
    pulls: { [`${SITE}@${R1}`]: pull(41, R1), [`${SITE}@${R2}`]: pull(42, R2), [`${REPO}@${SHOP_NEW}`]: pull(7, SHOP_NEW) },
    ...options,
  });
  const run = (node: string, deployed: unknown) => h.pipeline.sync(node, { version: 0, flake: null, deployed, apps: [], previews: [] });
  const all = async (rev: string) => {
    await run("node1", rev);
    await run("node2", rev);
  };
  const told = () => h.of("comment").map(([, repo, pr]) => `${repo}#${pr}`);
  return { ...h, run, all, told };
}

test("pull requests are told once every node runs the commit, and once only", async () => {
  const h = site();
  await h.all(R0);
  assert.deepEqual(h.told(), [], "what already ran when the Worker first looked is no news");
  h.state.lock = lock(SHOP_NEW);
  await h.run("node1", R1);
  assert.deepEqual(h.told(), [], "node2 is still on the old one, as one waiting for the canary is");
  await h.run("node2", R1);
  assert.deepEqual(h.told(), [`${SITE}#41`, `${REPO}#7`]);
  assert.match(h.of("comment")[1]![4], /In production[\s\S]*`bbbbbbb`/);
  await h.all(R1);
  assert.equal(h.told().length, 2);
  // The lock read is the deployed commit's, not whatever the branch has by now.
  assert.ok(h.of("read").some(([, repo, path, ref]) => repo === SITE && path === "flake.lock" && ref === R1));
});

test("a site commit that moves no input tells its own pull request alone", async () => {
  const h = site();
  await h.all(R0);
  await h.all(R1);
  assert.deepEqual(h.told(), [`${SITE}#41`]);
});

test("a node that does not know what it runs, or says no commit, holds it back", async () => {
  const h = site();
  await h.all(R0);
  await h.run("node1", R1);
  for (const said of [undefined, null, "main", 7, { a: 1 }]) await h.run("node2", said);
  assert.deepEqual(h.told(), []);
  // Nor does a node nobody gave a token count for one that has.
  await h.run("node3", R1);
  assert.deepEqual(h.told(), []);
  await h.run("node2", R1);
  assert.deepEqual(h.told(), [`${SITE}#41`]);
});

test("an input the App is not installed on is not asked about", async () => {
  const h = site();
  await h.all(R0);
  h.state.lock = lock(SHOP_OLD, sha("d"));
  await h.all(R1);
  assert.deepEqual(h.told(), [`${SITE}#41`]);
  assert.ok(!h.of("api").some(([, repo]) => repo === "NixOS/nixpkgs"));
});

test("GitHub being down loses nothing, is not hammered, and is given up on", async () => {
  const h = site();
  await h.all(R0);
  h.fail.comment = true;
  await h.all(R1);
  const asked = h.of("api").length;
  await h.all(R1);
  assert.equal(h.of("api").length, asked, "not asked again within the minute");
  h.fail.comment = false;
  h.clock.t += RETRY_MS;
  // Meanwhile the nodes moved on: both are told.
  await h.all(R2);
  assert.deepEqual(h.told(), [`${SITE}#41`, `${SITE}#42`].sort());

  const g = site();
  await g.all(R0);
  g.fail.comment = true;
  await g.all(R1);
  g.clock.t += GIVE_UP_MS;
  await g.all(R1);
  g.fail.comment = false;
  g.clock.t += RETRY_MS;
  await g.all(R1);
  assert.deepEqual(g.told(), []);
  assert.deepEqual(g.stored.state!.production!.owed, []);
});

test("which pull request a commit came from", () => {
  const open = { number: 1, merged_at: null, merge_commit_sha: R1 };
  const [contains] = pull(2, R2);
  const [made] = pull(3, R1);
  assert.equal(merged([open, contains!, made!], R1), 3);
  assert.equal(merged([open, contains!], R1), 2);
  assert.equal(merged([open], R1), null);
  assert.equal(merged([], R1), null);
});

test("pins, nodes, and what the comment gives away", () => {
  assert.deepEqual(rootPins(lock(SHOP_NEW)).shop, { repo: "acme/shop", sha: SHOP_NEW });
  assert.deepEqual(Object.keys(rootPins(lock(SHOP_NEW))), ["shop", "nixpkgs"]);
  const twice = { a: { repo: "acme/shop", sha: SHOP_NEW }, b: { repo: "Acme/Shop", sha: SHOP_NEW } };
  assert.equal(moved({}, twice).length, 1);
  assert.deepEqual(nodesOf({ AGENT_TOKENS: '{"t2":"node2","t1":"node1","old":"node1"}' }), ["node1", "node2"]);
  assert.deepEqual(nodesOf({ AGENT_TOKENS: "nope" }), []);
  assert.deepEqual(nodesOf({}), []);
  // It may be read in a public repository.
  assert.doesNotMatch(renderProduction(SHOP_NEW), /acme|node1|http/);
});
