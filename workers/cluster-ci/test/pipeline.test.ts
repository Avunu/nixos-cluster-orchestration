import assert from "node:assert/strict";
import { test } from "node:test";
import { nodeFor } from "../src/auth.ts";
import { parseFlakeUrl, renderComment, trackingInputs } from "../src/core.ts";
import { GitHub, pemToPkcs8, verifySignature } from "../src/github.ts";
import { previewHost, previewLabel } from "../src/slug.ts";

import { handle } from "../src/http.ts";
import { REPO, SITE, harness } from "./harness.ts";

test("a pull request becomes one preview with its own tunnel, hostname, comment and status", async () => {
  const h = harness();
  await h.agent();
  assert.equal(await h.pr("opened"), "preview");
  assert.deepEqual(h.of("tunnel"), [["tunnel", "preview-feat-x-shop"]]);
  assert.deepEqual(h.of("dns"), [["dns", "feat-x-shop.preview.example.com", "t1"]]);
  assert.deepEqual(h.of("status").at(-1), ["status", REPO, "a".repeat(40), "pending", "preview/shop"]);
  assert.match(h.of("comment")[0]![4], /https:\/\/feat-x-shop\.preview\.example\.com/);

  const want = await h.agent();
  assert.deepEqual(want.previews, [
    {
      id: "shop/feat-x", app: "shop", repo: REPO, branch: "feat-x", sha: "a".repeat(40), seed: 1,
      host: "feat-x-shop.preview.example.com",
      tunnel: { id: "t1", account: "acct", secret: "s3cret" },
    },
  ]);
});

test("a push to the branch moves the same preview, and edits the same comment", async () => {
  const h = harness();
  await h.agent();
  await h.pr("opened");
  await h.pr("synchronize", { sha: "b".repeat(40) });
  assert.equal(h.of("tunnel").length, 1);
  assert.equal(Object.keys(h.stored.state!.previews).length, 1);
  const [first, second] = h.of("comment");
  assert.equal(first![3], null);
  assert.equal(second![3], 101);
  assert.equal((await h.agent()).previews[0]!.sha, "b".repeat(40));
});

test("every node offers the app, and each branch goes to the node with fewer previews", async () => {
  const h = harness();
  await h.agent([], 0, "node2");
  await h.agent([], 0, "node1");
  await h.pr("opened", { number: 1, ref: "one" });
  await h.pr("opened", { number: 2, ref: "two" });
  await h.pr("synchronize", { number: 1, ref: "one", sha: "b".repeat(40) });
  const on = async (node: string) => (await h.agent([], 0, node)).previews.map((p) => `${p.branch}@${p.sha[0]}`);
  // A tie goes to the first name; the second branch to the other node; a push moves nothing.
  assert.deepEqual(await on("node1"), ["one@b"]);
  assert.deepEqual(await on("node2"), ["two@a"]);
});

test("a fork gets nothing, and neither does a repository no app previews", async () => {
  const h = harness();
  await h.agent();
  assert.equal(await h.pr("opened", { fork: true }), "ignored: fork");
  assert.deepEqual(h.calls, []);
  const bare = harness();
  assert.equal(await bare.pr("opened"), "ignored: no app previews this repository");
});

test("the node's report reaches the pull request, but not one about an earlier commit", async () => {
  const h = harness();
  await h.agent();
  await h.pr("opened");
  await h.pr("synchronize", { sha: "b".repeat(40) });
  h.calls.length = 0;
  await h.agent([{ id: "shop/feat-x", sha: "a".repeat(40), seed: 1, state: "live" }]);
  assert.deepEqual(h.calls, []);
  await h.agent([{ id: "shop/feat-x", sha: "b".repeat(40), seed: 1, state: "failed", detail: "error: build ```failed" }]);
  assert.deepEqual(h.of("status"), [["status", REPO, "b".repeat(40), "failure", "preview/shop"]]);
  assert.match(h.of("comment")[0]![4], /Failed[\s\S]*error: build '''failed/);
  // The same report again changes nothing.
  h.calls.length = 0;
  await h.agent([{ id: "shop/feat-x", sha: "b".repeat(40), seed: 1, state: "failed", detail: "error: build ```failed" }]);
  assert.deepEqual(h.calls, []);
});

test("closing the last pull request removes the preview once the node has let go of it", async () => {
  const h = harness();
  await h.agent();
  await h.pr("opened");
  await h.pr("opened", { number: 8 });
  assert.equal(await h.pr("closed"), "ignored");
  assert.equal((await h.agent()).previews.length, 1);
  assert.equal(await h.pr("closed", { number: 8 }), "released");
  // Still held on the node: not desired any more, and nothing deleted yet.
  const held = await h.agent([{ id: "shop/feat-x", sha: "a".repeat(40), seed: 1, state: "live" }]);
  assert.deepEqual(held.previews, []);
  assert.deepEqual(h.of("untunnel"), []);
  await h.agent([]);
  assert.deepEqual(h.of("undns"), [["undns", "d-t1"]]);
  assert.deepEqual(h.of("untunnel"), [["untunnel", "t1"]]);
  assert.deepEqual(h.stored.state!.previews, {});
});

test("deleting the branch releases it whatever pull requests it had", async () => {
  const h = harness();
  await h.agent();
  await h.pr("opened");
  const r = await h.pipeline.webhook("delete", { ref_type: "branch", ref: "feat-x", repository: { full_name: REPO } });
  assert.equal(r, "released");
});

test("a hostname that could not be made fails the preview, and the next push tries again", async () => {
  const h = harness({ failTunnel: true });
  await h.agent();
  await h.pr("opened");
  assert.equal(h.of("status").at(-1)![3], "failure");
  assert.deepEqual((await h.agent()).previews, []);
});

test("/preview reset asks for a fresh copy, from a collaborator only", async () => {
  const h = harness();
  await h.agent();
  await h.pr("opened");
  const say = (author_association: string, body = " /preview reset\n") =>
    h.pipeline.webhook("issue_comment", {
      action: "created",
      repository: { full_name: REPO },
      issue: { number: 7, pull_request: {} },
      comment: { body, author_association },
    });
  assert.equal(await say("NONE"), "ignored: not a collaborator");
  assert.equal(await say("MEMBER", "please /preview reset"), "ignored");
  assert.equal(await say("COLLABORATOR"), "reset");
  assert.equal((await h.agent()).previews[0]!.seed, 2);
});

test("a push to the branch the nodes rebuild from tells them at once", async () => {
  const h = harness();
  const first = await h.agent();
  const push = (repo: string, ref: string) =>
    h.pipeline.webhook("push", { ref, repository: { full_name: repo, default_branch: "main" } });
  assert.equal(await push(SITE, "refs/heads/topic"), "ignored");
  assert.equal(await push(SITE, "refs/tags/v1"), "ignored");
  assert.equal(await push(SITE, "refs/heads/main"), "deploy");
  const next = await h.agent([], first.version);
  assert.equal(next.deploySeq, first.deploySeq + 1);
  assert.ok(next.version > first.version);
});

test("a push to a branch the site's lock follows starts the site's lock update", async () => {
  const h = harness();
  await h.agent();
  const push = (ref: string) => h.pipeline.webhook("push", { ref, repository: { full_name: REPO, default_branch: "main" } });
  assert.equal(await push("refs/heads/feat-x"), "ignored");
  assert.equal(await push("refs/heads/main"), "update shop");
  assert.deepEqual(h.of("dispatch"), [["dispatch", SITE, "flake-update.yml", "main", { inputs: "shop" }]]);
});

test("an agent that knows everything is held until something changes", async () => {
  const h = harness();
  const { version } = await h.agent();
  let answered = false;
  const held = h.pipeline
    .sync("node1", { version, flake: `github:${SITE}`, apps: [{ app: "shop", repo: REPO, slots: 2 }], previews: [] }, 60_000)
    .then((r) => ((answered = true), r));
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(answered, false);
  await h.pr("opened");
  assert.equal((await held).previews.length, 1);
});

test("which inputs follow a branch", () => {
  const lock = {
    root: "root",
    nodes: {
      root: { inputs: { a: "a", b: "b", c: "c", d: ["a", "x"], e: "e" } },
      a: { original: { type: "github", owner: "Acme", repo: "Shop" } },
      b: { original: { type: "github", owner: "acme", repo: "shop", ref: "stable" } },
      c: { original: { type: "git", url: "ssh://git@github.com/acme/shop", ref: "main" } },
      e: { original: { type: "git", url: "https://github.com/acme/shop-extras.git" } },
    },
  };
  assert.deepEqual(trackingInputs(lock, "acme/shop", "main", "main"), ["a", "c"]);
  assert.deepEqual(trackingInputs(lock, "acme/shop", "stable", "main"), ["b"]);
});

test("flake URLs, hostnames and comments", async () => {
  assert.deepEqual(parseFlakeUrl("github:acme/cluster"), { repo: "acme/cluster", ref: null });
  assert.deepEqual(parseFlakeUrl("github:acme/cluster/prod"), { repo: "acme/cluster", ref: "prod" });
  assert.equal(parseFlakeUrl("git+https://example.com/x"), null);
  assert.equal(await previewLabel("shop", "feat-x"), "feat-x-shop");
  const slashed = await previewLabel("shop", "feat/x");
  assert.match(slashed, /^feat-x-[0-9a-f]{6}-shop$/);
  const long = await previewLabel("shop", "x".repeat(80));
  assert.equal(long.length, 63);
  assert.notEqual(long, await previewLabel("shop", "x".repeat(81)));
  assert.match(await previewHost("shop", "Ünï", "p.example.com"), /^n-[0-9a-f]{6}-shop\.p\.example\.com$/);
  const body = renderComment({ id: "shop/x", app: "shop", sha: "abcdef0123", host: "h", state: "live", closing: true });
  assert.match(body, /Removed/);
  assert.doesNotMatch(body, /https:\/\/h/);
});

test("webhook signatures and agent tokens", async () => {
  // GitHub's own documented example.
  const sig = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
  assert.equal(await verifySignature("It's a Secret to Everybody", "Hello, World!", sig), true);
  assert.equal(await verifySignature("another", "Hello, World!", sig), false);
  assert.equal(await verifySignature("It's a Secret to Everybody", "Hello, World?", sig), false);
  assert.equal(await verifySignature("It's a Secret to Everybody", "Hello, World!", undefined), false);
  assert.equal(await verifySignature("", "Hello, World!", sig), false);
  const env = { AGENT_TOKENS: JSON.stringify({ aaa: "node1", bbb: "node2" }) };
  assert.equal(nodeFor(env, "Bearer bbb"), "node2");
  assert.equal(nodeFor(env, "Bearer bb"), null);
  assert.equal(nodeFor(env, null), null);
  assert.equal(nodeFor({}, "Bearer aaa"), null);
});

test("a key with a stray character is refused by name and line, none of the key quoted", () => {
  const body = "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu";
  const pem = (b: string) => `-----BEGIN RSA PRIVATE KEY-----\n${b}\n-----END RSA PRIVATE KEY-----\n`;
  const ctrlS = pem(`${body}\n${body.slice(0, 20)}\x13${body.slice(20)}`);
  assert.throws(() => pemToPkcs8(ctrlS), (e: Error) => {
    assert.match(e.message, /line 3 has the control character 0x13 \(Ctrl-S\)/);
    assert.match(e.message, /avc secrets set github-app\/private-key/);
    assert.ok(!e.message.includes(body.slice(0, 12)), "the key is not quoted");
    return true;
  });
  assert.throws(() => pemToPkcs8(pem(`${body}"`)), /line 2 has a character that is not base64 \(U\+0022\)/);
  assert.throws(() => pemToPkcs8("-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----"), /no key between/);
  assert.throws(() => pemToPkcs8(pem(body.slice(1))), /63 characters of base64 are not a whole number of groups of 4/);
});

test("the App signs in with the key as GitHub hands it out, and keeps the token", async () => {
  const { privateKey, publicKey } = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const { createPrivateKey } = await import("node:crypto");
  const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", privateKey));
  const pem8 = `-----BEGIN PRIVATE KEY-----\n${pkcs8.toString("base64")}\n-----END PRIVATE KEY-----`;
  const pem1 = createPrivateKey(pem8).export({ type: "pkcs1", format: "pem" });
  assert.deepEqual(Buffer.from(pemToPkcs8(pem1)), pkcs8);

  const seen: [string, string, string][] = [];
  const gh = new GitHub({
    appId: 42,
    privateKey: pem1.replace(/\n/g, "\\n"),
    now: () => 1_700_000_000_000,
    fetch: async (url, init) => {
      seen.push([init.method, url, init.headers.Authorization]);
      const body = url.endsWith("/installation") ? { id: 9 } : url.endsWith("/access_tokens") ? { token: "ghs_x" } : { id: 5 };
      return new Response(JSON.stringify(body));
    },
  });
  assert.equal(await gh.upsertComment("acme/shop", 7, null, "hi"), 5);
  await gh.setStatus("acme/shop", "abc", { state: "success", context: "c", description: "d" });
  assert.deepEqual(seen.map((s) => `${s[0]} ${new URL(s[1]).pathname}`), [
    "GET /repos/acme/shop/installation",
    "POST /app/installations/9/access_tokens",
    "POST /repos/acme/shop/issues/7/comments",
    "POST /repos/acme/shop/statuses/abc",
  ]);
  assert.equal(seen[2]![2], "Bearer ghs_x");
  const [head, claims, sig] = seen[0]![2].slice("Bearer ".length).split(".");
  const fromB64 = (s: string) => Buffer.from(s, "base64url");
  assert.deepEqual(JSON.parse(fromB64(claims!)), { iat: 1_700_000_000 - 60, exp: 1_700_000_000 + 540, iss: "42" });
  assert.ok(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, fromB64(sig!), Buffer.from(`${head}.${claims}`)));
});

test("a node's report of a state that is not one of ours changes nothing", async () => {
  const h = harness();
  await h.agent();
  await h.pr("opened");
  const before = h.calls.length;
  // Names every object answers `in` for, which are no state of a preview.
  for (const state of ["constructor", "toString", "__proto__", "hasOwnProperty"]) {
    await h.agent([{ id: "shop/feat-x", sha: "a".repeat(40), seed: 1, state, detail: "x" }]);
  }
  assert.equal(h.stored.state!.previews["shop/feat-x"]!.state, "queued");
  assert.equal(h.calls.length, before);
});

test("a delivery without the fields its event is read by is passed over", async () => {
  const h = harness();
  await h.agent();
  for (const event of ["pull_request", "push", "delete", "issue_comment"]) {
    for (const payload of [null, 7, "x", [], {}, { repository: null }, { repository: {} }, { repository: { full_name: 7 } }]) {
      assert.equal(await h.pipeline.webhook(event, payload), "ignored: malformed", `${event} ${JSON.stringify(payload)}`);
    }
  }
  const repository = { full_name: REPO, default_branch: "main" };
  assert.equal(await h.pipeline.webhook("pull_request", { action: "opened", repository }), "ignored: malformed");
  assert.equal(await h.pipeline.webhook("pull_request", { action: "opened", repository, pull_request: {} }), "ignored: malformed");
  assert.equal(await h.pipeline.webhook("issue_comment", { action: "created", repository, issue: {} }), "ignored: malformed");
  assert.deepEqual(h.of("tunnel"), []);
  // And a well-formed one still does what it did.
  assert.equal(await h.pr("opened"), "preview");
});

test("a body that is not what its endpoint reads is refused, not thrown on", async () => {
  const h = harness();
  const env = { AGENT_TOKENS: JSON.stringify({ "tok-1": "node1" }), GITHUB_WEBHOOK_SECRET: "hook" };
  const post = (path: string, body: string, headers: Record<string, string>) =>
    handle(new Request(`https://ci.example.com${path}`, { method: "POST", headers, body }), env, h.pipeline);
  for (const body of ["null", "7", '"x"', "[]", "{", ""]) {
    const res = await post("/agent/sync", body, { Authorization: "Bearer tok-1" });
    assert.equal(res.status, 400, `sync ${body}`);
  }
  const ok = await post("/agent/sync", JSON.stringify({ version: 0, flake: `github:${SITE}`, apps: [], previews: [] }), { Authorization: "Bearer tok-1" });
  assert.equal(ok.status, 200);

  const sign = async (body: string) => {
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode("hook"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body)));
    return "sha256=" + [...mac].map((b) => b.toString(16).padStart(2, "0")).join("");
  };
  const bad = await post("/webhook/github", "{", { "X-GitHub-Event": "push", "X-Hub-Signature-256": await sign("{") });
  assert.equal(bad.status, 400);
  const empty = await post("/webhook/github", "{}", { "X-GitHub-Event": "push", "X-Hub-Signature-256": await sign("{}") });
  assert.deepEqual(await empty.json(), { ok: true, result: "ignored: malformed" });
});

test("a Worker without the App's key says which secret is missing", async () => {
  const gh = new GitHub({ appId: 42, privateKey: undefined as unknown as string, fetch: async () => { throw new Error("not reached"); } });
  await assert.rejects(gh.appJwt(), /GITHUB_APP_PRIVATE_KEY is not set/);
});
