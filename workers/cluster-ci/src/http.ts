// The Worker's HTTP surface: who is asking, and which of the pipeline's three questions
// it is. `pipeline` is the Durable Object's stub (src/index.ts) or, under `node --test`,
// the Pipeline itself.
//
//   POST /webhook/github   GitHub's deliveries, checked against the App's webhook secret
//   POST /agent/sync       a node's report, answered with what it should run; a bearer
//                          token per node (AGENT_TOKENS), held open while nothing changes
//   POST /agent/token      the same bearer token; answered with read-only installation
//                          tokens for the site's repositories (src/access.ts). The body
//                          is not read: nothing a node says decides what it may read.
//                          Or a reader's bearer token (READER_TOKENS: a CI runner, which
//                          is no node and may ask for nothing else), with a body
//                          {"branch": "<a branch of the site's repository>"}: the same,
//                          and what that branch adds (src/access.ts).

import type { TokensAnswer, TokensRefused } from "./access.ts";
import { nodeFor, readerFor } from "./auth.ts";
import type { Report, SyncAnswer } from "./core.ts";
import { verifySignature } from "./github.ts";
import type { Env, Thrown } from "./types.ts";

// The pipeline as it is asked here: the Durable Object's stub, or the Pipeline.
export interface Asked {
  webhook(event: string | null, payload: unknown): Promise<string>;
  sync(node: string, report: Report): Promise<SyncAnswer>;
  tokens(): Promise<TokensAnswer>;
  branchTokens(branch: string): Promise<TokensAnswer | TokensRefused>;
}

const json = (body: unknown, status = 200) => Response.json(body, { status });

export async function handle(
  request: Request,
  env: Partial<Pick<Env, "GITHUB_WEBHOOK_SECRET" | "AGENT_TOKENS" | "READER_TOKENS">>,
  pipeline: Asked,
): Promise<Response> {
  const { pathname } = new URL(request.url);
  if (request.method !== "POST") return json({ error: "not found" }, 404);

  if (pathname === "/webhook/github") {
    const body = await request.text();
    if (!(await verifySignature(env.GITHUB_WEBHOOK_SECRET, body, request.headers.get("X-Hub-Signature-256")))) {
      return json({ error: "bad signature" }, 401);
    }
    const event = request.headers.get("X-GitHub-Event");
    let payload: unknown;
    try {
      payload = JSON.parse(body);
    } catch {
      return json({ error: "not JSON" }, 400);
    }
    return json({ ok: true, result: await pipeline.webhook(event, payload) });
  }

  if (pathname === "/agent/token" && !nodeFor(env, request.headers.get("Authorization"))) {
    if (!readerFor(env, request.headers.get("Authorization"))) return json({ error: "unauthorized" }, 401);
    const body: unknown = await request.json().catch(() => undefined);
    const branch = (body as { branch?: unknown } | null | undefined)?.branch;
    if (typeof body !== "object" || body === null || Array.isArray(body) || (branch !== undefined && typeof branch !== "string")) {
      return json({ error: 'not {"branch": "<name>"}' }, 400);
    }
    return answerTokens(() => (branch === undefined ? pipeline.tokens() : pipeline.branchTokens(branch as string)));
  }

  if (pathname === "/agent/sync" || pathname === "/agent/token") {
    const node = nodeFor(env, request.headers.get("Authorization"));
    if (!node) return json({ error: "unauthorized" }, 401);
    if (pathname === "/agent/sync") {
      // A node's report is read field by field: anything but an object is refused here,
      // where reading it would throw.
      const report: unknown = await request.json().catch(() => undefined);
      if (typeof report !== "object" || report === null || Array.isArray(report)) return json({ error: "not a report" }, 400);
      return json(await pipeline.sync(node, report as Report));
    }
    return answerTokens(() => pipeline.tokens());
  }

  return json({ error: "not found" }, 404);
}

async function answerTokens(ask: () => Promise<TokensAnswer | TokensRefused>): Promise<Response> {
  try {
    const got = await ask();
    // What a reader asked for, refused (a branch that is not one), with its own status.
    if ("refused" in got && !("tokens" in got)) return json({ error: got.refused.error }, got.refused.status);
    return json(got);
  } catch (e) {
    // GitHub away, or the Worker not told which repository is the site's. The node
    // keeps the tokens it has.
    return json({ error: String((e as Thrown | null | undefined)?.message ?? e) }, 502);
  }
}
