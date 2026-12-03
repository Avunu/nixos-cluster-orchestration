// Which node an agent's request speaks for, or which reader.

import type { Env } from "./types.ts";

function sameSecret(a: string, b: string): boolean {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i]! ^ y[i]!;
  return diff === 0;
}

// Which node a bearer token speaks for. Every entry is compared, so the time taken
// does not say which one matched.
export function nodeFor(env: Partial<Pick<Env, "AGENT_TOKENS">>, header: string | null): string | null {
  return holder(env.AGENT_TOKENS, header);
}

// Which reader a bearer token speaks for (READER_TOKENS): a CI runner, which may ask
// for read tokens and for nothing else.
export function readerFor(env: Partial<Pick<Env, "READER_TOKENS">>, header: string | null): string | null {
  return holder(env.READER_TOKENS, header);
}

function holder(tokens: string | undefined, header: string | null): string | null {
  const token = /^Bearer (.+)$/.exec(header ?? "")?.[1];
  if (!token) return null;
  let who: string | null = null;
  for (const [known, name] of Object.entries(JSON.parse(tokens || "{}") as Record<string, string>)) {
    if (sameSecret(known, token)) who = name;
  }
  return who;
}
