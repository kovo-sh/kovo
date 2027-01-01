/**
 * Shared harness for the Option 7 live-wiring suites (`tests/v9-live-wiring.test.ts`,
 * `tests/option7-live-seam-wiring.test.ts`, `tests/option7-live-capability-chains.test.ts`):
 * process-env save/restore, PayGrid IdP login, run-terminal polling, SQLite event listing,
 * and the scripted Coordinator turn.
 */
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import type { Store } from '../../src/server/store.ts'
import type { PromptReply, PromptRequest } from '../../scripts/lib/synth-llm/policies.ts'

export function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => {
    for (const [k, v] of prev) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
}

export async function loginPaygrid(
  idpOrigin: string,
  email: string,
  password: string,
): Promise<string> {
  const res = await fetch(`${idpOrigin}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  })
  assert.equal(res.status, 200, `paygrid login failed for ${email}: HTTP ${res.status}`)
  const body = (await res.json()) as { token?: string }
  assert.ok(
    typeof body.token === 'string' && body.token.length > 8,
    `missing session token for ${email}`,
  )
  return body.token
}

export async function waitForRunTerminal(
  storage: Store,
  runId: string,
  timeoutMs = 20_000,
): Promise<ReturnType<Store['run']>> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const cur = storage.run(runId)
    if (
      cur.status === 'complete' ||
      cur.status === 'failed' ||
      cur.status === 'stopped' ||
      cur.status === 'budget_paused'
    ) {
      return cur
    }
    await delay(50)
  }
  return storage.run(runId)
}

export function listEventKinds(
  storage: Store,
  runId: string,
): Array<{ kind: string; message: string; detail: Record<string, unknown> | null }> {
  const rows = storage.client
    .prepare(`SELECT kind, message, detail FROM events WHERE run_id = ? ORDER BY id ASC`)
    .all(runId) as Array<{ kind: string; message: string; detail: string | null }>
  return rows.map(r => ({
    kind: r.kind,
    message: r.message,
    detail: r.detail ? (JSON.parse(r.detail) as Record<string, unknown>) : null,
  }))
}

/**
 * Scripted Coordinator turn for live mocks: the promoted coding-swarm engine boots a Coordinator session (it offers
 * `spawn_worker` / `finish_scan` beside `bash`) and narration never finishes it. The script
 * spawns ONE worker on the whole target, sleeps until its report arrives, then calls `finish_scan` (re-issued after the host's
 * single raw-fact reflection). `null` = not a Coordinator turn (a worker request: offered `[bash]` only).
 */
export function coordinatorScriptReply(ctx: PromptRequest): PromptReply | null {
  if (!ctx.toolNames.includes('spawn_worker')) return null
  const call = (name: string, args: Record<string, unknown>): PromptReply => ({
    kind: 'tool_calls',
    calls: [{ name, arguments: args }],
  })
  switch (ctx.conversationTurn) {
    case 0:
      return call('spawn_worker', {
        duty: 'prover',
        area: 'whole-target',
        brief: 'verify tenant isolation on the authorized target',
      })
    case 1:
      return { kind: 'text', text: 'Waiting for the worker.' }
    default:
      return call('finish_scan', {
        disposition: 'verified',
        summary: 'single worker settled; tenant isolation verified',
      })
  }
}
