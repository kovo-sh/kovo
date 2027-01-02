/**
 * A model provider that keeps its own bill, and a real turn driver on a real run that calls it: the budget tests compare
 * that bill, never Kovo's own count, with the budget.
 */
import { rmSync } from 'node:fs'
import type { TestContext } from 'node:test'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { isErr } from '../../src/server/core/fx/result.ts'
import type { LlmSpendPart } from '../../src/server/core/ports/llm-spend.ts'
import type { Option7TurnRequest } from '../../src/server/engine/engine-contracts.ts'
import type { V9LiveMetrics } from '../../src/server/engine/live-bootstrap.ts'
import { assertRunLimit, checkRunLimit } from '../../src/server/engine/live-egress.ts'
import {
  createTurnDriverSubstrate,
  createV9TurnDriver,
} from '../../src/server/engine/live-turn-driver.ts'
import { disposeRunScope } from '../../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import type { Store } from '../../src/server/store.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'
import { storeScratchDir } from './store-scratch-root.ts'
import { openPrimedStore } from './store-template.ts'
import { testRunHorizon } from './synth-turn-driver.ts'

export const ORIGIN = 'https://models.example.test'
/** Float dust of a few hundred additions, far below a billable amount. */
export const DUST_USD = 1e-9

export const profile = (over: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile => ({
  id: 'cheap',
  name: 'cheap',
  endpoint: `${ORIGIN}/v1`,
  model: 'priced-model',
  protocol: 'responses',
  key: 'inert-budget-fixture-key',
  enabled: true,
  priority: 100,
  contextWindow: 128_000,
  maxTokens: 2_000,
  thinkingLevel: 'off',
  roleAffinity: 'any',
  inputCostPerMtok: 1,
  cachedInputCostPerMtok: 0.1,
  outputCostPerMtok: 10,
  retention: 'none',
  region: 'any',
  healthState: 'closed',
  cooldownUntil: null,
  lastError: null,
  ...over,
})

export type Answer =
  | { readonly kind: 'served'; readonly shareOfMost?: number }
  | { readonly kind: 'cut' }
  | { readonly kind: 'http_error' }
  /** Ended by the provider's content filter before any output. */
  | { readonly kind: 'filtered' }
  /** Under way until the test ends: a process that died here never learns the charge. */
  | { readonly kind: 'never_ends' }

const sse = (events: readonly Record<string, unknown>[]): string =>
  events.map(e => `event: ${String(e.type)}\ndata: ${JSON.stringify(e)}\n\n`).join('')

/** A provider that charges the most each request allows, times
 * `priceFactor` for an upstream dearer than the profile says. */
export function billingProvider(
  answerOf: (n: number, url: string) => Answer,
  priceFactor: () => number = () => 1,
) {
  const bill = { usd: 0, calls: 0, atOnce: 0, mostAtOnce: 0 }
  const fetchSeam: typeof fetch = async (input, init) => {
    const n = (bill.calls += 1)
    const answer = answerOf(n, String(input))
    const body = String(init?.body)
    const { max_output_tokens: maxOutput } = JSON.parse(body) as { max_output_tokens: number }
    // 1.25 = the cache-write rate of a profile that states none.
    const mostUsd = ((Buffer.byteLength(body) * 1.25 + maxOutput * 10) / 1e6) * priceFactor()
    bill.atOnce += 1
    bill.mostAtOnce = Math.max(bill.mostAtOnce, bill.atOnce)
    try {
      await new Promise(resolve => setTimeout(resolve, 5))
      if (answer.kind === 'http_error')
        return Response.json({ error: { message: 'upstream failed' } }, { status: 500 })
      const usd = answer.kind === 'served' ? mostUsd * (answer.shareOfMost ?? 1) : mostUsd
      bill.usd += usd
      if (answer.kind === 'never_ends') await new Promise(() => undefined)
      const text = { type: 'output_text', text: 'done', annotations: [] }
      const item = { type: 'message', id: `m${n}`, role: 'assistant', content: [text] }
      const head = [
        { type: 'response.created', response: { id: `r${n}` } },
        { type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } },
        { type: 'response.content_part.added', output_index: 0, item_id: item.id, part: text },
        { type: 'response.output_text.delta', output_index: 0, item_id: item.id, delta: 'done' },
      ]
      // It counts what it bills: every byte a token, and the share of the ceiling it charges for.
      const input_tokens = Buffer.byteLength(body)
      const output_tokens = Math.round(
        maxOutput * (answer.kind === 'served' ? (answer.shareOfMost ?? 1) : 1),
      )
      const total_tokens = input_tokens + output_tokens
      const usage = { input_tokens, output_tokens, total_tokens, cost: usd }
      const tail = [
        { type: 'response.output_item.done', output_index: 0, item },
        {
          type: 'response.completed',
          response: { id: `r${n}`, status: 'completed', output: [item], usage },
        },
      ]
      const filtered = {
        ...{ id: `r${n}`, status: 'incomplete', output: [], usage },
        incomplete_details: { reason: 'content_filter' },
      }
      const events = {
        ...{ served: [...head, ...tail], cut: head, never_ends: head },
        filtered: [head[0], { type: 'response.incomplete', response: filtered }],
      }[answer.kind]
      return new Response(sse(events), {
        headers: { 'content-type': 'text/event-stream' },
      })
    } finally {
      bill.atOnce -= 1
    }
  }
  return { bill, seams: { fetch: fetchSeam } }
}

export async function runWith(t: TestContext, budgetUsd: number) {
  const dir = storeScratchDir('kovo-hard-budget-')
  const storage = openPrimedStore(dir)
  const { runId } = await setupApprovedRun(storage, { budgetUsd })
  t.after(() => {
    disposeRunScope(runId)
    if (storage.client.isOpen) storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, storage, runId }
}

export function driverOn(
  storage: Store,
  runId: string,
  seams: { fetch: typeof fetch },
  pool: readonly ResolvedModelProfile[] = [profile()],
  part: LlmSpendPart = 'main',
) {
  const metrics: V9LiveMetrics = {
    ...{ probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0 },
    ...{ startedAt: Date.now(), terminationReason: 'completed' },
  }
  const { signal } = new AbortController()
  const deadlineMs = Date.now() + 600_000
  const limits = { signal, storage, runtime: liveHostRuntime }
  const own = { runtime: liveHostRuntime, storage, run: storage.run(runId), metrics }
  const driver = createV9TurnDriver({
    ...{ ...own, signal, providerSeams: seams, pool, secrets: [] },
    ...{ horizon: testRunHorizon(deadlineMs), substrate: createTurnDriverSubstrate(own, part) },
    maxTransportRetries: 0,
    checkRunLimit: () => checkRunLimit(limits, runId, metrics, deadlineMs),
    assertRunLimit: () => assertRunLimit(limits, runId, metrics, deadlineMs),
  })
  /** The next turn of a conversation: `served`, `refused` (its most no longer fits) or `failed` (the provider). */
  const say = async (
    branchId: string,
    messages: readonly { readonly role: string; readonly content: string }[],
  ): Promise<'served' | 'refused' | 'failed'> => {
    const request = {
      ...{ asset: { assetId: 'a' }, branchId, turn: 0, toolNames: [], role: 'tactical' },
      messages,
    } as unknown as Option7TurnRequest
    const result = await driver(request).catch(() => null)
    if (result === null) return 'failed' // nothing typed explains it
    if (!isErr(result)) return 'served'
    return result.error.kind === 'provider_failed' ? 'failed' : 'refused'
  }
  /** A conversation of one turn. */
  const turn = (branchId: string, chars = 1_000) =>
    say(branchId, [
      { role: 'system', content: 'Verify the operation.' },
      { role: 'user', content: 'x'.repeat(chars) },
    ])
  return { turn, say, metrics }
}
