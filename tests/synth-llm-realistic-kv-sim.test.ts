/**
 * Synth-LLM realistic-KV wire simulation ($0 LLM, 127.0.0.1 only).
 *
 *   1. Prefix-block caching: append-only sessions reuse >= 85% of input; a periodically rewritten early item collapses it.
 *   2. Anthropic breakpoint caching: a breakpoint on the stable prefix reads cache; one on an ephemeral trailing item
 *      never does.
 *   3. A simulated 32K context window returns a realistic HTTP 400 overflow the product classifies as `context_overflow`.
 * The arbitrary-caps render audit lives in `synth-llm-render-audit.test.ts` (a repo-wide scan, kept out of this sim).
 */
import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import type { SynthPolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import type { JsonRecord, SynthKvConfig } from '../scripts/lib/synth-llm/types.ts'

const ack: SynthPolicy = {
  id: 'scripted',
  plan: () => ({ kind: 'text', text: 'ack', label: 'kv:ack' }),
}
const TOOLS = [
  { type: 'function', name: 'read_file', parameters: { type: 'object', properties: {} } },
]
const filler = (seed: number, chars: number): string =>
  Array.from({ length: Math.ceil(chars / 16) }, (_, i) => `r${seed}_${i}_xxxxxxxx`)
    .join(' ')
    .slice(0, chars)

let server: SynthLlmServer
let n = 0
before(async () => {
  server = await createSynthLlmServer()
})
after(async () => {
  await server.close()
})

function session(kv: boolean | SynthKvConfig): { sid: string; url: string } {
  const sid = `kv-${++n}`
  server.registerSession(sid, { policy: ack, seed: sid, realisticKv: kv })
  return { sid, url: `${server.baseUrlFor(sid)}/responses` }
}

async function post(
  url: string,
  input: JsonRecord[],
): Promise<{ status: number; json: JsonRecord }> {
  const body = {
    model: 'kovo-synth',
    instructions: filler(0, 4000),
    tools: TOOLS,
    input,
    stream: false,
  }
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-session-id': 'kv-sim' },
    body: JSON.stringify(body),
  })
  return { status: res.status, json: (await res.json()) as JsonRecord }
}

function turnItems(t: number, mutate?: string): JsonRecord[] {
  return [
    { type: 'function_call', call_id: `c${t}`, name: 'read_file', arguments: `{"t":${t}}` },
    { type: 'function_call_output', call_id: `c${t}`, output: mutate ?? filler(t, 3000) },
  ]
}

async function prefixRun(mutateEvery: number | null): Promise<number> {
  const { sid, url } = session(true)
  const history: JsonRecord[] = [{ role: 'user', content: 'audit the authorized target' }]
  for (let t = 0; t < 30; t++) {
    history.push(...turnItems(t))
    if (mutateEvery !== null && t > 0 && t % mutateEvery === 0) {
      history[2] = { type: 'function_call_output', call_id: 'c0', output: filler(1000 + t, 3000) }
    }
    const res = await post(url, history)
    assert.equal(res.status, 200)
  }
  const kv = server.getTelemetry(sid).kv!
  assert.equal(kv.requests, 30)
  return kv.cachedInputTokens / kv.inputTokens
}

test('prefix-block caching: append-only sessions reach >= 0.85 hit rate; rewriting messages[2] collapses it', async () => {
  const appendOnly = await prefixRun(null)
  assert.ok(appendOnly >= 0.85, `append-only hit rate ${appendOnly}`)
  const mutated = await prefixRun(4)
  assert.ok(mutated < appendOnly - 0.15, `mutated hit rate ${mutated} vs ${appendOnly}`)
})

test('prefix-block caching floors reuse to 64-token blocks and reports it as OpenAI cached_tokens', async () => {
  const { url } = session({ mode: 'prefix-block', blockTokens: 64 })
  const history: JsonRecord[] = [{ role: 'user', content: 'go' }, ...turnItems(0)]
  await post(url, history)
  const res = await post(url, [...history, ...turnItems(1)])
  const usage = res.json.usage as JsonRecord
  const cached = Number((usage.input_tokens_details as JsonRecord).cached_tokens)
  assert.ok(cached > 0 && cached % 64 === 0, `cached ${cached}`)
  assert.ok(cached <= Number(usage.input_tokens))
  assert.equal(usage.cache_read_input_tokens, undefined, 'prefix mode keeps the OpenAI wire shape')
})

test('legacy sessions without realisticKv keep the deterministic stub usage', async () => {
  const sid = `kv-${++n}`
  server.registerSession(sid, { policy: ack, seed: sid })
  const res = await post(`${server.baseUrlFor(sid)}/responses`, [{ role: 'user', content: 'go' }])
  const usage = res.json.usage as JsonRecord
  assert.equal(usage.input_tokens, 120)
  assert.deepEqual(usage.input_tokens_details, { cached_tokens: 0 })
  assert.equal(server.getTelemetry(sid).kv, undefined)
})

const EPHEMERAL = { type: 'ephemeral' }

async function breakpointRun(onTrailing: boolean): Promise<{ reads: number[]; writes: number[] }> {
  const { url } = session(true)
  const stable: JsonRecord[] = [
    { role: 'user', content: filler(1, 6000) },
    { role: 'assistant', content: filler(2, 6000) },
  ]
  const reads: number[] = []
  const writes: number[] = []
  for (let t = 0; t < 6; t++) {
    const trailing: JsonRecord = {
      role: 'user',
      content: [{ type: 'input_text', text: `status tick ${t} ${filler(t, 400)}` }],
    }
    const input = onTrailing
      ? [
          ...stable,
          {
            ...trailing,
            content: [{ ...(trailing.content as JsonRecord[])[0], cache_control: EPHEMERAL }],
          },
        ]
      : [stable[0]!, { ...stable[1]!, cache_control: EPHEMERAL }, trailing]
    const res = await post(url, input)
    assert.equal(res.status, 200)
    const usage = res.json.usage as JsonRecord
    reads.push(Number(usage.cache_read_input_tokens))
    writes.push(Number(usage.cache_creation_input_tokens))
  }
  return { reads, writes }
}

test('anthropic breakpoints: stable-prefix breakpoint reads cache, ephemeral trailing breakpoint never does', async () => {
  const before = await breakpointRun(false)
  assert.equal(before.reads[0], 0)
  assert.ok(before.writes[0]! > 0)
  for (const r of before.reads.slice(1)) assert.ok(r > 0, `stable breakpoint reads ${before.reads}`)
  assert.ok(before.writes.slice(1).every(w => w === 0))
  const trailing = await breakpointRun(true)
  assert.ok(
    trailing.reads.every(r => r === 0),
    `trailing breakpoint reads ${trailing.reads}`,
  )
  assert.ok(trailing.writes.every(w => w > 0))
})

test('anthropic breakpoints: more than 4 cache_control blocks is a 400 invalid request', async () => {
  const { url } = session(true)
  const input = Array.from({ length: 5 }, (_, i) => ({
    role: 'user',
    content: `m${i}`,
    cache_control: EPHEMERAL,
  }))
  const res = await post(url, input)
  assert.equal(res.status, 400)
  assert.equal((res.json.error as JsonRecord).type, 'invalid_request_error')
})

test('contextWindowTokens = 32_000 returns HTTP 400 context overflow once exceeded', async () => {
  const { sid, url } = session({ contextWindowTokens: 32_000 })
  const small = await post(url, [{ role: 'user', content: filler(1, 20_000) }])
  assert.equal(small.status, 200)
  const big = await post(url, [{ role: 'user', content: filler(1, 140_000) }])
  assert.equal(big.status, 400)
  const err = big.json.error as JsonRecord
  assert.equal(err.code, 'context_length_exceeded')
  assert.equal(err.type, 'invalid_request_error')
  // The product's provider classifier maps this body to `context_overflow` (maximum context length phrasing).
  assert.match(String(err.message), /maximum context length is 32000 tokens/)
  const t = server.getTelemetry(sid)
  assert.equal(t.kv!.overflowErrors, 1)
  assert.equal(t.faultsByKind['kv:context_overflow'], 1)
})
