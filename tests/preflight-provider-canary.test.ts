/**
 * preflight-provider-canary: hermetic, $0-LLM coverage of the live all-provider canary. Fake SSE `fetch` seams stand in
 * for the providers, but every call still goes through the production `runtime/llm/provider.ts` `provider()` (pi-ai
 * protocol serializers + typed failure classifier), so the captured request bodies prove the real serializer output.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
type Protocol = 'responses' | 'chat-completions' | 'messages'
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const canary = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/preflight-provider-canary.mjs')).href
)) as Rec

const SECRET = 'sk-or-v1-canarySECRET0123456789abcdef0123456789'
const profile = (name: string, protocol: Protocol, key = SECRET) => ({
  id: `profile-${name}`,
  name,
  endpoint: `https://${name}.example.test/api/v1`,
  model: `vendor/${name}-model`,
  protocol,
  key,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
})

/** Minimal successful SSE reply ("ok") per wire protocol. */
const SSE_OK: Record<Protocol, Rec[]> = {
  responses: [
    {
      type: 'response.output_item.added',
      output_index: 0,
      item: { type: 'message', id: 'm1', role: 'assistant', content: [] },
    },
    { type: 'response.output_text.delta', output_index: 0, delta: 'ok' },
    {
      type: 'response.output_item.done',
      output_index: 0,
      item: {
        type: 'message',
        id: 'm1',
        role: 'assistant',
        content: [{ type: 'output_text', text: 'ok' }],
      },
    },
    {
      type: 'response.completed',
      response: { status: 'completed', usage: { input_tokens: 3, output_tokens: 1 } },
    },
  ],
  'chat-completions': [
    { choices: [{ index: 0, delta: { role: 'assistant', content: 'ok' } }] },
    {
      choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
      usage: { prompt_tokens: 3, completion_tokens: 1 },
    },
  ],
  messages: [
    {
      type: 'message_start',
      message: {
        id: 'm1',
        role: 'assistant',
        content: [],
        usage: { input_tokens: 3, output_tokens: 0 },
      },
    },
    { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
    { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'ok' } },
    { type: 'content_block_stop', index: 0 },
    { type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 1 } },
    { type: 'message_stop' },
  ],
}

const sse = (frames: Rec[]) =>
  frames.map(f => `${f.type ? `event: ${f.type}\n` : ''}data: ${JSON.stringify(f)}\n\n`).join('') +
  'data: [DONE]\n\n'

type Answer = { status: number; body?: Rec; protocol?: Protocol }

/** Fake provider farm keyed by endpoint host: records parsed request bodies, answers per host (SSE on 200). */
function farm(answers: Record<string, Answer>) {
  const sent: { host: string; body: Rec }[] = []
  let inFlight = 0
  let maxInFlight = 0
  const fetchImpl = async (url: string | URL | Request, init: RequestInit = {}) => {
    const host = new URL(url instanceof Request ? url.url : String(url)).hostname.split('.')[0]!
    sent.push({ host, body: JSON.parse(String(init.body)) })
    inFlight += 1
    maxInFlight = Math.max(maxInFlight, inFlight)
    await new Promise(r => setTimeout(r, 20))
    inFlight -= 1
    const a = answers[host]!
    if (a.status === 200) {
      return new Response(sse(SSE_OK[a.protocol ?? 'responses']), {
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
      })
    }
    return new Response(JSON.stringify(a.body ?? {}), {
      status: a.status,
      headers: { 'content-type': 'application/json' },
    })
  }
  return { sent, fetchImpl, maxInFlight: () => maxInFlight }
}

const invokeVia = (fetchImpl: unknown) =>
  canary.productionInvoke({ testSeams: { fetch: fetchImpl }, transportRetryBaseMs: 0 })

describe('preflight-provider-canary', () => {
  it('checks every enabled profile in parallel and passes on the top-priority profile', async () => {
    const f = farm({
      alpha: { status: 200, protocol: 'responses' },
      beta: { status: 200, protocol: 'chat-completions' },
      gamma: { status: 200, protocol: 'messages' },
    })
    const profiles = [
      profile('alpha', 'responses'),
      profile('beta', 'chat-completions'),
      profile('gamma', 'messages'),
    ]
    const rows = await canary.runProviderCanary({ profiles, invoke: invokeVia(f.fetchImpl) })
    assert.deepEqual(
      rows.map((r: Rec) => [r.profile, r.rank, r.status, r.multiToolOk, r.errorCode]),
      [
        ['alpha', 1, 200, true, null],
        ['beta', 2, 200, true, null],
        ['gamma', 3, 200, true, null],
      ],
    )
    assert.equal(f.maxInFlight(), 3, 'all profiles in flight at once')
    assert.equal(canary.canaryVerdict(rows).pass, true)
    assert.match(
      canary.formatCanaryTable(rows),
      /^PROFILE\s+PRIO\s+STATUS\s+LATENCY_MS\s+MULTI_TOOL_OK\s+ERROR_CODE/,
    )
  })

  it('sends the two-call replay + reasoning knob through the production provider wire for each protocol', async () => {
    const f = farm({
      alpha: { status: 200, protocol: 'responses' },
      beta: { status: 200, protocol: 'chat-completions' },
    })
    const rows = await canary.runProviderCanary({
      profiles: [profile('alpha', 'responses'), profile('beta', 'chat-completions')],
      invoke: invokeVia(f.fetchImpl),
    })
    const resp = f.sent.find(s => s.host === 'alpha')!.body
    assert.deepEqual(
      resp.input
        .filter((it: Rec) => it.type?.startsWith('function_call'))
        .map((it: Rec) => `${it.type}:${it.call_id}`)
        .sort(),
      [
        'function_call:call_canary_1',
        'function_call:call_canary_2',
        'function_call_output:call_canary_1',
        'function_call_output:call_canary_2',
      ],
    )
    assert.equal(resp.reasoning.effort, 'low')
    assert.deepEqual(
      resp.tools.map((t: Rec) => t.name),
      ['canary_echo', 'canary_sum'],
    )
    assert.equal(rows[0].multiToolOk, true)
    assert.equal(rows[0].wireOrder.length, 4)
    const chat = f.sent.find(s => s.host === 'beta')!.body
    assert.deepEqual(
      chat.messages.slice(1).map((m: Rec) => m.role),
      ['user', 'assistant', 'tool', 'tool'],
    )
    assert.equal(chat.reasoning_effort, 'low')
    assert.deepEqual(rows[1].wireOrder, [
      'fc:call_canary_1',
      'fc:call_canary_2',
      'out:call_canary_1',
      'out:call_canary_2',
    ])
    assert.equal(rows[1].multiToolOk, true)
    assert.ok(!JSON.stringify(f.sent).includes(SECRET), 'key never in a request body')
  })

  it('flags dropped, duplicated, or call-preceding tool outputs and a missing reasoning knob as wire mismatches', () => {
    const req = canary.buildCanaryRequest()
    const fc = (id: string) => ({ type: 'function_call', call_id: id, name: 'n', arguments: '{}' })
    const out = (id: string) => ({ type: 'function_call_output', call_id: id, output: 'x' })
    const payload = (input: Rec[], effort: string | null = 'low') => ({
      input,
      tools: [{}, {}],
      ...(effort ? { reasoning: { effort } } : {}),
    })
    const [c1, c2] = ['call_canary_1', 'call_canary_2']
    const check = (p: Rec) => canary.checkMultiToolWire('responses', p, req).ok
    assert.equal(check(payload([fc(c1), out(c1), fc(c2), out(c2)])), true, 'interleaved')
    assert.equal(
      check(payload([fc(c1), fc(c2), out(c2), out(c1)])),
      true,
      'grouped, any result order',
    )
    assert.equal(check(payload([fc(c1), fc(c2), out(c1)])), false, 'dropped output')
    assert.equal(
      check(payload([fc(c1), out(c1), out(c1), fc(c2), out(c2)])),
      false,
      'duplicate output',
    )
    assert.equal(
      check(payload([out(c1), fc(c1), fc(c2), out(c2)])),
      false,
      'output before its call',
    )
    assert.equal(check(payload([fc(c2), fc(c1), out(c1), out(c2)])), false, 'reordered calls')
    assert.equal(check(payload([fc(c1), out(c1), fc(c2), out(c2)], null)), false, 'no reasoning')
    assert.equal(
      canary.checkMultiToolWire('chat-completions', { ...payload([]), messages: [] }, req).ok,
      false,
    )
  })

  for (const [status, body, code] of [
    [400, { error: { type: 'invalid_request_error', code: 'invalid_value' } }, 'http_400'],
    [402, { error: { code: 402, message: `Insufficient credits for key ${SECRET}` } }, 'quota'],
    [403, { error: { type: 'permission_error', code: 'plan_ended' } }, 'auth'],
    [429, { error: { type: 'rate_limit_error', code: 'rate_limited' } }, 'rate_limited'],
  ] as const) {
    it(`surfaces HTTP ${status} as provider + status + error.code without leaking the key`, async () => {
      const f = farm({
        alpha: { status, body },
        beta: { status: 200, protocol: 'chat-completions' },
      })
      const rows = await canary.runProviderCanary({
        profiles: [profile('alpha', 'responses'), profile('beta', 'chat-completions')],
        invoke: invokeVia(f.fetchImpl),
      })
      assert.deepEqual(
        [rows[0].ok, rows[0].status, rows[0].errorCode, rows[0].multiToolOk],
        [false, status, code, false],
      )
      assert.equal(rows[1].ok, true)
      const top = canary.canaryVerdict(rows)
      assert.equal(top.pass, false)
      assert.deepEqual(canary.formatFailures(top.failing), [
        `FAIL alpha provider=alpha.example.test status=${status} error.code=${code}`,
      ])
      // A failing lower-priority profile never fails the canary (only the top-priority profile gates).
      const swapped = await canary.runProviderCanary({
        profiles: [profile('beta', 'chat-completions'), profile('alpha', 'responses')],
        invoke: invokeVia(f.fetchImpl),
      })
      assert.equal(canary.canaryVerdict(swapped).pass, true)
      const printed =
        JSON.stringify(rows) + canary.formatCanaryTable(rows) + canary.formatFailures(top.failing)
      assert.ok(!printed.includes(SECRET) && !printed.includes('canarySECRET'), 'key never printed')
      assert.doesNotMatch(printed, /Insufficient credits|authorization|Bearer/i)
    })
  }

  it('maps transport failures, deadlines and non-HTTP errors to stable codes; masks key-shaped tokens', async () => {
    const p = profile('alpha', 'responses')
    const rows = await canary.runProviderCanary({
      profiles: [p, profile('beta', 'responses'), profile('gamma', 'responses')],
      deadlineMs: 50,
      invoke: (prof: Rec) => {
        if (prof.name === 'alpha')
          return Promise.reject(Object.assign(new Error(`connect ${SECRET}`), { status: 0 }))
        if (prof.name === 'beta') return new Promise(() => {})
        throw new TypeError(`bad ${SECRET}`)
      },
    })
    assert.deepEqual(
      rows.map((r: Rec) => [r.status, r.errorCode]),
      [
        [0, 'transport_failure'],
        [null, 'deadline_exceeded'],
        [null, 'TypeError'],
      ],
    )
    assert.ok(!JSON.stringify(rows).includes(SECRET))
    const leaky = Object.assign(new Error('x'), { status: 401, kind: SECRET })
    assert.equal(canary.sanitizeCanaryError(leaky, p).errorCode, '<redacted>')
    const egress = new Error(
      `Connection error.: Plaintext HTTP egress to ${SECRET} (scheme_blocked)`,
    )
    assert.deepEqual(canary.sanitizeCanaryError(Object.assign(egress, { status: 0 }), p), {
      status: 0,
      errorCode: 'scheme_blocked',
    })
    assert.equal(
      canary.sanitizeCanaryError(Object.assign(new Error('x'), { status: 500 }), p).errorCode,
      'http_500',
    )
  })

  it('main(): --json report, exit 0/1, no profiles fails closed, usage errors exit 2', async () => {
    const logs: string[] = []
    const origLog = console.log
    const origErr = console.error
    console.log = (...a: unknown[]) => void logs.push(a.join(' '))
    console.error = (...a: unknown[]) => void logs.push(a.join(' '))
    try {
      const f = farm({
        alpha: { status: 402, body: { error: { code: 402 } } },
        beta: { status: 200, protocol: 'chat-completions' },
      })
      const deps = {
        resolveProfiles: () => [profile('alpha', 'responses'), profile('beta', 'chat-completions')],
        invoke: invokeVia(f.fetchImpl),
      }
      assert.equal(await canary.main(['--json', '--data-dir', '/nonexistent'], deps), 1)
      const report = JSON.parse(logs[0]!)
      assert.equal(report.schema, 'kovo.preflight-canary/v1')
      assert.equal(report.reason, 'required_profile_failed')
      assert.equal(logs[1], 'FAIL alpha provider=alpha.example.test status=402 error.code=quota')
      assert.equal(
        await canary.main(['--data-dir', '/nonexistent'], { ...deps, resolveProfiles: () => [] }),
        1,
      )
      assert.equal(await canary.main(['--bogus'], deps), 2)
      assert.equal(await canary.main(['--require-all'], deps), 2)
      logs.length = 0
      const okDeps = { ...deps, resolveProfiles: () => [profile('beta', 'chat-completions')] }
      assert.equal(await canary.main(['--data-dir', '/nonexistent'], okDeps), 0)
      assert.equal(logs.at(-1), 'PASS')
      assert.ok(!logs.join('\n').includes(SECRET))
    } finally {
      console.log = origLog
      console.error = origErr
    }
  })
})

describe('preflight-provider-canary CLI (real process)', () => {
  it('rejects the retired --require-all flag with usage exit 2 before any provider call', () => {
    const r = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/preflight-provider-canary.mjs'), '--require-all'],
      { encoding: 'utf8', timeout: 15_000, env: { ...process.env, KOVO_DATA_DIR: '/nonexistent' } },
    )
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /unknown argument: --require-all/)
  })
})
