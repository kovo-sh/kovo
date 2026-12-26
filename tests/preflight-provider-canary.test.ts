/**
 * preflight-provider-canary: hermetic, $0-LLM coverage of the live all-provider canary. Fake SSE `fetch` seams stand in
 * for the providers, but every call still goes through the production `runtime/llm/provider.ts` `provider()` (pi-ai
 * protocol serializers + typed failure classifier), so the captured request bodies prove the real serializer output.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { classifyProviderFailure } from '../src/server/runtime/llm/provider.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { withAdjacentToolOutputs } from '../src/server/runtime/llm/responses-grouped-tool-replay.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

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

/** HTTP 200 `text/event-stream; charset=utf-8` reply carrying `frames` (gateway-style extra response fields included). */
const sse200 = (frames: Rec[]) =>
  new Response(sse(frames), {
    status: 200,
    headers: { 'content-type': 'text/event-stream; charset=utf-8' },
  })

const gatewayResponse = (status: string, extra: Rec = {}) => ({
  id: 'resp_gw',
  object: 'response',
  status,
  error: null,
  content_filters: null,
  prompt_filter_results: [],
  moderation: null,
  parallel_tool_calls: false,
  reasoning: { context: null, effort: null, summary: null },
  output: [],
  ...extra,
})

/** The exact in-stream rejection frame a chat-translating `responses` gateway sends on HTTP 200. */
const IN_STREAM_REJECTION = [
  { type: 'response.created', response: gatewayResponse('in_progress'), sequence_number: 0 },
  { type: 'response.in_progress', response: gatewayResponse('in_progress'), sequence_number: 1 },
  {
    type: 'error',
    error: {
      type: 'invalid_request_error',
      code: null,
      message: 'Please check your inputs',
      param: null,
    },
    sequence_number: 2,
  },
]

/**
 * Wire-faithful model of a chat-translating `responses` gateway: HTTP 400 `Unsupported parameter: 'reasoning.effort'`
 * while the body carries reasoning knobs; HTTP 200 + in-stream `invalid_request_error` for a grouped parallel tool
 * replay (two adjacent `function_call` items); otherwise a full `response.created` -> `response.completed` stream.
 */
function gatewayAnswer(body: Rec): Response {
  if (body.reasoning || body.include) {
    return new Response(
      JSON.stringify({
        error: {
          message: "Unsupported parameter: 'reasoning.effort' is not supported with this model.",
          type: 'invalid_request_error',
          param: 'reasoning.effort',
          code: 'unsupported_parameter',
        },
      }),
      { status: 400, headers: { 'content-type': 'application/json' } },
    )
  }
  const types = (body.input as Rec[]).map(it => it.type)
  if (types.some((t, i) => t === 'function_call' && types[i + 1] === 'function_call'))
    return sse200(IN_STREAM_REJECTION)
  const done = { type: 'message', id: 'm1', role: 'assistant', status: 'completed' }
  return sse200([
    { type: 'response.created', response: gatewayResponse('in_progress'), sequence_number: 0 },
    { type: 'response.in_progress', response: gatewayResponse('in_progress'), sequence_number: 1 },
    ...SSE_OK.responses.slice(0, 3).map((f, i) => ({ ...f, sequence_number: i + 2 })),
    {
      type: 'response.completed',
      response: gatewayResponse('completed', {
        output: [{ ...done, content: [{ type: 'output_text', text: 'ok', annotations: [] }] }],
        usage: { input_tokens: 3, output_tokens: 1, total_tokens: 4 },
      }),
      sequence_number: 5,
    },
  ])
}

describe('preflight-provider-canary: 2xx stream failures are typed, never http_200', () => {
  const seamInvoke = (answer: (body: Rec) => Response, sent: Rec[] = []) =>
    invokeVia(async (_url: unknown, init: RequestInit = {}) => {
      const body = JSON.parse(String(init.body))
      sent.push(body)
      return answer(body)
    })
  const run = async (name: string, answer: (body: Rec) => Response, sent: Rec[] = []) =>
    (
      await canary.runProviderCanary({
        profiles: [profile(name, 'responses')],
        invoke: seamInvoke(answer, sent),
        deadlineMs: 4_000,
      })
    )[0]

  it('an HTTP 200 stream carrying an in-stream schema rejection is ok:false status:200 request_rejected', async () => {
    const row = await run('instream', () => sse200(IN_STREAM_REJECTION))
    assert.deepEqual([row.ok, row.status, row.errorCode], [false, 200, 'request_rejected'])
  })

  it('an HTTP 200 stream with an unexpected or unparseable event shape is never http_200', async () => {
    for (const body of ['data: {"hello":"world"}\n\ndata: [DONE]\n\n', 'data: {not json\n\n']) {
      const row = await run(
        'shape',
        () =>
          new Response(body, {
            status: 200,
            headers: { 'content-type': 'text/event-stream; charset=utf-8' },
          }),
      )
      assert.equal(row.ok, false)
      assert.equal(row.errorCode, 'stream_drop', body)
    }
    // An untyped failure on a 2xx exchange (no transport kind survived) is `invalid_response_shape`.
    const untyped = await canary.runProviderCanary({
      profiles: [profile('untyped', 'responses')],
      invoke: () => Promise.reject(Object.assign(new Error('bad body'), { status: 200 })),
    })
    assert.deepEqual([untyped[0].status, untyped[0].errorCode], [200, 'invalid_response_shape'])
  })

  it('sanitizeCanaryError and the shared classifier never yield http_2xx', () => {
    const p = profile('alpha', 'responses')
    for (const status of [200, 201, 204, 299]) {
      const { errorCode } = canary.sanitizeCanaryError({ status }, p)
      assert.equal(errorCode, 'invalid_response_shape')
      assert.equal(
        classifyProviderFailure('Please check your inputs', { status })?.kind,
        'stream_drop',
      )
    }
    assert.equal(
      canary.sanitizeCanaryError({ status: 200, kind: 'stream_drop' }, p).errorCode,
      'stream_drop',
    )
    assert.equal(canary.sanitizeCanaryError({ status: 404 }, p).errorCode, 'http_404')
  })

  const callOrder = (body: Rec) =>
    body.input
      .filter((it: Rec) => it.call_id)
      .map((it: Rec) => `${it.type === 'function_call' ? 'fc' : 'out'}:${it.call_id.slice(-1)}`)
  const GROUPED = ['fc:1', 'fc:2', 'out:1', 'out:2']
  const INTERLEAVED = ['fc:1', 'out:1', 'fc:2', 'out:2']

  it('the gateway wire shape (reasoning 400 -> grouped replay rejected in-stream) now passes end to end', async () => {
    const sent: Rec[] = []
    const row = await run('gateway', gatewayAnswer, sent)
    assert.deepEqual([row.ok, row.status, row.errorCode, row.multiToolOk], [true, 200, null, true])
    assert.deepEqual(
      sent.map(b => [Boolean(b.reasoning), callOrder(b)]),
      [
        [true, GROUPED], // HTTP 400 reasoning.effort unsupported
        [false, GROUPED], // HTTP 200 + in-stream invalid_request_error
        [false, INTERLEAVED], // accepted
      ],
    )
    // The pair is learned: the next call goes out reasoning-less and interleaved in one request.
    const again: Rec[] = []
    assert.equal((await run('gateway', gatewayAnswer, again)).ok, true)
    assert.deepEqual(
      again.map(b => [Boolean(b.reasoning), callOrder(b)]),
      [[false, INTERLEAVED]],
    )
  })

  it('backends that accept grouped replays keep the grouped wire; other in-stream errors never retry', async () => {
    const sent: Rec[] = []
    assert.equal((await run('grouped-ok', () => sse200(SSE_OK.responses), sent)).ok, true)
    assert.deepEqual(sent.map(callOrder), [GROUPED])
    const serverError = [
      IN_STREAM_REJECTION[0]!,
      { type: 'error', error: { type: 'server_error', code: 'server_error', message: 'x' } },
    ]
    const failed: Rec[] = []
    const row = await run('server-error', () => sse200(serverError), failed)
    assert.deepEqual([row.ok, row.status, row.errorCode], [false, 200, 'server'])
    assert.deepEqual(failed.map(callOrder), [GROUPED])
    // A pair that still rejects the interleaved replay surfaces the typed failure after exactly one retry.
    const rejected: Rec[] = []
    const stuck = await run('stuck', () => sse200(IN_STREAM_REJECTION), rejected)
    assert.deepEqual([stuck.ok, stuck.status, stuck.errorCode], [false, 200, 'request_rejected'])
    assert.deepEqual(rejected.map(callOrder), [GROUPED, INTERLEAVED])
  })
})

describe('withAdjacentToolOutputs (responses input order)', () => {
  const fc = (id: string) => ({ type: 'function_call', call_id: id, name: 'n', arguments: '{}' })
  const out = (id: string) => ({ type: 'function_call_output', call_id: id, output: 'x' })
  const msg = { role: 'user', content: 'hi' }
  const order = (p: Rec) =>
    p.input.map((it: Rec) =>
      it.type ? `${it.type === 'function_call' ? 'fc' : 'out'}:${it.call_id}` : 'msg',
    )

  it('interleaves each grouped block (any result order), keeping unmatched outputs after the block', () => {
    const payload = {
      input: [msg, fc('a'), fc('b'), out('b'), out('a'), out('z'), msg, fc('c'), out('c')],
    }
    const next = withAdjacentToolOutputs('responses', payload)
    assert.notEqual(next, payload)
    assert.deepEqual(order(next), [
      'msg',
      'fc:a',
      'out:a',
      'fc:b',
      'out:b',
      'out:z',
      'msg',
      'fc:c',
      'out:c',
    ])
    assert.equal(payload.input.length, 9, 'input not mutated')
  })

  it('returns the same object when nothing moves or the protocol carries no input items', () => {
    for (const input of [[msg, fc('a'), out('a'), fc('b'), out('b')], [fc('a'), fc('b')], [msg]]) {
      const payload = { input }
      assert.equal(withAdjacentToolOutputs('responses', payload), payload)
    }
    const grouped = { input: [fc('a'), fc('b'), out('a'), out('b')] }
    assert.equal(withAdjacentToolOutputs('chat-completions', grouped), grouped)
    assert.equal(withAdjacentToolOutputs('messages', grouped), grouped)
  })
})

describe('preflight-provider-canary CLI (real process, loopback gateway)', () => {
  it('passes the gateway wire shape and reports a typed in-stream failure as request_rejected, never http_200', async t => {
    let rejectAll = false
    const { port } = await listenDisposable(t, (req, res) => {
      let raw = ''
      req.on('data', chunk => (raw += chunk))
      req.on('end', async () => {
        const reply = rejectAll ? sse200(IN_STREAM_REJECTION) : gatewayAnswer(JSON.parse(raw))
        res.writeHead(reply.status, { 'content-type': reply.headers.get('content-type')! })
        res.end(await reply.text())
      })
    })
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-canary-gw-'))
    const prevLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
    process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
    try {
      const store = new Store(dataDir, { autoRecover: false })
      try {
        await saveModelProfile(
          {
            name: 'Gateway',
            endpoint: `http://127.0.0.1:${port}/openai/v1`,
            model: 'gateway-model',
            protocol: 'responses',
            key: SECRET,
            priority: 100,
            contextWindow: 128_000,
            inputCostPerMtok: 0,
            cachedInputCostPerMtok: 0,
            outputCostPerMtok: 0,
          },
          store,
          { skipConnectionCheck: true },
        )
      } finally {
        store.close()
      }
      const runCli = () =>
        new Promise<{ code: number | null; stdout: string; stderr: string }>(done => {
          const { child } = spawnDisposable(
            t,
            process.execPath,
            [join(REPO_ROOT, 'scripts/preflight-provider-canary.mjs'), '--json'],
            { env: { ...process.env, KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_MODEL: '1' } },
          )
          let stdout = ''
          let stderr = ''
          child.stdout!.on('data', d => (stdout += d))
          child.stderr!.on('data', d => (stderr += d))
          child.on('close', code => done({ code, stdout, stderr }))
        })
      const pass = await runCli()
      assert.equal(pass.code, 0, pass.stderr)
      const passRow = JSON.parse(pass.stdout).rows[0]
      assert.deepEqual([passRow.ok, passRow.status, passRow.multiToolOk], [true, 200, true])

      rejectAll = true
      const fail = await runCli()
      assert.equal(fail.code, 1)
      const failRow = JSON.parse(fail.stdout).rows[0]
      assert.deepEqual(
        [failRow.ok, failRow.status, failRow.errorCode],
        [false, 200, 'request_rejected'],
      )
      assert.match(
        fail.stderr,
        /FAIL Gateway provider=127\.0\.0\.1 status=200 error\.code=request_rejected/,
      )
      assert.ok(!(pass.stdout + pass.stderr + fail.stdout + fail.stderr).includes(SECRET))
    } finally {
      if (prevLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
      else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocal
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})
