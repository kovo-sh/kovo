/**
 * preflight-provider-canary: hermetic, $0-LLM coverage of the live all-provider canary. Fake `fetchImpl`s stand in for
 * the providers, but every call still goes through the production `createOpenRouterLlmPort` + wire builders, so the
 * captured request bodies prove the real serializer output and the real upstream-error sanitizer.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const canary = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/preflight-provider-canary.mjs')).href
)) as Rec

const SECRET = 'sk-or-v1-canarySECRET0123456789abcdef0123456789'
const profile = (name: string, protocol: 'responses' | 'chat-completions', apiKey = SECRET) => ({
  name,
  endpoint: `https://${name}.example.test/api/v1`,
  model: `vendor/${name}-model`,
  protocol,
  apiKey,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
})

const OK_RESPONSES = {
  output: [{ type: 'message', content: [{ type: 'output_text', text: 'ok' }] }],
}
const OK_CHAT = {
  choices: [{ message: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }],
}

/** Fake provider farm keyed by endpoint host: records parsed request bodies + headers, answers per host. */
function farm(answers: Record<string, { status: number; body: Rec }>) {
  const sent: { host: string; body: Rec }[] = []
  let inFlight = 0
  let maxInFlight = 0
  const fetchImpl = async (url: string | URL, init: RequestInit = {}) => {
    const host = new URL(String(url)).hostname.split('.')[0]!
    sent.push({ host, body: JSON.parse(String(init.body)) })
    inFlight += 1
    maxInFlight = Math.max(maxInFlight, inFlight)
    await new Promise(r => setTimeout(r, 20))
    inFlight -= 1
    const a = answers[host]!
    return new Response(JSON.stringify(a.body), {
      status: a.status,
      headers: { 'content-type': 'application/json' },
    })
  }
  return { sent, fetchImpl, maxInFlight: () => maxInFlight }
}

const invokeVia = (fetchImpl: unknown) =>
  canary.productionInvoke({ fetchImpl, sleepMs: async () => {} })

describe('preflight-provider-canary', () => {
  it('checks every enabled profile in parallel and passes on the top-priority profile', async () => {
    const f = farm({
      alpha: { status: 200, body: OK_RESPONSES },
      beta: { status: 200, body: OK_CHAT },
      gamma: { status: 200, body: OK_RESPONSES },
    })
    const profiles = [
      profile('alpha', 'responses'),
      profile('beta', 'chat-completions'),
      profile('gamma', 'responses'),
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

  it('sends the interleaved [fc1, out1, fc2, out2] multi-tool turn through the production Responses wire', async () => {
    const f = farm({
      alpha: { status: 200, body: OK_RESPONSES },
      beta: { status: 200, body: OK_CHAT },
    })
    const rows = await canary.runProviderCanary({
      profiles: [profile('alpha', 'responses'), profile('beta', 'chat-completions')],
      invoke: invokeVia(f.fetchImpl),
    })
    const resp = f.sent.find(s => s.host === 'alpha')!.body
    assert.deepEqual(
      resp.input
        .filter((it: Rec) => it.type?.startsWith('function_call'))
        .map((it: Rec) => `${it.type}:${it.call_id}`),
      [
        'function_call:call_canary_1',
        'function_call_output:call_canary_1',
        'function_call:call_canary_2',
        'function_call_output:call_canary_2',
      ],
    )
    assert.equal(resp.reasoning.effort, 'low')
    assert.deepEqual(
      resp.tools.map((t: Rec) => t.name),
      ['canary_echo', 'canary_sum'],
    )
    assert.deepEqual(rows[0].wireOrder, [
      'fc:call_canary_1',
      'out:call_canary_1',
      'fc:call_canary_2',
      'out:call_canary_2',
    ])
    const chat = f.sent.find(s => s.host === 'beta')!.body
    assert.deepEqual(
      chat.messages.map((m: Rec) => m.role),
      ['system', 'user', 'assistant', 'tool', 'tool'],
    )
    assert.equal(rows[1].multiToolOk, true)
  })

  it('flags a grouped [fc1, fc2, out1, out2] Responses serialization as a multi-tool wire mismatch', () => {
    const p = profile('alpha', 'responses')
    assert.equal(canary.checkMultiToolWire(p, canary.buildCanaryRequest()).ok, true)
    const req = canary.buildCanaryRequest()
    // Results answering in reverse order must still pair by call_id (never grouped).
    const reordered = {
      ...req,
      messages: [...req.messages.slice(0, 3), req.messages[4], req.messages[3]],
    }
    assert.equal(canary.checkMultiToolWire(p, reordered).ok, true)
    const grouped = (prof: Rec, r: Rec) => {
      const payload = canary.serializeProductionPayload(prof, r)
      const calls = payload.input.filter((it: Rec) => it.type === 'function_call')
      const outs = payload.input.filter((it: Rec) => it.type === 'function_call_output')
      const rest = payload.input.filter((it: Rec) => !it.type?.startsWith('function_call'))
      return { ...payload, input: [...rest, ...calls, ...outs] }
    }
    const regressed = canary.checkMultiToolWire(p, req, grouped)
    assert.equal(regressed.ok, false)
    assert.deepEqual(regressed.order, [
      'fc:call_canary_1',
      'fc:call_canary_2',
      'out:call_canary_1',
      'out:call_canary_2',
    ])
    const effortless = { ...req, reasoningEffort: undefined }
    assert.equal(canary.checkMultiToolWire({ ...p, reasoningEffort: 'high' }, effortless).ok, false)
  })

  for (const [status, body, code] of [
    [
      400,
      { error: { type: 'invalid_request_error', code: 'invalid_value' } },
      'invalid_request_error/invalid_value',
    ],
    [402, { error: { code: 402, message: `Insufficient credits for key ${SECRET}` } }, '402'],
    [
      403,
      { error: { type: 'permission_error', code: 'plan_ended' } },
      'permission_error/plan_ended',
    ],
    [
      429,
      { error: { type: 'rate_limit_error', code: 'rate_limited' } },
      'rate_limit_error/rate_limited',
    ],
  ] as const) {
    it(`surfaces HTTP ${status} as provider + status + error.code without leaking the key`, async () => {
      const f = farm({ alpha: { status, body }, beta: { status: 200, body: OK_CHAT } })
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
    const leaky = new Error(`LLM upstream alpha rejected request with HTTP 401 (${SECRET})`)
    assert.equal(
      canary.sanitizeCanaryError(Object.assign(leaky, { status: 401 }), p).errorCode,
      '<redacted>',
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
        beta: { status: 200, body: OK_CHAT },
      })
      const deps = {
        resolveProfiles: () => [profile('alpha', 'responses'), profile('beta', 'chat-completions')],
        invoke: invokeVia(f.fetchImpl),
      }
      assert.equal(await canary.main(['--json', '--data-dir', '/nonexistent'], deps), 1)
      const report = JSON.parse(logs[0]!)
      assert.equal(report.schema, 'kovo.preflight-canary/v1')
      assert.equal(report.reason, 'required_profile_failed')
      assert.equal(logs[1], 'FAIL alpha provider=alpha.example.test status=402 error.code=402')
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
