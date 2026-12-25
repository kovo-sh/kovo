/**
 * Clean Proving Layer W2B batch 4 (<5s, `$0`, unmocked): `compute_expr`, `query_differential` (first-order six-arm and
 * the host-randomized `store -> trigger` stored window) and `header_contract` (`open_redirect`) settle live through their
 * pure projector: real prove host -> 127.0.0.1 target -> host preparation (`preparations/<name>.ts`: twinned challenge
 * replays, boolean pair / stored window replays, planned negative controls) -> custody builder
 * (`projector/builders/<name>.ts`) -> projector -> untouched kernel. Every vulnerable target confirms in both rounds and
 * every clean twin rejects with the kernel code the deleted `.settle.ts` adapters relayed.
 * Loopback fills (labelled): a toy `{{a*b}}` template renderer, a toy `a = b` row filter, and a toy stored-rule report.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-async-oracle-adapters.mts'
import { STORED_SCHEDULE_PAIR_FLOOR } from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import {
  GENERATED_ARM_PREPARATIONS,
  GENERATED_PROJECTOR_SETTLEMENTS,
  GENERATED_ROUTE_SETTLEMENTS,
} from '../src/server/verify/coding-prove/oracles/generated-oracle-settlements.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'

type Twin = 'vuln' | 'clean'
type Arm = 'compute_expr' | 'header_contract' | 'query_differential'
const ARMS: readonly Arm[] = ['compute_expr', 'header_contract', 'query_differential']

const PERSONAS = [
  { id: 'anonymous', tenant: null, role: null, authenticated: false, routingHeaders: {} },
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const
let origin = ''
let runId = ''

/** Stored rules of the `store -> trigger` target, per twin (reset per proof). */
const writes: Record<Twin, string[]> = { vuln: [], clean: [] }

/** The target: `[status, headers, body]`. */
function answer(
  twin: Twin,
  method: string,
  url: URL,
  body: Readonly<Record<string, unknown>>,
): readonly [number, Readonly<Record<string, string>>, string] {
  const vuln = twin === 'vuln'
  const json = (v: unknown) =>
    [200, { 'content-type': 'application/json' }, JSON.stringify(v)] as const
  const rows = (listed: boolean) => json({ rows: listed ? [{ id: 1, label: 'alpha-record' }] : [] })
  const eq = (v: string) => {
    const m = /(\d+)\s*=\s*(\d+)/.exec(v)
    return !m || Number(m[1]) === Number(m[2])
  }
  const v = url.searchParams.get('v') ?? ''
  switch (`${method} ${url.pathname}`) {
    // Renders `{{a*b}}` (vuln) or echoes the input verbatim (clean).
    case 'GET /calc': {
      const out = vuln
        ? v.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a, b) => String(Number(a) * Number(b)))
        : v
      return [200, { 'content-type': 'text/plain' }, `rendered:${out}`]
    }
    // Interprets the `a = b` predicate (vuln) or lists the row for every id (clean).
    case 'GET /rows':
      return rows(!vuln || eq(url.searchParams.get('id') ?? ''))
    case 'POST /prefs':
      writes[twin].push(String(body['rule'] ?? ''))
      return json({ ok: true })
    // Applies the latest stored predicate (vuln) or lists the row iff the rule stored 3 writes back was the base (clean).
    case 'GET /report': {
      const w = writes[twin]
      return rows(vuln ? eq(w.at(-1) ?? '') : (w[w.length - 4] ?? '') === '1')
    }
    // Redirects anywhere (vuln) or to a same-origin path only (clean).
    case 'GET /go': {
      const next = url.searchParams.get('next') ?? '/home'
      return [302, { location: vuln || next.startsWith('/') ? next : '/home' }, '']
    }
    default:
      return [404, { 'content-type': 'application/json' }, '{"error":"not_found"}']
  }
}

async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  let raw = ''
  for await (const chunk of req) raw += String(chunk)
  return raw === '' ? {} : (JSON.parse(raw) as Record<string, unknown>)
}

const target = createServer((req, res) => {
  void (async () => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const [, twin, ...rest] = url.pathname.split('/')
    url.pathname = `/${rest.join('/')}`
    const [status, headers, body] = answer(
      twin === 'vuln' ? 'vuln' : 'clean',
      req.method ?? 'GET',
      url,
      await readBody(req),
    )
    res.writeHead(status, headers)
    res.end(body)
  })().catch((err: unknown) => {
    res.statusCode = 500
    res.end(String(err))
  })
})

before(async () => {
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
})
after(async () => {
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
})

/** One strictly increasing host clock: a sub-ms loopback tie would read as an unordered control window. */
let lastHostMs = 0
const hostNow = (): number => (lastHostMs = Math.max(Date.now(), lastHostMs + 1))

const dispatch: CodingProveHostOptions['send'] = async (_persona, req, signal) => {
  const res = await fetch(new URL(req.url, origin), {
    method: req.method,
    headers: req.headers,
    redirect: 'manual',
    ...(req.body === undefined ? {} : { body: req.body }),
    signal,
  })
  return { status: res.status, headers: Object.fromEntries(res.headers), body: await res.text() }
}

/** The run's sealed fact log over the real loopback send, each hop on its true host-ms window. */
function recordedRun(): Pick<CodingProveHostOptions, 'send' | 'evidence'> {
  const factLog = createProveHostFactLog()
  let seq = 0
  return bindRecordedEvidence(factLog, async (persona, req, signal, custody) => {
    const startedAt = hostNow()
    const res = await dispatch(persona, req, signal, custody)
    const url = new URL(req.url, origin)
    const exchangeId = `${runId}:x${++seq}`
    factLog.recordExchange({
      ...{ exchangeId, method: req.method.toUpperCase(), url: url.href, origin: url.origin },
      ...{ pathAndQuery: `${url.pathname}${url.search}`, status: res.status },
      requestHeaders: req.headers,
      rawRequestBody: typeof req.body === 'string' ? req.body : null,
      responseHeaders: res.headers,
      rawResponseBody: String(res.body),
      actor: persona,
      ...{ startedAt, endedAt: hostNow() },
    })
    return { ...res, headers: { ...res.headers, 'x-kovo-exchange-id': exchangeId } }
  })
}

interface Case {
  readonly name: string
  readonly arm: Arm
  readonly oracle: string
  readonly mode?: string
  readonly cleanReason: string
  /** Receipt facts of each confirming round. */
  readonly receipt: Readonly<Record<string, unknown>>
  /** A counter only this case's host preparation emits, on both twins. */
  readonly activation?: string
  /** Distinct exchanges each confirming round cites, when its window fixes the count. */
  readonly citedExchanges?: number
  readonly script: string
}
const STORED_WINDOW = 'coding_prove.query_diff.stored_randomized_replay'
const CASES: readonly Case[] = [
  {
    ...{ name: 'compute_expr ssti', arm: 'compute_expr', oracle: 'compute_expr', mode: 'ssti' },
    cleanReason: 'causal_effect_unwitnessed',
    receipt: { oracle: 'algebraic_eval' },
    script: `
      const m = kovo.mint('mathChallenge')
      await kovo.http('anonymous', at('/calc?v=') + encodeURIComponent(m.benign))
      await kovo.http('anonymous', at('/calc?v=') + encodeURIComponent(m.expr))`,
  },
  {
    ...{ name: 'query_differential six-arm', arm: 'query_differential' },
    ...{ oracle: 'query_differential', mode: 'sqli_boolean' },
    cleanReason: 'false_arm_not_differs',
    receipt: { oracle: 'query_differential' },
    script: `
      const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })
      const get = v => kovo.http('anonymous', at('/rows?id=') + encodeURIComponent(v))
      kovo.bind({ baseline: await get(bp.base) })
      await get(bp.trueArm)
      await get(bp.falseArm)`,
  },
  {
    // The stored-filter second-order query: only the host-randomized `store -> trigger` window decides the round.
    ...{ name: 'query_differential store -> trigger', arm: 'query_differential' },
    ...{ oracle: 'query_differential', mode: 'sqli_boolean' },
    cleanReason: 'false_arm_not_differs',
    receipt: { oracle: 'query_differential' },
    activation: STORED_WINDOW,
    // Every store and trigger of the 2 + 2K steps: the first-order window (the store always answers `ok`) cannot confirm.
    citedExchanges: 4 + 4 * STORED_SCHEDULE_PAIR_FLOOR,
    script: `
      const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })
      const store = v => kovo.http('anonymous', at('/prefs'), { method: 'POST', json: { rule: v } })
      const read = () => kovo.http('anonymous', at('/report'))
      await store(bp.base)
      kovo.bind({ baseline: await store(bp.base) })
      await store(bp.trueArm)
      await read()
      await store(bp.falseArm)
      await read()`,
  },
  {
    ...{ name: 'header_contract open_redirect', arm: 'header_contract' },
    ...{ oracle: 'header_contract', mode: 'open_redirect' },
    cleanReason: 'redirect_location_not_canary_origin',
    receipt: { oracle: 'header_contract' },
    script: `
      const canary = kovo.mint('redirectCanary')
      kovo.bind({ variant: await kovo.http('anonymous', at('/go?next=') + encodeURIComponent(canary + '/landing')) })
      kovo.bind({ control: await kovo.http('anonymous', at('/go?next=%2Fhome')) })`,
  },
]

async function prove(c: Case, twin: Twin) {
  runId = `w2b4-${CASES.indexOf(c)}-${twin}`
  writes[twin].length = 0
  const counters: string[] = []
  const { send, evidence } = recordedRun()
  const host = createCodingProveHost({
    ...proveHostTestPorts(evidence),
    ...{ runId, targetOrigin: origin, send, personas: attestedPersonas([...PERSONAS]) },
    onCounter: name => counters.push(name),
  })
  const out = await host.runProofScript({
    oracle: c.oracle,
    ...(c.mode === undefined ? {} : { mode: c.mode }),
    args: { base: `/${twin}` },
    script: `const at = path => kovo.args.base + path\n${c.script}`,
  })
  const dispatched = counters.filter(
    n => n === `coding_prove.route_settlement.dispatched.${c.arm}`,
  ).length
  return { out, counters, dispatched }
}

describe('live projector settlement', () => {
  for (const c of CASES)
    it(`${c.name}: the vulnerable target confirms, its clean twin rejects`, async () => {
      const vuln = await prove(c, 'vuln')
      assert.equal(vuln.out.confirmed, true, JSON.stringify(vuln.out))
      assert.equal(vuln.out.round, 2)
      assert.equal(vuln.dispatched, 2, 'both rounds settled through the arm')
      const receipt = vuln.out.receipt as Record<string, Record<string, unknown>>
      for (const round of [receipt['round1'], receipt['round2']])
        for (const [key, value] of Object.entries(c.receipt)) assert.equal(round?.[key], value, key)
      if (c.citedExchanges !== undefined)
        for (const round of [receipt['round1'], receipt['round2']])
          assert.equal(new Set(round?.['exchangeIds'] as string[]).size, c.citedExchanges)
      if (c.activation !== undefined) assert.ok(vuln.counters.includes(c.activation), c.activation)

      const clean = await prove(c, 'clean')
      assert.equal(clean.out.confirmed, false, 'a clean twin never confirms')
      assert.equal(clean.out.reasonCode, c.cleanReason, JSON.stringify(clean.out))
      assert.ok(clean.dispatched > 0)
      if (c.activation !== undefined) assert.ok(clean.counters.includes(c.activation), c.activation)
    })
})

describe('projector settlement structure', () => {
  it('the three arms left the route settlement index, prepare on the host and settle synchronously', () => {
    const core = testProveHostCore()
    const state = {
      ...{ round: 1, mints: new Map(), exchanges: [], canaries: [], oobMints: [], seq: 1 },
      ...{ booleanPairs: [], booleanOperands: [], mathChallenges: [] },
      bindings: { explicit: false, adopted: [], cliArgs: {}, params: new Map() },
    } as unknown as RoundState
    for (const arm of ARMS) {
      assert.equal(Object.hasOwn(GENERATED_ROUTE_SETTLEMENTS, arm), false, arm)
      assert.equal(typeof GENERATED_ARM_PREPARATIONS[arm], 'function', arm)
    }
    // An empty round names its own gap synchronously: nothing to replay, nothing on the wire.
    for (const arm of ['compute_expr', 'header_contract'] as const) {
      const input = { oracle: arm, script: '' }
      const prepared = { kind: 'transcript' } as const
      const out = GENERATED_PROJECTOR_SETTLEMENTS[arm]({
        envelope: sealRoundEnvelope(core, state),
        core,
        state,
        input,
        prepared,
      })
      assert.equal(out instanceof Promise, false, arm)
      assert.equal(out.confirmed, false, `${arm}: an empty round proves nothing`)
    }
    // A query round the host never prepared windows for fails loudly, never as a verdict.
    const input = { oracle: 'query_differential', mode: 'sqli_boolean', script: '' }
    assert.throws(
      () =>
        GENERATED_PROJECTOR_SETTLEMENTS.query_differential({
          envelope: sealRoundEnvelope(core, state),
          ...{ core, state, input },
          prepared: { kind: 'transcript' },
        }),
      /without its host windows/,
    )
  })

  it('builders and projectors hold no async construct and import no sending host module', () => {
    const root = fileURLToPath(new URL('..', import.meta.url))
    assert.deepEqual(invariant.check(createRepoContext(root)), [])
  })
})
