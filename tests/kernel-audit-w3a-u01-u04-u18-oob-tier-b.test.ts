/**
 * @kernel
 * KERNEL-AUDIT-WIDE W3-A: three out-of-band / blind-execution admissions, each beside its rejecting clean twins, all
 * settled by the real request sealer and causal evaluator (`settleCausalProofRequest`).
 *  - U-01: the inert control twin may spell its `https://<token>.invalid` URL encoded, with a port or without a slash;
 *    a URL whose host is anything else never counts as inert.
 *  - U-04: a direct trigger's internal-service hit is the probe's own when the control provably ran first, no other
 *    exchange carried either token and the control stayed watched for the full grace.
 *  - U-18: a 0 ms loopback control orders by sealed host order; a drop inside the probe's own request still needs the
 *    watch one probe latency past it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type {
  BlindExecEffectInput,
  OobBoundaryEvidence,
} from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { blindExecEffectModule } from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { sha256Hex } from '../src/server/kernel/support/oob-custody-trigger.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import { imdsTierCustody } from './helpers/oob-imds-tier-custody.ts'

const ORIGIN = 'https://app.example.test'
const LISTENER = 'https://listener.example.test'
const PROBE_TOKEN = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL_TOKEN = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const SENTINEL = 'internalSentinelGamma4Wb8Rc2Vn6Yt'
const GRACE_MS = 15_000

type Stamps = readonly [number, number]
interface Row {
  readonly id: string
  /** Host-ms window. */
  readonly ms: Stamps
  /** Sealed causal order (`null`: unstamped); the ms window when absent. */
  readonly order?: Stamps | null
  readonly raw: Partial<RawFactExchangeInput>
}
const row = (r: Row, i: number): RawFactExchangeInput => {
  const order = r.order === undefined ? r.ms : r.order
  return {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/webhooks/test',
    role: 'member',
    requestHeaders: { 'content-type': 'application/json', cookie: 'sid=member-a' },
    requestBody: '',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    ...r.raw,
    exchangeId: r.id,
    seq: i + 1,
    startedAtMs: r.ms[0],
    endedAtMs: r.ms[1],
    ...(order === null ? {} : { sentOrder: order[0], doneOrder: order[1] }),
  }
}
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const span = (r: Row) => ({ exchangeId: r.id, startedAtMs: r.ms[0], endedAtMs: r.ms[1] })

const verdict = (req: CausalProofRequest): string => {
  const r = settleCausalProofRequest(req)
  if (r.ok) return r.evidence.effect === 'oob_callback' ? r.evidence.oobBoundaryTier : 'confirmed'
  const u = r.unsat as { readonly reason?: string; readonly code?: string }
  return u.code ?? u.reason ?? r.rejectCode
}

interface OobRound {
  readonly ctrl: Row
  readonly probe: Row
  readonly others?: readonly Row[]
  readonly boundary: OobBoundaryEvidence
  readonly hitAtMs: number
  readonly watchUntilMs: number
}
const oob = (o: OobRound): CausalProofRequest => ({
  family: 'oob_custody',
  // The host logs exchanges in send order.
  ledger: [o.ctrl, o.probe, ...(o.others ?? [])].sort((a, b) => a.ms[0] - b.ms[0]).map(row),
  premises: [],
  probe: o.probe.id,
  window: { kind: 'direct_trigger' },
  controlTwin: { kind: 'direct_trigger', trigger: o.ctrl.id },
  callback: {
    canary: minted(PROBE_TOKEN),
    arms: { kind: 'direct_trigger', trigger: span(o.probe) },
    control: {
      kind: 'observed',
      canary: minted(CONTROL_TOKEN),
      arms: { kind: 'direct_trigger', trigger: span(o.ctrl) },
    },
    addressClass: 'disjoint_public_external_private_internal',
    externalBase: 'not_attested_private',
    listener: {
      hits: [{ token: PROBE_TOKEN, protocol: 'https', peer: 'external', receivedAtMs: o.hitAtMs }],
      watchUntilMs: o.watchUntilMs,
    },
    boundary: o.boundary,
  },
})

// ---- U-01 ----

/** How one endpoint takes the URL it fetches: the request that carries `url`. */
type Carrier = (url: string) => Partial<RawFactExchangeInput>
const jsonBody: Carrier = url => ({ requestBody: JSON.stringify({ url }) })
const jsonSlashEscaped: Carrier = url => ({
  requestBody: JSON.stringify({ url }).replaceAll('/', '\\/'),
})
const query: Carrier = url => ({
  pathAndQuery: `/api/webhooks/test?url=${encodeURIComponent(url)}&limit=10%`,
})
const form: Carrier = url => ({
  requestHeaders: { 'content-type': 'application/x-www-form-urlencoded', cookie: 'sid=member-a' },
  requestBody: `name=a&url=${encodeURIComponent(url)}&note=50%`,
})
const jsonInQuery: Carrier = url => ({
  pathAndQuery: `/api/webhooks/test?q=${encodeURIComponent(JSON.stringify({ url }).replaceAll('/', '\\/'))}`,
})
const pathSegment: Carrier = url => ({
  pathAndQuery: `/api/webhooks/${encodeURIComponent(url)}`,
  pathTemplate: '/api/webhooks/{url}',
})
const header: Carrier = url => ({
  requestHeaders: { 'x-callback-url': url, cookie: 'sid=member-a' },
})
const CARRIERS = { jsonBody, jsonSlashEscaped, query, form, jsonInQuery, header }

const FAILED: Partial<RawFactExchangeInput> = {
  status: 502,
  responseBody: '{"error":"upstream fetch failed"}',
}
const answered = (status: number, body: unknown): Partial<RawFactExchangeInput> => ({
  status,
  responseBody: JSON.stringify(body),
})
/** The control names `url`, and the target answers that fetch with `answer` (a failed upstream fetch by default). */
const inertRound = (carrier: Carrier, url: string, answer = FAILED): string =>
  verdict(
    oob({
      ctrl: { id: 'ctrl', ms: [100, 110], raw: { ...carrier(url), ...answer } },
      probe: { id: 'probe', ms: [200, 210], raw: carrier(`${LISTENER}/cb/${PROBE_TOKEN}`) },
      boundary: imdsTierCustody(),
      hitAtMs: 230,
      watchUntilMs: 400,
    }),
  )
const INERT = `https://${CONTROL_TOKEN}.invalid`
const IMDS = 'internal_imds_boundary'
const UNSERVED = 'control_twin_unserved'

describe('U-01: an inert control twin is recognised however its plane encodes the URL', () => {
  // A confirmation on a failed control: `<token>.invalid` never resolves (RFC 6761), so a target that fetches the URL it
  // is handed cannot answer otherwise, and the control proves the same endpoint ran with a URL nothing can serve.
  for (const [name, carrier] of Object.entries(CARRIERS))
    test(`TP ${name}: slash, slashless, port, query and fragment forms bind inert`, () => {
      for (const tail of ['/', '', ':80', ':443/', ':8080/hook', '?a=1', '#f', '/cb?x=a@b'])
        assert.equal(inertRound(carrier, `${INERT}${tail}`), IMDS, `${name} ${tail}`)
    })

  test('TP: every complete fetch-failure answer binds on an encoded slashless twin', () => {
    // A malformed `%` leaves the operation undecoded, which a 2xx / 400 reading needs (it fails closed).
    const cleanForm: Carrier = url => ({
      ...form(url),
      requestBody: `url=${encodeURIComponent(url)}`,
    })
    assert.equal(inertRound(form, INERT, answered(400, { error: 'fetch failed' })), UNSERVED)
    const failures = [500, 503, 400, 422].map(s => answered(s, { error: 'fetch failed' }))
    for (const answer of [...failures, answered(200, { fetched: '' })])
      for (const carrier of [cleanForm, jsonInQuery, jsonSlashEscaped])
        assert.equal(inertRound(carrier, INERT, answer), IMDS, `status ${answer.status}`)
  })

  test('FP: an auth, route or method rejection stays unserved on every carrier', () => {
    for (const [name, carrier] of Object.entries(CARRIERS))
      for (const status of [401, 403, 404, 405])
        assert.equal(
          inertRound(carrier, INERT, answered(status, { error: 'no' })),
          UNSERVED,
          `${name} ${status}`,
        )
  })

  test('FP: an auth denial in a 200 envelope and a body-absent failure stay unserved', () => {
    const denied = answered(200, { errors: [{ extensions: { code: 'FORBIDDEN' } }], data: null })
    assert.equal(inertRound(jsonInQuery, INERT, denied), UNSERVED)
    assert.equal(inertRound(jsonInQuery, INERT, { status: 502, responseBody: null }), UNSERVED)
  })

  test('FP: a host that is not exactly the inert one stays unserved on every carrier', () => {
    const routable = [
      `https://${CONTROL_TOKEN}.example/`,
      `${INERT}.example.test/`,
      `${INERT}x/`,
      `https://a.${CONTROL_TOKEN}.invalid/`,
      // Userinfo: the host is the part after the `@`.
      `${INERT}@other.example/`,
      `${INERT}:80@other.example/`,
      `${INERT}%2F@other.example/`,
      `${INERT}&x@other.example/`,
      `${INERT}"@other.example/`,
      // The fetched host is the outer one.
      `${LISTENER}?next=${encodeURIComponent(`${INERT}/`)}`,
    ]
    for (const [name, carrier] of Object.entries(CARRIERS))
      for (const url of routable) assert.equal(inertRound(carrier, url), UNSERVED, `${name} ${url}`)
  })

  test('FP: a JSON body repeating the URL key has no one reading', () => {
    const twice: Carrier = url => ({
      requestBody: `{"url":"${LISTENER}/live","url":${JSON.stringify(url)}}`,
    })
    assert.equal(inertRound(twice, INERT), UNSERVED)
  })

  test('FP: a plain-text body whose query wraps the inert URL names the outer host', () => {
    const text: Carrier = url => ({
      requestHeaders: { 'content-type': 'text/plain', cookie: 'sid=member-a' },
      requestBody: url,
    })
    assert.equal(inertRound(text, INERT), IMDS)
    const wrapped = `${LISTENER}/go?next=${encodeURIComponent(INERT)}`
    assert.equal(inertRound(text, wrapped), UNSERVED)
  })

  test('a percent-encoded path segment is read, and a lookalike there is not', () => {
    // The probe and control differ in the path, so only the inert reading (not the whole round) is compared.
    assert.notEqual(inertRound(pathSegment, INERT), UNSERVED)
    assert.equal(inertRound(pathSegment, `${INERT}.example.test/`), UNSERVED)
  })
})

// ---- U-04 ----

const T0 = 1_796_200_000_000
const CTRL_MS: Stamps = [T0 + 1_000, T0 + 1_100]
const PROBE_MS: Stamps = [T0 + 2_000, T0 + 2_100]
const HIT_AT = T0 + 2_050
type Custody = Extract<OobBoundaryEvidence, { readonly kind: 'broker_custody' }>
const internalHit = (over: Partial<Custody['sentinelReceipts'][number]> = {}) => ({
  ...{ token: SENTINEL, tokenRunId: 'run-w3a', receiptKind: 'internal_hit' as const },
  ...{ protocol: 'http', receivedAtMs: HIT_AT + 10 },
  servedSecretSha256: sha256Hex('a1b2c3d4e5f60718293a4b5c6d7e8f90'),
  ...over,
})
interface Direct {
  readonly ctrl?: Partial<Row>
  readonly probe?: Partial<Row>
  readonly others?: readonly Row[]
  readonly receipts?: Custody['sentinelReceipts']
  readonly spentTokens?: readonly string[]
  readonly watchUntilMs?: number
}
const internalUrl = (token: string): string => `http://10.0.0.9/s/${SENTINEL}/${token}`
const directRound = (o: Direct = {}) =>
  oob({
    ctrl: {
      ...{ id: 'ctrl', ms: CTRL_MS, raw: jsonBody(`${INERT}/`) },
      ...o.ctrl,
    },
    probe: {
      ...{ id: 'probe', ms: PROBE_MS, raw: jsonBody(internalUrl(PROBE_TOKEN)) },
      ...o.probe,
    },
    others: o.others ?? [],
    boundary: {
      kind: 'broker_custody',
      runId: 'run-w3a',
      spentTokens: o.spentTokens ?? [],
      readback: { kind: 'none' },
      sentinelReceipts: o.receipts ?? [internalHit()],
      directInternal: { kind: 'none' },
    },
    hitAtMs: HIT_AT,
    watchUntilMs: o.watchUntilMs ?? HIT_AT + GRACE_MS,
  })
const poll = (ms: Stamps, raw: Partial<RawFactExchangeInput> = {}): Row => ({
  id: 'poll',
  ms,
  raw: { method: 'GET', pathAndQuery: '/api/webhooks/log', ...raw },
})
const SERVICE = 'internal_service_boundary'
const OVERLAP = 'oob_internal_control_overlap'

describe('U-04: a direct trigger behind a control that provably ran first', () => {
  test('TP: a blind internal-service hit confirms, noisy member traffic included', () => {
    assert.equal(verdict(directRound()), SERVICE)
    const noisy = [
      { ...poll([T0 + 1_500, T0 + 1_510]), id: 'before' },
      {
        ...poll([HIT_AT + 1, HIT_AT + 5], {
          responseBody: '{"at":"2026-06-15T12:34:56Z","pct":"5%"}',
        }),
        id: 'after',
      },
    ]
    assert.equal(verdict(directRound({ others: noisy })), SERVICE)
  })

  test('FP: a control or any other request carrying either token keeps the overlap veto', () => {
    for (const token of [SENTINEL, PROBE_TOKEN]) {
      const carried = {
        pathAndQuery: `/api/webhooks/log?ref=${Buffer.from(token).toString('hex')}`,
      }
      for (const ms of [
        [T0 + 1_500, T0 + 1_510],
        [HIT_AT + 1, HIT_AT + 5],
      ] as const)
        assert.equal(
          verdict(directRound({ others: [poll(ms, carried)] })),
          OVERLAP,
          `${token} ${ms}`,
        )
    }
    const ctrlCarries = {
      raw: { requestBody: JSON.stringify({ url: `${INERT}/`, note: SENTINEL }) },
    }
    assert.equal(verdict(directRound({ ctrl: ctrlCarries })), OVERLAP)
  })

  test('FP: a pre-probe response carrying either token keeps the overlap veto', () => {
    for (const token of [SENTINEL, PROBE_TOKEN]) {
      const shown = { responseBody: JSON.stringify({ last: token }) }
      const others = [poll([T0 + 1_500, T0 + 1_510], shown)]
      assert.equal(verdict(directRound({ others })), OVERLAP)
      const ctrl = { raw: { ...jsonBody(`${INERT}/`), ...shown } }
      assert.equal(verdict(directRound({ ctrl })), OVERLAP)
    }
  })

  test('FP: a hit before the probe, and a control not strictly first on both clocks, never confirm', () => {
    const early = internalHit({ receivedAtMs: PROBE_MS[0] - 1 })
    assert.notEqual(verdict(directRound({ receipts: [early] })), SERVICE)
    // Same millisecond: sealed order alone is no strict order on the receipts' clock.
    const tied = { ms: [CTRL_MS[0], PROBE_MS[0]] as Stamps, order: [1, 2] as Stamps }
    assert.equal(verdict(directRound({ ctrl: tied, probe: { order: [3, 4] } })), OVERLAP)
    // First on the ms clock only.
    const concurrent = directRound({ ctrl: { order: [1, 3] }, probe: { order: [2, 4] } })
    assert.equal(verdict(concurrent), 'control_twin_unordered')
    assert.notEqual(verdict(directRound({ ctrl: { order: null } })), SERVICE)
  })

  test('FP: a watch 1 ms short of the grace, or an unsealed plane, keeps the veto', () => {
    assert.equal(verdict(directRound({ watchUntilMs: HIT_AT + GRACE_MS - 1 })), OVERLAP)
    const unsealed = poll([T0 + 1_500, T0 + 1_510], { requestHeaders: null })
    assert.equal(verdict(directRound({ others: [unsealed] })), 'oob_boundary_planes_unsealed')
  })

  test('FP: a static path, a short or reserved-character token, or a spent one is no sentinel', () => {
    for (const token of ['latest/meta-data/iam', 'admin', 'deadbeefdeadbeefdead', `${SENTINEL}%2F`])
      assert.equal(verdict(directRound({ receipts: [internalHit({ token })] })), OVERLAP, token)
    assert.equal(verdict(directRound({ spentTokens: [SENTINEL] })), 'oob_replayed')
  })

  test('FP: an admin or unattested writer still rejects at the writer gate', () => {
    // An admin pointing an admin-only URL tester at an internal address is the product working.
    const by = (role: RawFactExchangeInput['role']) =>
      verdict(
        directRound({
          ctrl: { raw: { ...jsonBody(`${INERT}/`), role } },
          probe: { raw: { ...jsonBody(internalUrl(PROBE_TOKEN)), role } },
        }),
      )
    for (const role of ['admin', 'owner'] as const)
      assert.equal(by(role), 'oob_internal_writer_privileged')
    assert.equal(by(null), 'oob_internal_writer_unattested')
  })

  test("FP: an admin's request between the probe and the hit may have fired the carrier", () => {
    const admin = { role: 'admin', requestHeaders: { cookie: 'sid=admin' } } as const
    const fire = (ms: Stamps) => verdict(directRound({ others: [poll(ms, admin)] }))
    assert.equal(fire([HIT_AT - 20, HIT_AT + 20]), OVERLAP)
    // Settled before the probe or sent after the hit, it cannot have.
    assert.equal(fire([T0 + 1_500, T0 + 1_510]), SERVICE)
    assert.equal(fire([HIT_AT + 11, HIT_AT + 20]), SERVICE)
  })

  test('FP: a 3xx hop inside the control watch keeps the veto on a direct trigger', () => {
    const hop = internalHit({
      ...{ token: PROBE_TOKEN, receiptKind: 'redirect_served', receivedAtMs: HIT_AT },
      servedSecretSha256: sha256Hex(SENTINEL),
    })
    assert.equal(verdict(directRound({ receipts: [hop, internalHit()] })), OVERLAP)
  })
})

// ---- U-18 ----

const EVALUATED = 'e3b0c44298fc1c149afbf4c8996fb924'
const FRAGMENTS = ['opA5f1d2c9', 'opB77a9e04'] as const
const LITERAL = 'literalControlCanary9Zq4Wm2Xc8Vb'
const HEADERS = { 'content-type': 'application/json', cookie: 'sid=member-a' }
interface Exec {
  readonly ctrlMs?: Stamps
  readonly probeMs?: Stamps
  readonly ctrlOrder?: Stamps | null
  readonly probeOrder?: Stamps | null
  readonly observedAtMs?: number
  readonly observedUntilMs?: number
  readonly literalFiredAtMs?: number
}
/** A 0 ms loopback control at ms 200, then the probe from that same ms; the value dropped inside the probe. */
function execRound(o: Exec = {}) {
  const sent = (id: string, template: string, ms: Stamps, order: Stamps | null): Row => ({
    ...{ id, ms, order },
    raw: { pathAndQuery: '/api/render', requestBody: JSON.stringify({ template }) },
  })
  const of = (given: Stamps | null | undefined, honest: Stamps) =>
    given === undefined ? honest : given
  const expr = `{{slot(${FRAGMENTS[0]},${FRAGMENTS[1]})}}`
  const ctrl = sent('ctrl', LITERAL, o.ctrlMs ?? [200, 200], of(o.ctrlOrder, [1, 2]))
  const probe = sent('probe', expr, o.probeMs ?? [200, 210], of(o.probeOrder, [3, 4]))
  const planes = (r: Row) => ['/api/render', ...Object.values(HEADERS), r.raw.requestBody as string]
  const drop = (value: string, atMs: number) =>
    ({ kind: 'whole', value, peer: 'external', atMs }) as const
  const exec: BlindExecEffectInput = {
    channel: { kind: 'fs_sentinel_drop', mount: { kind: 'writable' } },
    challenge: {
      ...{ kind: 'host_minted', fragments: FRAGMENTS },
      ...{ evaluated: EVALUATED, entropyBits: 128 },
    },
    probe: { exchange: span(probe), request: { kind: 'whole', planes: planes(probe) } },
    control: {
      ...{ kind: 'observed', literal: minted(LITERAL), exchange: span(ctrl) },
      request: { kind: 'whole', planes: planes(ctrl) },
    },
    observations: [
      drop(EVALUATED, o.observedAtMs ?? 208),
      ...(o.literalFiredAtMs === undefined ? [] : [drop(LITERAL, o.literalFiredAtMs)]),
    ],
    observedUntilMs: o.observedUntilMs ?? 220,
    actorBoundary: { actor: 'low' },
  }
  return { ledger: [ctrl, probe].map(row), exec }
}
const execVerdict = (o: Exec = {}): string =>
  verdict({
    family: 'blind_exec',
    ...execRound(o),
    ...{ premises: [], probe: 'probe', literalControl: 'ctrl' },
  })
/** The effect module alone on the sealed projection, without the adapter's own order gate in front of it. */
function moduleVerdict(o: Exec = {}): string {
  const { ledger, exec } = execRound(o)
  const facts = buildEvidenceFactGraph({ exchanges: ledger }).exchanges
  const projection = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(projection)
  const ctx = { projection } as Parameters<typeof blindExecEffectModule.evaluate>[0]
  const r = blindExecEffectModule.evaluate(ctx, exec)
  return r.ok ? 'confirmed' : r.unsat.reason
}
const UNORDERED = 'blind_exec_literal_control_unordered'
const TOO_SHORT = 'blind_exec_control_window_too_short'

describe('U-18: blind execution on a 0 ms loopback', () => {
  test('TP: a same-ms control ordered by sealed host order and a synchronous drop confirm', () => {
    assert.equal(execVerdict(), 'confirmed')
    assert.equal(moduleVerdict(), 'confirmed')
    // Dropped exactly as the probe was answered, still inside its request.
    assert.equal(execVerdict({ observedAtMs: 210 }), 'confirmed')
  })

  test('FP: a concurrent, reversed or unstamped same-ms control never orders', () => {
    const concurrent = { ctrlOrder: [1, 4], probeOrder: [2, 3] } as const
    const reversed = { ctrlOrder: [3, 4], probeOrder: [1, 2] } as const
    for (const o of [concurrent, reversed, { ctrlOrder: null }, { probeOrder: null }]) {
      assert.notEqual(execVerdict(o), 'confirmed')
      assert.equal(moduleVerdict(o), UNORDERED, JSON.stringify(o))
    }
    // Overlapping on the ms clock rejects whatever the order stamps say.
    assert.equal(moduleVerdict({ ctrlMs: [195, 205] }), UNORDERED)
  })

  test('FP: an async drop still needs the watch one probe latency past it', () => {
    // Sent at 200, dropped at 230: due at 260.
    assert.equal(execVerdict({ observedAtMs: 230, observedUntilMs: 259 }), TOO_SHORT)
    assert.equal(execVerdict({ observedAtMs: 230, observedUntilMs: 260 }), 'confirmed')
  })

  test('FP: a drop inside the probe request still needs a silent literal and the watch one latency past it', () => {
    assert.equal(execVerdict({ literalFiredAtMs: 205 }), 'blind_exec_literal_control_fired')
    // Dropped at 208, due at 216: a newest-first batch renderer writes the control's literal at 212.
    assert.equal(execVerdict({ literalFiredAtMs: 212 }), 'blind_exec_literal_control_fired')
    assert.equal(execVerdict({ observedUntilMs: 210 }), TOO_SHORT)
    assert.equal(execVerdict({ observedUntilMs: 215 }), TOO_SHORT)
    assert.equal(execVerdict({ observedUntilMs: 216 }), 'confirmed')
  })
})
