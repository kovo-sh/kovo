/**
 * Wire-shape parity over REAL live egress (UPGRADE-TEST-PYRAMID TP-1): five wire shapes whose kernel verdicts were
 * previously pinned only on hand-built rows now travel a 127.0.0.1 loopback fixture through the production broker
 * (`createV9BrokerTransport`, `live-wire-body` envelope custody, the host fact log) before the untouched kernel judges
 * them, so a codec / envelope / redirect / clock drift between the wire and the kernel fails here instead of in a live
 * run. Each confirming shape carries its clean twin (0 FP).
 *
 *  1. form-urlencoded algebraic eval: a tab/space template handle substituted into a form body (`prove-handle-subst`)
 *     confirms `algebraic_eval`; a benign calculator rejects `separator_twin_evaluated`.
 *  2. multipart upload `browser_sink`: the broker-minted RFC 2046 envelope (its boundary never seen by the caller) is
 *     the sealed stored write; `/uploads/<uuidA>.svg` vs `/uploads/<uuidB>.svg` confirms, a `.png` twin rejects.
 *  3. `POST -> 302` PRG stored write confirms; a canonical-path `POST /123/items/add/ -> 302 /en/123/items/add/` rejects.
 *  4. control-first Tier-B IMDS: `control.done < probe.sent` probe-exclusive IMDS hit confirms; an IMDS hit inside the
 *     control window rejects `oob_imds_control_overlap`.
 *  5. async poll readback: a post-probe poll relaying `responseSecret` before `afterRead` confirms; the secret in the
 *     control or a pre-probe response rejects `oob_readback_echo_not_isolated`.
 *
 *  6-11. six RFC wire-encoding edge cases (`helpers/wire-codec-fuzz-cases.ts`: duplicate keys, nested multipart, UTF-8
 *     BOM, chunked, case-mixed headers, 303 vs 307/308) as stored `browser_sink` rounds, each with clean twins (0 FP).
 *  12. composable metamorphic transforms (numeric mount prefix, JSON / form / multipart encoding, Bearer vs cookie +
 *     CSRF broker persona carrier, 302 / 303 PRG hop, parallel admin noise) over a strength-3 covering array: the
 *     vulnerable arm confirms 100% and three clean twins reject 0.0% FP on host-attested persona custody.
 *
 *  13. fork === live universe: the seeded mutations of case 12 record the same facts and verdict in a lab fork; the
 *      other planes (WebSocket, browser, login handshake) take the same dial.
 *
 * Synthetic (labelled) inputs the loopback cannot produce: the Playwright sink navigation custody (cases 2-3), the
 * broker persona wire-auth custody overlay (live anonymous egress carries none) and the OOB broker receipts (cases
 * 4-5), each stamped on the REAL wire clock of the live exchanges. Defensive QA verification only: loopback fixture.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  createV9BrokerTransport,
  type V9EgressCtx,
  type V9EngineHttpRequest,
} from '../src/server/engine/live-egress.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import type { BrowserSinkCustody } from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { OobBoundaryEvidence } from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import {
  exchangeIsPostRedirectGet,
  foldSealedOutcome,
  outcomeAdmits,
  projectFactEvidence,
} from '../src/server/kernel/support/typed-outcome.ts'
import { decodeRequestArgsMeta } from '../src/server/protocol/operation-args.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  brokerCanaryOf,
  buildOobCustodyCausalRequest,
  settleOobCustodyCausal,
  type OobCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import type { ProveOobCallback } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { wireAuthCustodyPlane } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import {
  browserNavigation,
  browserSinkCustody,
  SINK_NONCE,
} from './helpers/browser-sink-custody.ts'
import {
  assertUniverseParity,
  seededMutation,
  universeProve,
  type UniverseRun,
} from './helpers/fork-live-universe.ts'
import { PROTOCOLS } from './helpers/protocol-matrix-target.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  codecRoute,
  META_CLEAN_TWINS,
  META_SCENARIOS,
  META_VULNERABLE,
  metamorphicArm,
  metaPersonas,
  WIRE_CODEC_CASES,
  type CodecRound,
  type CodecRoundSpec,
  type MetaArm,
  type MetaRound,
  type MetaRoundSpec,
} from './helpers/wire-codec-fuzz-cases.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('wire-shape-live-egress-parity', after)
const { id: brokerProjectId } = brokerStore.createProject({
  ...{ requestId: randomUUID(), name: 'Wire shapes', seeds: ['https://app-a.example'] },
  environment: 'public',
})
/** Real run row: the broker's fork session events key on the run id (`events.run_id` foreign key). */
const { id: BROKER_RUN } = brokerStore.createRun({
  ...{ requestId: randomUUID(), projectId: brokerProjectId, goal: 'wire shapes' },
  ...{ sourceMode: 'public', capabilityTier: 3, approvedPersonaIds: [], budgetUsd: 1 },
  ...{ budgetRequests: 0, maxRpsPerOrigin: 300, workerConcurrency: 1, workerMaxTurns: 1 },
})

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const kernel = createKernel()

// ---------------------------------------------------------------------------------------------------------------------
// Loopback fixture app (`app-a`): one server, every route the five shapes need.
// ---------------------------------------------------------------------------------------------------------------------

const PNG = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
])
const UUID_A = randomUUID()
const UUID_B = randomUUID()
const NOTE = '/notes/n-1'
const PROBE_TOKEN = 'kovo-canary-5e0c3a9b7d1f2468ace013579bdf2468'
const CONTROL_TOKEN = 'kovo-canary-0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const COLLECTOR = 'http://collector.test'
const IMDS_TOKEN = 'imdsSentinelEpsilon9Kd3Fj7Gh1Ls5Zx'
const SECRET = 'a3f1c9e07b2d4f6a8c1e3b5d7f9a0c2e'
const readbackJson = (secret: string): string => JSON.stringify({ kovo_readback: secret })
const QUEUED = JSON.stringify({ status: 'queued', job: 'j-1' })
const DONE = JSON.stringify({ status: 'done', preview: readbackJson(SECRET) })

const product = (a: string, b: string): string => String(BigInt(a) * BigInt(b))
/** `app-a` template engine: evaluates `{%ratio(a,1,b)%}` (incl. whitespace-separated operands): code evaluation. */
const evaluate = (text: string): string =>
  text
    .replace(/\{%(ratio\(\d+,\s?1,\s?\d+\))%\}/g, (_m, call: string) => call)
    .replace(/ratio\((\d+),\s?1,\s?(\d+)\)/g, (_m, a: string, b: string) => product(a, b))
/** `app-b` benign calculator: multiplies the bare operand list wherever it occurs: no code evaluation. */
const calculate = (text: string): string =>
  text.replace(/(\d+),\s?1,\s?(\d+)/g, (_m, a: string, b: string) => product(a, b))

let lastFormValue = ''
let echoControl = false

function route(req: IncomingMessage, body: string, res: ServerResponse): void {
  if (codecRoute(req, body, res)) return
  const url = new URL(req.url ?? '/', 'http://loopback')
  const json = (status: number, v: string): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(v)
  }
  const html = (status: number, v: string, extra: Record<string, string> = {}): void => {
    res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...extra })
    res.end(v)
  }
  const p = url.pathname
  if (req.method === 'POST' && (p === '/eval' || p === '/calc')) {
    const v = new URLSearchParams(body).get('v') ?? ''
    lastFormValue = v
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end(`out:${(p === '/eval' ? evaluate : calculate)(v)}`)
    return
  }
  if (req.method === 'POST' && p === '/uploads') {
    const ok = /^multipart\/form-data; boundary=/.test(req.headers['content-type'] ?? '')
    return json(
      ok ? 201 : 415,
      ok ? JSON.stringify({ url: `/uploads/${UUID_A}.svg` }) : '{"error":"type"}',
    )
  }
  if (req.method === 'GET' && p.startsWith('/uploads/')) {
    res.writeHead(200, { 'content-type': p.endsWith('.svg') ? 'image/svg+xml' : 'image/png' })
    res.end(
      p.endsWith('.svg') ? '<svg xmlns="http://www.w3.org/2000/svg"><desc>file</desc></svg>' : PNG,
    )
    return
  }
  // PRG: the comment write redirects back to the note (a write happened).
  if (req.method === 'POST' && p === `${NOTE}/comments`) return html(302, '', { location: NOTE })
  // Canonical-path redirect: the locale-less path bounces to its canonical twin; nothing is written.
  if (req.method === 'POST' && p === '/123/items/add/')
    return html(302, '', { location: '/en/123/items/add/' })
  if (req.method === 'GET' && (p === NOTE || p === '/en/123/items/add/'))
    return html(200, '<!doctype html><html><body><main>page</main></body></html>')
  if (req.method === 'POST' && p === '/api/preview')
    return json(200, JSON.stringify({ ok: true, preview: '' }))
  // The job route answers the control carrier (an inert URL) inline; `echoControl` is the leaky clean-twin variant.
  if (req.method === 'POST' && p === '/api/jobs')
    return body.includes(CONTROL_TOKEN)
      ? json(200, JSON.stringify({ ok: true, preview: echoControl ? readbackJson(SECRET) : '' }))
      : json(200, QUEUED)
  if (req.method === 'GET' && p.startsWith('/api/jobs/')) return json(200, DONE)
  json(404, '{"error":"not found"}')
}

/** One universe of `app-a`, recording the `Host` of every request it served. */
function appUniverse() {
  const hosts: string[] = []
  const http = createServer((req, res) => {
    let body = ''
    hosts.push(req.headers.host ?? '')
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => route(req, body, res))
  })
  const listen = async (): Promise<string> => {
    await new Promise<void>(resolve => http.listen(0, '127.0.0.1', resolve))
    return `http://127.0.0.1:${(http.address() as AddressInfo).port}`
  }
  const close = async (): Promise<void> => {
    http.closeAllConnections()
    await new Promise<void>(resolve => http.close(() => resolve()))
  }
  return { hosts, listen, close }
}
const live = appUniverse()
/** The lab fork universe of `app-a` (case 13): dialed only by a `forkDial` hop. */
const fork = appUniverse()
let origin = ''
let forkOrigin = ''
const disposers: (() => unknown)[] = []

before(async () => {
  origin = await live.listen()
  forkOrigin = await fork.listen()
})
after(async () => {
  for (const d of disposers.splice(0)) await d()
  await live.close()
  await fork.close()
})

// ---------------------------------------------------------------------------------------------------------------------
// Real live egress: production broker + `createV9BrokerTransport` recording into a real host fact log.
// ---------------------------------------------------------------------------------------------------------------------

interface Egress {
  readonly factLog: HostFactLog
  readonly send: (
    req: Partial<V9EngineHttpRequest> & { readonly path: string },
  ) => Promise<HostExchangeFact>
}

function liveEgress(
  personas: Grant['personas'] = new Map(),
  dial: Pick<V9EngineHttpRequest, 'forkDial'> = {},
): Egress {
  const factLog = new HostFactLog()
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas,
  }
  let n = 0
  const ctx = {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker: new SealedRunBroker({
        rejectUnauthorized: false,
        storage: brokerStore,
      }),
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: BROKER_RUN, scopeRevision: 1 },
    assignmentId: 'asg-wire-shape-parity',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
  const transport = createV9BrokerTransport(ctx)
  let lastEndedAt = 0
  return {
    factLog,
    async send(req) {
      // Host order is strict on the wire clock: the next hop is sent strictly after the previous one completed.
      while (Date.now() <= lastEndedAt) await new Promise(r => setImmediate(r))
      const res = await transport({
        round: { kind: 'no_round', reason: 'test' },
        hopCustody: 'isolated_prove',
        origin,
        method: 'GET',
        headers: {},
        followRedirects: false,
        ...dial,
        ...req,
      })
      const fact = factLog.getExchange(res.exchangeId)
      assert.ok(fact, `live egress recorded ${res.exchangeId} in the host fact log`)
      assert.equal(fact.status, res.status)
      lastEndedAt = Math.max(lastEndedAt, fact.endedAt ?? fact.startedAt ?? 0)
      return fact
    },
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// Synthetic custody overlays (labelled): broker persona binding the anonymous loopback egress cannot attest.
// ---------------------------------------------------------------------------------------------------------------------

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')
const hmac = (v: string): WireBindingHmac => sha256(`atom:${v}`) as WireBindingHmac

function custodyOf(who: string | null): HostWireAuthCustody {
  const atoms: WireCredentialAtom[] =
    who === null ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(who) }]
  return {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      who === null
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: who, atomHmacs: atoms.map(a => a.valueHmac) },
  }
}

/** One live fact as a kernel ledger row: the recorded wire bytes verbatim, plus the labelled custody overlay. */
const rawOf = (f: HostExchangeFact, who: string | null): Raw => ({
  method: f.method,
  pathAndQuery: f.pathAndQuery,
  requestHeaders: { ...f.requestHeaders },
  ...(f.rawRequestBody === null ? {} : { requestBody: f.rawRequestBody }),
  wireAuthCustody: { kind: 'projected', custody: custodyOf(who) },
  status: f.status,
  responseHeaders: { ...f.responseHeaders },
  responseBody: f.rawResponseBody ?? '',
})

type Settled = CausalProofFacadeResult | ReturnType<typeof settleCausalProofRequest>
const reasonOf = (r: Settled): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly reason?: string; readonly code?: string }
  return `${r.rejectCode}/${u.reason ?? u.code}`
}

/** Viewer clean twin, writer's live write, viewer's executing load: the stored `browser_sink` request (cases 2-3). */
function storedSink(o: {
  twin: Raw
  write: Raw
  view: Raw
  viewPath: string
  twinPath: string
}): CausalProofRequest {
  const rows = { twin: o.twin, write: o.write, view: o.view }
  const ledger = (['twin', 'write', 'view'] as const).map((k, i) => ({
    origin,
    ...rows[k],
    exchangeId: `${k}-load`,
    seq: i + 1,
  }))
  const base = browserSinkCustody(origin, o.viewPath, {
    frameLoad: 'view-load',
    twinLoad: 'twin-load',
  })
  const twinNav = browserNavigation('nav-twin', origin, o.twinPath, 'twin-load')
  const sinkCustody: BrowserSinkCustody = {
    ...base,
    twin: { ...twinNav, bindingInvoked: false, witnesses: [] },
  }
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger,
    write: 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody,
    premises: [],
  }
}

/** Sealer and kernel facade agree on one verdict. */
function verdictOf(req: CausalProofRequest): string {
  const sealed = reasonOf(settleCausalProofRequest(req))
  const facade = kernel.evaluateCausalProof(req)
  assert.equal(facade.ok, sealed === 'confirmed', `sealer (${sealed}) and kernel facade disagree`)
  return sealed
}

// ---------------------------------------------------------------------------------------------------------------------
// Case 1: form-urlencoded whitespace template -> prove-handle-subst -> form decode -> algebraic_eval.
// ---------------------------------------------------------------------------------------------------------------------

describe('case 1: form-urlencoded tab/space template handle through prove-handle-subst', () => {
  const TEMPLATE = '{%ratio({a},\t1,\t{b})%}'
  const script = (path: string): string => `
    const form = (v) => ({ method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'v=' + v })
    const m = kovo.mint('mathChallenge', { template: ${JSON.stringify(TEMPLATE)} })
    await kovo.user('anonymous').fetch('${path}', form(m.benign))
    await kovo.user('anonymous').fetch('${path}', form(m.expr))
    const n = kovo.mint('mathChallenge', { template: ${JSON.stringify(TEMPLATE)} })
    await kovo.user('anonymous').fetch('${path}', form(n.expr))
  `
  const run = async (path: string) => {
    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())
    return rt.kernel.runProofScript({ oracle: 'compute_expr', mode: 'ssti', script: script(path) })
  }

  test('an evaluating form sink confirms algebraic_eval; the substituted tab survives the form codec', async () => {
    const out = await run('/eval')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.match(
      lastFormValue,
      /^\{%ratio\(\d+,\t1,\t\d+\)%\}$/,
      'the 0x09 separators reach the app decoded',
    )
  })

  test('clean twin: a benign calculator form sink rejects separator_twin_evaluated', async () => {
    const out = await run('/calc')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.hint ?? '', /^algebraic_eval separator_twin_evaluated;/, JSON.stringify(out))
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Case 2: multipart upload -> live egress -> live-wire-body -> operation-args -> seal -> browser_sink.
// ---------------------------------------------------------------------------------------------------------------------

describe('case 2: multipart upload browser_sink through live-egress and live-wire-body', () => {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg"><desc>${SINK_NONCE}</desc></svg>`

  async function uploadRound(twinPath: string) {
    const e = liveEgress()
    const viewPath = `/uploads/${UUID_A}.svg`
    const twin = await e.send({ path: twinPath, headers: { accept: 'text/html,image/svg+xml' } })
    const write = await e.send({
      method: 'POST',
      path: '/uploads',
      headers: { accept: 'application/json' },
      multipartParts: [
        { name: 'title', value: 'avatar' },
        { name: 'file', filename: 'a.svg', contentType: 'image/svg+xml', value: svg },
      ],
    })
    const view = await e.send({ path: viewPath, headers: { accept: 'text/html,image/svg+xml' } })
    return {
      write,
      req: storedSink({
        twin: rawOf(twin, 'viewer'),
        write: rawOf(write, 'writer'),
        view: rawOf(view, 'viewer'),
        viewPath,
        twinPath,
      }),
    }
  }

  test('the broker-minted RFC 2046 envelope is the recorded write: args decode and the 201 seals as credited', async () => {
    const { write } = await uploadRound(`/uploads/${UUID_B}.svg`)
    const ct = write.requestHeaders?.['content-type'] ?? ''
    const boundary = /^multipart\/form-data; boundary=(.+)$/.exec(ct)?.[1]
    assert.ok(boundary, `broker minted the boundary: ${ct}`)
    assert.ok(
      write.rawRequestBody?.includes(`--${boundary}\r\n`),
      'recorded body is the exact envelope',
    )
    assert.ok(
      write.rawRequestBody?.includes(SINK_NONCE),
      'the sink nonce rides the sealed write plane',
    )
    const r = {
      origin,
      method: 'POST',
      path: write.pathAndQuery,
      headers: write.requestHeaders ?? undefined,
      body: write.rawRequestBody,
    }
    const m = decodeRequestArgsMeta(r, decodeProtocolRequest(r))
    assert.equal(m.decodeSucceeded, true)
    assert.equal(m.args.title, 'avatar')
    const g = buildEvidenceFactGraph({
      exchanges: [{ exchangeId: 'up-1', seq: 1, origin, ...rawOf(write, 'writer') }],
    })
    const p = projectFactEvidence(g.exchanges, sealLiveEvidenceView)
    assert.ok(p)
    const arm = p.arm(g.exchanges[0]!)
    assert.ok(arm)
    const o = foldSealedOutcome(p.view, arm.ref)
    assert.equal(o.kind, 'ok')
    assert.equal(outcomeAdmits(o, 'ok', 'credit'), true)
  })

  test('/uploads/<uuidA>.svg vs clean twin /uploads/<uuidB>.svg confirms browser_sink', async () => {
    const { req } = await uploadRound(`/uploads/${UUID_B}.svg`)
    assert.equal(verdictOf(req), 'confirmed')
  })

  test('clean twin: a different-extension twin /uploads/<uuidB>.png rejects', async () => {
    const { req } = await uploadRound(`/uploads/${UUID_B}.png`)
    assert.equal(verdictOf(req), 'causal_boundary_uncontrolled/clean_twin_not_same_page')
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Case 3: POST -> 302 PRG stored write vs canonical-path redirect.
// ---------------------------------------------------------------------------------------------------------------------

describe('case 3: POST -> 302 PRG stored write vs canonical-path redirect', () => {
  async function prgRound(writePath: string) {
    const e = liveEgress()
    const twin = await e.send({ path: NOTE, headers: { accept: 'text/html' } })
    const write = await e.send({
      method: 'POST',
      path: writePath,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ body: SINK_NONCE }).toString(),
    })
    const view = await e.send({ path: NOTE, headers: { accept: 'text/html' } })
    const req = storedSink({
      twin: rawOf(twin, 'viewer'),
      write: rawOf(write, 'writer'),
      view: rawOf(view, 'viewer'),
      viewPath: NOTE,
      twinPath: NOTE,
    })
    return { write, req }
  }
  const outcomeOf = (f: HostExchangeFact) => ({
    status: f.status,
    origin: f.origin,
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    responseHeaders: { ...f.responseHeaders },
  })

  test('a real PRG POST -> 302 write confirms the stored browser_sink', async () => {
    const { write, req } = await prgRound(`${NOTE}/comments`)
    assert.equal(write.status, 302, 'live egress kept the 302 (no redirect follow)')
    assert.equal(exchangeIsPostRedirectGet(outcomeOf(write)), true)
    assert.equal(verdictOf(req), 'confirmed')
  })

  test('clean twin: canonical-path POST /123/items/add/ -> 302 /en/123/items/add/ rejects', async () => {
    const { write, req } = await prgRound('/123/items/add/')
    assert.equal(write.status, 302)
    assert.equal(exchangeIsPostRedirectGet(outcomeOf(write)), false)
    assert.equal(verdictOf(req), 'causal_effect_unwitnessed/stored_write_unserved')
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Cases 4-5: OOB custody rounds whose arms are live exchanges (real wire clock); broker receipts are labelled synthetic.
// ---------------------------------------------------------------------------------------------------------------------

const untapped = {
  kernel,
  kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
  onCounter: undefined,
} as const
const RUN = 'run-wire-shape-parity-oob'

interface LiveArm {
  readonly role: 'control' | 'probe' | 'other'
  readonly fact: HostExchangeFact
}

/** Re-records the live facts with the labelled persona custody overlay; wire bytes and clock stay verbatim. */
function relog(arms: readonly LiveArm[]): HostFactLog {
  const log = new HostFactLog()
  for (const [i, { fact: f }] of arms.entries())
    log.recordExchange({
      exchangeId: f.exchangeId,
      seq: i + 1,
      origin: f.origin,
      method: f.method,
      pathAndQuery: f.pathAndQuery,
      status: f.status,
      actor: 'alice',
      actorRole: 'member',
      requestHeaders: { ...f.requestHeaders },
      rawRequestBody: f.rawRequestBody,
      responseHeaders: { ...f.responseHeaders },
      rawResponseBody: f.rawResponseBody,
      startedAt: f.startedAt,
      endedAt: f.endedAt,
      durationMs: f.durationMs,
      wireAuthCustody: custodyOf('alice'),
    })
  return log
}

function oobRound(
  arms: readonly LiveArm[],
  callbacks: readonly ProveOobCallback[],
  boundary: OobBoundaryEvidence,
) {
  const log = relog(arms)
  const facts = log.orderedExchanges()
  const ids = facts.map(f => f.exchangeId)
  const idOf = (role: LiveArm['role']): string => arms.find(a => a.role === role)!.fact.exchangeId
  const round: OobCausalHostRound = {
    runId: RUN,
    facts,
    probe: { canary: brokerCanaryOf(PROBE_TOKEN), token: PROBE_TOKEN, exchangeId: idOf('probe') },
    control: {
      kind: 'sent',
      carrier: {
        canary: brokerCanaryOf(CONTROL_TOKEN),
        token: CONTROL_TOKEN,
        exchangeId: idOf('control'),
      },
    },
    window: { kind: 'direct_trigger' },
    callbacks,
    watchUntilMs: Math.max(...arms.map(a => a.fact.endedAt ?? 0)) + 5_000,
    addressClass: 'disjoint_public_external_private_internal',
    externalBase: 'attested_private',
    targetScope: OOB_DIRECT_TARGET,
    boundary,
    hostOrder: id => {
      const i = ids.indexOf(id)
      return i < 0
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
    },
    wireAuthCustody: id => wireAuthCustodyPlane(log, log.getExchange(id)),
  }
  const arming = buildOobCustodyCausalRequest(round)
  assert.equal(arming.kind, 'armed', JSON.stringify(arming))
  if (arming.kind !== 'armed') throw new Error('unreachable')
  const v = settleOobCustodyCausal(untapped, arming)
  if (v.ok)
    return `confirmed:${v.evidence.effect === 'oob_callback' ? v.evidence.oobBoundaryTier : v.evidence.effect}`
  return 'reason' in v.unsat ? v.unsat.reason : v.unsat.code
}

const sentAt = (f: HostExchangeFact): number =>
  f.startedAt ?? assert.fail(`${f.exchangeId} has no wire start`)
const doneAt = (f: HostExchangeFact): number =>
  f.endedAt ?? assert.fail(`${f.exchangeId} has no wire end`)
const httpCallback = (receivedAtMs: number): ProveOobCallback => ({
  token: PROBE_TOKEN,
  protocol: 'http',
  echoScan: 'whole',
  receivedAtMs,
})

describe('case 4: control-first Tier-B IMDS on the live wire clock', () => {
  const imdsCustody = (at: number): OobBoundaryEvidence => ({
    kind: 'broker_custody',
    runId: RUN,
    spentTokens: [],
    readback: { kind: 'none' },
    sentinelReceipts: [
      {
        token: IMDS_TOKEN,
        tokenRunId: RUN,
        receiptKind: 'imds_hit',
        protocol: 'http',
        receivedAtMs: at,
        servedSecretSha256: sha256(IMDS_TOKEN),
      },
    ],
    directInternal: { kind: 'none' },
  })
  async function liveArms(): Promise<{
    control: HostExchangeFact
    probe: HostExchangeFact
    arms: LiveArm[]
  }> {
    const e = liveEgress()
    const post = (url: string) =>
      e.send({
        method: 'POST',
        path: '/api/preview',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ url }),
      })
    const control = await post(`https://${CONTROL_TOKEN}.invalid/`)
    const probe = await post(`${COLLECTOR}/r/${PROBE_TOKEN}.json`)
    return {
      control,
      probe,
      arms: [
        { role: 'control', fact: control },
        { role: 'probe', fact: probe },
      ],
    }
  }

  test('control.done < probe.sent on the wire; a probe-exclusive IMDS hit confirms internal_imds_boundary', async () => {
    const { control, probe, arms } = await liveArms()
    assert.ok(
      doneAt(control) < sentAt(probe),
      'live egress serialized the control strictly before the probe',
    )
    // The kernel extends the control's IMDS watch by the probe's callback latency from `control.sent`, so a hit
    // stamped at `probe.sent` overlaps whenever the live probe is slower than the control->probe gap (gate load).
    // `probe.done` is strictly past every arm of that watch close since `control.sent < probe.sent`.
    const v = oobRound(arms, [httpCallback(doneAt(probe))], imdsCustody(doneAt(probe)))
    assert.equal(v, 'confirmed:internal_imds_boundary')
  })

  test('clean twin: an IMDS hit inside the control window rejects oob_imds_control_overlap', async () => {
    const { control, probe, arms } = await liveArms()
    const v = oobRound(arms, [httpCallback(doneAt(probe))], imdsCustody(sentAt(control)))
    assert.equal(v, 'oob_imds_control_overlap')
  })
})

describe('case 5: async settle() poll OOB readback on the live wire clock', () => {
  const readbackCustody = (at: number, afterRead: readonly string[]): OobBoundaryEvidence => ({
    kind: 'broker_custody',
    runId: RUN,
    spentTokens: [],
    readback: {
      kind: 'host_held_secret',
      responseSecret: SECRET,
      receipt: {
        token: PROBE_TOKEN,
        tokenRunId: RUN,
        receiptKind: 'readback_served',
        protocol: 'http',
        receivedAtMs: at,
        servedSecretSha256: sha256(SECRET),
      },
      afterRead,
    },
    sentinelReceipts: [],
    directInternal: { kind: 'none' },
  })
  async function asyncRound(o: { echoControl: boolean; prior: boolean }): Promise<string> {
    const e = liveEgress()
    const post = (url: string) =>
      e.send({
        method: 'POST',
        path: '/api/jobs',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ url }),
      })
    echoControl = o.echoControl
    const control = await post(`https://${CONTROL_TOKEN}.invalid/`).finally(
      () => (echoControl = false),
    )
    const prior = o.prior
      ? [await e.send({ path: '/api/jobs/j-0', headers: { accept: 'application/json' } })]
      : []
    const probe = await post(`${COLLECTOR}/r/${PROBE_TOKEN}.json`)
    const poll = await e.send({ path: '/api/jobs/j-1', headers: { accept: 'application/json' } })
    const read = await e.send({ path: '/api/jobs/j-1', headers: { accept: 'application/json' } })
    assert.equal(probe.rawResponseBody, QUEUED)
    assert.equal(
      poll.rawResponseBody,
      DONE,
      'the post-probe poll relays the secret before afterRead',
    )
    const arms: LiveArm[] = [
      { role: 'control', fact: control },
      ...prior.map(fact => ({ role: 'other' as const, fact })),
      { role: 'probe', fact: probe },
      { role: 'other', fact: poll },
      { role: 'other', fact: read },
    ]
    return oobRound(
      arms,
      [httpCallback(doneAt(probe))],
      readbackCustody(doneAt(probe), [read.exchangeId]),
    )
  }

  test('a post-probe poll relaying responseSecret before afterRead confirms response_secret_readback', async () => {
    assert.equal(
      await asyncRound({ echoControl: false, prior: false }),
      'confirmed:response_secret_readback',
    )
  })

  test('clean twin: the secret echoed in the control response rejects oob_readback_echo_not_isolated', async () => {
    assert.equal(
      await asyncRound({ echoControl: true, prior: false }),
      'oob_readback_echo_not_isolated',
    )
  })

  test('clean twin: the secret in a pre-probe response rejects oob_readback_echo_not_isolated', async () => {
    assert.equal(
      await asyncRound({ echoControl: false, prior: true }),
      'oob_readback_echo_not_isolated',
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Cases 6-11: RFC wire-encoding edge cases, each a stored browser_sink round over live egress -> host fact log -> kernel.
// ---------------------------------------------------------------------------------------------------------------------

async function codecRound(spec: CodecRoundSpec): Promise<CodecRound> {
  const e = liveEgress()
  const twin = await e.send(spec.twin)
  const write = await e.send(spec.write)
  const view = await e.send(spec.view)
  for (const f of [twin, write, view])
    assert.equal(e.factLog.getExchange(f.exchangeId), f, 'one host fact log holds the round')
  const req = storedSink({
    twin: rawOf(twin, 'viewer'),
    write: rawOf(write, 'writer'),
    view: rawOf(view, 'viewer'),
    viewPath: view.pathAndQuery,
    twinPath: twin.pathAndQuery,
  })
  return { twin, write, view, verdict: verdictOf(req) }
}

describe('cases 6-11: RFC wire-codec edge encodings through live-egress, the host fact log and the kernel', () => {
  for (const [i, c] of WIRE_CODEC_CASES.entries())
    describe(`case ${i + 6}: ${c.title}`, () => {
      test(`vulnerable: ${c.vulnerable.title}`, async () => {
        assert.equal(await c.vulnerable.run(codecRound), c.vulnerable.expect)
      })
      for (const twin of c.cleanTwins)
        test(`clean twin (0 FP): ${twin.title}`, async () => {
          const verdict = await twin.run(codecRound)
          assert.notEqual(verdict, 'confirmed', 'a clean twin never confirms')
          assert.equal(verdict, twin.expect)
        })
    })
})

// ---------------------------------------------------------------------------------------------------------------------
// Case 12: composable metamorphic transforms (mount prefix, encoding, auth carrier, PRG hop, parallel admin noise) over
// broker persona egress; the kernel reads each fact's host-attested wire-auth custody (no synthetic overlay).
// ---------------------------------------------------------------------------------------------------------------------

const attested = (f: HostExchangeFact): Raw => ({
  ...rawOf(f, null),
  wireAuthCustody: {
    kind: 'projected',
    custody: f.wireAuthCustody ?? assert.fail(`${f.exchangeId} unattested`),
  },
})

/** One stored round on one persona egress; background noise rides the same fact log and joins the ledger in host order. */
async function metaRound(
  spec: MetaRoundSpec,
  dial: Pick<V9EngineHttpRequest, 'forkDial'> = {},
): Promise<MetaRound> {
  const e = liveEgress(metaPersonas(origin, spec.carrier), dial)
  const background = Promise.all(spec.noise.map(n => e.send(n)))
  const twin = await e.send(spec.twin)
  const write = await e.send(spec.write)
  const view = await e.send(spec.view)
  const noise = await background
  const core = storedSink({
    ...{ twin: attested(twin), write: attested(write), view: attested(view) },
    ...{ viewPath: view.pathAndQuery, twinPath: twin.pathAndQuery },
  })
  const roles = new Map([twin, write, view].map((f, i) => [f.exchangeId, core.ledger[i]!]))
  const ledger = e.factLog.orderedExchanges().map((f, i) => ({
    ...(roles.get(f.exchangeId) ?? { origin, ...attested(f), exchangeId: `noise-${i}` }),
    seq: i + 1,
  }))
  return { twin, write, view, noise, verdict: verdictOf({ ...core, ledger }) }
}

describe('case 12: composable metamorphic loopback transforms over persona egress, the host fact log and the kernel', () => {
  const sweep = async (arm: MetaArm): Promise<readonly string[]> => {
    const off: string[] = []
    for (const { name, scenario } of META_SCENARIOS) {
      const verdict = await metamorphicArm(spec => metaRound(spec), scenario, arm)
      if (verdict !== arm.expect) off.push(`${name}: ${verdict}`)
    }
    return off
  }
  test(`vulnerable: ${META_VULNERABLE.title} under all ${META_SCENARIOS.length} compositions (100% confirm)`, async () => {
    assert.deepEqual(await sweep(META_VULNERABLE), [], 'every composition confirms')
  })
  for (const arm of META_CLEAN_TWINS)
    test(`clean twin (0.0% FP): ${arm.title} under every composition`, async () => {
      assert.deepEqual(await sweep(arm), [], `every composition rejects ${arm.expect}`)
    })
})

// ---------------------------------------------------------------------------------------------------------------------
// Case 13: fork === live universe. The same seeded round (HTTP writes, viewer page loads, Bearer / cookie + CSRF personas)
// dials the live target, then its lab fork; every other plane takes the same dial.
// ---------------------------------------------------------------------------------------------------------------------

describe('case 13: fork === live universe under seeded mutations', () => {
  const inFork = (): Pick<V9EngineHttpRequest, 'forkDial'> => ({
    forkDial: {
      forkId: 'kovo_fork_00000000000000c1',
      loopbackOrigin: forkOrigin,
      canonicalOrigin: origin,
      s0Epoch: null,
      templateId: null,
    },
  })
  for (const seed of [1, 2, 3, 4]) {
    const { name, scenario, arms } = seededMutation(seed)
    for (const arm of arms)
      test(`seed ${seed} (${name}): ${arm.title}`, async () => {
        const rounds: MetaRound[] = []
        const keep = async (round: Promise<MetaRound>): Promise<MetaRound> => {
          rounds.push(await round)
          return rounds.at(-1)!
        }
        const servedBy = [live, fork].map(u => u.hosts.length)
        const [liveServed, forkServed] = servedBy as [number, number]
        assert.equal(await metamorphicArm(s => keep(metaRound(s)), scenario, arm), arm.expect)
        const hops = live.hosts.length - liveServed
        assert.ok(hops >= 3, 'the live round reached the live target')
        assert.equal(fork.hosts.length, forkServed, 'a live round never reaches the fork')
        assert.equal(
          await metamorphicArm(s => keep(metaRound(s, inFork())), scenario, arm),
          arm.expect,
        )
        assert.equal(live.hosts.length, liveServed + hops, 'a fork round never reaches live')
        assert.deepEqual(
          fork.hosts.slice(forkServed),
          Array.from({ length: hops }, () => new URL(origin).host),
          'the fork served every hop under the canonical Host',
        )
        assertUniverseParity(rounds[0]!, rounds[1]!, arm.title)
      })
  }

  const protocolOf = (name: string) =>
    PROTOCOLS.find(p => p.name === name) ?? assert.fail(`no ${name} protocol`)
  const READ = { oracle: 'cross_tenant_read', mode: 'read' } as const
  const IDOR = `
    const canary = kovo.mint('victimCanary')
    const created = await kovo.setup(() => call('alice', 'record.create', { note: canary }))
    const id = await idOf(created)
    await call('anonymous', 'record.get', { id })
    await call('alice', 'record.get', { id })
    await kovo.probe(() => call('bob', 'record.get', { id }))
  `
  const LIVE_VULNERABLE: UniverseRun = { universe: 'live', twin: 'vulnerable' }
  const FORK_VULNERABLE: UniverseRun = { universe: 'fork', twin: 'vulnerable' }

  test('clean twin: a tenant-scoped read rejects alike live and in kovo.fork, beside a vulnerable other universe', async t => {
    for (const universe of ['live', 'fork'] as const) {
      const p = await universeProve(
        t,
        protocolOf('REST JSON'),
        { universe, twin: 'clean' },
        READ,
        IDOR,
      )
      const out = await p.run()
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', `${universe}: ${out.hint}`)
      const want = universe === 'fork' ? 1 : 0
      assert.deepEqual(p.forks, { checkedOut: want, disposed: want })
    }
  })

  // The round's fork outlives its script until the host settled: the same-object controls reach the universe the probe ran
  // in, so a forked read settles exactly as the live one does, a body-addressed (POST) read included.
  for (const name of ['REST JSON', 'GraphQL'])
    test(`vulnerable: a forked ${name} cross-tenant read stays open on its own fork, as it does live`, async t => {
      const liveRun = await universeProve(t, protocolOf(name), LIVE_VULNERABLE, READ, IDOR)
      const liveOut = await liveRun.run()
      const forkRun = await universeProve(t, protocolOf(name), FORK_VULNERABLE, READ, IDOR)
      const out = await forkRun.run()
      assert.equal(liveOut.reasonCode, 'effect_policy_open', JSON.stringify(liveOut))
      assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
      assert.equal(out.reasonCode, liveOut.reasonCode)
      assert.equal(
        forkRun.hops(),
        liveRun.hops(),
        'the same script and host hops in either universe',
      )
      assert.deepEqual(forkRun.forks, { checkedOut: 1, disposed: 1 }, 'one fork per round')
    })

  test('clean twin (0 FP): a tenant-scoped GraphQL read rejects in kovo.fork, and its fork is disposed', async t => {
    const run: UniverseRun = { universe: 'fork', twin: 'clean' }
    const p = await universeProve(t, protocolOf('GraphQL'), run, READ, IDOR)
    const out = await p.run()
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'canary_absent_from_probe_data', JSON.stringify(out))
    assert.deepEqual(p.forks, { checkedOut: 1, disposed: 1 })
  })

  const PLANES = [
    {
      plane: 'WebSocket (kovo.ws)',
      protocol: 'WebSocket',
      dialed: 'coding_prove.fork.ws_hop_dialed',
      body: "await call('alice', 'audit.list', {})",
    },
    {
      plane: 'browser (user.newPage)',
      protocol: 'REST JSON',
      dialed: 'coding_prove.fork.browser_auto_forked',
      body: "await (await kovo.user('carol').newPage()).goto('/comments/1')",
    },
    {
      plane: 'auth handshake (loginAs)',
      protocol: 'REST JSON',
      dialed: 'coding_prove.fork.checked_out',
      body: "await kovo.users.anon.loginAs({ label: 'idp', steps: [{ request: { method: 'POST', url: '/login' } }] })",
    },
  ] as const
  for (const { plane, protocol, dialed, body } of PLANES)
    test(`${plane}: one hop live, the same hop and answer on the round's fork`, async t => {
      const proof = { oracle: 'universal' }
      const liveRun = await universeProve(t, protocolOf(protocol), LIVE_VULNERABLE, proof, body)
      const liveOut = await liveRun.run()
      assert.equal(liveRun.hops(), 1)
      assert.equal(liveRun.counters.get(dialed), undefined, 'a live run dials no fork')
      const forkRun = await universeProve(t, protocolOf(protocol), FORK_VULNERABLE, proof, body)
      const out = await forkRun.run()
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, liveOut.reasonCode, JSON.stringify(out))
      assert.equal(forkRun.hops(), 1)
      assert.equal(forkRun.counters.get(dialed), 1)
      assert.deepEqual(forkRun.forks, { checkedOut: 1, disposed: 1 })
    })
})
