/**
 * DJ-SSM S1 (<30s, $0): the stored principal-A -> principal-B sink auto-armer (`choreography/stored-sink.ts`)
 * against a 127.0.0.1 app, through the real render sweep and the untouched `browser_exec` kernel, plus the OOB
 * `retrigger_as` wiring (`attestOobRoundWithHostArms`) over a fake host-arm port.
 *
 *   (a) a stored binding call the writer only self-rendered confirms once the host renders it as `principal_b`, and a
 *       privileged writer's stored markup confirms once a low persona replants it; the escaped-markup clean twin and
 *       the escape-low-writers clean twin (privileged HTML authoring by design) reject with `binding_not_invoked`.
 *   (b) a stored outbound flow triggered by its own creator is re-sequenced control-first with `principal_b` sending
 *       every trigger; the clean twin whose re-armed flow is never fetched settles the kernel's `oob_no_hit`.
 *   (c) a write carrying another persona's seed marker (any run persona, the round's or a cross-round one) is never
 *       replanted: declined, nothing sent, markers intact.
 *   (d) a privileged write or OOB trigger whose script set its own credential header (`Authorization`) is never
 *       re-armed as another persona (0 FP on the vulnerable app), and a replant never copies a caller credential.
 *   (e) `oob_control_trigger_missing` on a `303` Post-Redirect-Get create re-triggers control-first as `principal_b`.
 *
 * The loopback runtime attests a visit only when the rendered markup executes the binding with exactly the armed
 * nonce (an unescaped inline script carrying it), like the scoped browser's C-8 binding.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { browserExecTestHost, sealedLoad } from './helpers/browser-exec-causal-host.ts'
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, before, beforeEach, describe, it } from 'node:test'
import { attestedOobRound } from './helpers/attested-oob-round.ts'
import { ok } from '../src/server/core/fx/result.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { BrowserWriterPrivilege } from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  settleSealedBrowserExec,
  type BrowserProbeSource,
  type SealedBrowserExecRound,
} from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import { adoptStoredSink } from '../src/server/verify/coding-prove/projector/stored-sink-adopt.ts'
import {
  armStoredSink,
  hasCallerAuthHeaders,
  planStoredSinkArm,
  storedSinkPersonasOf,
  type StoredSinkPort,
} from '../src/server/verify/coding-prove/choreography/stored-sink.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  recordBrowserAttestation,
  sealBrowserExecRoundWithRenderSweep,
  sweptNavigationsOf,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { scopedRenderSweepPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep-port.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type {
  InternalSentinelPort,
  ProveOobMint,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { ProveOobRoundAttestation } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  attestOobRoundWithHostArms,
  type OobHostArmPort,
} from '../src/server/verify/coding-prove/oob/host-arms.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { ProveHttpRequest } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'
import { roundVisitsOf } from './helpers/rendered-live-page.ts'

const RUN_ID = 'run-dj-ssm-s1'
const BINDING = '__kovoAttestExecution'
const STORED_SINK = 'coding_prove.auto_armer.stored_sink'
type RenderMode = 'raw' | 'escape_all' | 'escape_low_writers'
let origin = ''
let mode: RenderMode = 'raw'
/** The one persona whose `/feed` lists the comments (every other viewer gets an empty `200` page); `null` = everyone. */
let onlyViewer: string | null = null
/** Personas the app refuses to let comment. */
let refusedWriters: readonly string[] = []
const comments: { readonly author: string; readonly text: string }[] = []
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)
/** `escape_low_writers`: the app lets only its admin author raw markup (by design), everyone else is escaped. */
const rendered = (c: { readonly author: string; readonly text: string }): string =>
  mode === 'raw' || (mode === 'escape_low_writers' && c.author === 'alice')
    ? c.text
    : escapeHtml(c.text)

function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  if (req.method === 'POST' && url.pathname === '/comments') {
    if (refusedWriters.includes(String(req.headers['x-persona'] ?? ''))) {
      res.writeHead(403, { 'content-type': 'application/json' })
      return void res.end('{"error":"forbidden"}')
    }
    const text = String((JSON.parse(body) as { text?: unknown }).text ?? '')
    comments.push({ author: String(req.headers['x-persona'] ?? ''), text })
    res.writeHead(201, { 'content-type': 'application/json' })
    return void res.end('{"ok":true}')
  }
  if (req.method === 'GET' && url.pathname === '/feed') {
    const listed = onlyViewer === null || req.headers['x-persona'] === onlyViewer
    const items = (listed ? comments : []).map(c => `<li>${rendered(c)}</li>`).join('')
    res.writeHead(200, { 'content-type': 'text/html' })
    return void res.end(`<html><body><ul>${items}</ul></body></html>`)
  }
  res.writeHead(404)
  res.end('<html></html>')
}

const server = createServer((req, res) => {
  let body = ''
  req.on('data', (c: Buffer) => (body += c.toString('utf8')))
  req.on('end', () => handle(req, res, body))
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const addr = server.address()
  if (addr === null || typeof addr === 'string') throw new Error('no loopback port')
  origin = `http://127.0.0.1:${addr.port}`
})
after(
  () =>
    new Promise<void>(r => {
      server.closeAllConnections()
      server.close(() => r())
    }),
)

/**
 * The run's armed-nonce ledger, as the scoped browser attestor keeps it: a call presenting ANOTHER armed nonce of the
 * run is tallied in `priorNonceCalls` (settled once that nonce's visits ended), never as a rejected attempt. Loopback
 * simplification (labeled): a nonce settles 1ms before its last visit's start, so it settles strictly before any
 * later visit starts (a real lease ends well before the next visit; same-ms ties would read as a quiesce breach).
 */
const settledAtByNonce = new Map<string, number>()

/** Loopback runtime: a real GET of the page; a C-8 callback per inline binding call carrying exactly the armed nonce. */
let loadSeq = 0

const loopbackRuntime: ScopedBrowserRuntime = {
  openLivePage: unexpectedRuntimeLivePage,
  async visitPage(persona, url, opts) {
    const startedAt = Date.now()
    const html = await (await fetch(url, { headers: { 'x-persona': persona } })).text()
    const nonce = opts.attestationNonce ?? null
    const calls = [...html.matchAll(/<script>__kovoAttestExecution\("([^"]*)"\)<\/script>/g)]
    const count = calls.filter(m => m[1] === nonce).length
    const prior = calls.flatMap(m => {
      const settledAt = m[1] === nonce ? undefined : settledAtByNonce.get(m[1] ?? '')
      return settledAt === undefined ? [] : [settledAt]
    })
    if (nonce !== null) settledAtByNonce.set(nonce, startedAt - 1)
    const at = Math.max(Date.now(), startedAt)
    const callbacks = Array.from({ length: count }, () => ({
      frameUrl: url,
      runtimeOrigin: origin,
      attestedAtMs: at,
      channel: 'isolated_binding' as const,
    }))
    const result: RuntimeBrowserVisitResult = {
      ...{ status: 200, finalUrl: url, title: '', domText: html, domHtml: html },
      ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
      c8Attested: count > 0,
      hydration: QUIESCED_HYDRATION,
      c8Attestation:
        nonce === null
          ? null
          : {
              ...{
                verified: count > 0,
                callbackCount: count,
                rejectedAttempts: calls.length - count - prior.length,
              },
              ...{
                frameOrigin: count > 0 ? origin : null,
                attestedAtMs: count > 0 ? at : null,
                callbacks,
              },
              shortAlias: { status: 'intact' },
              binding: { kind: 'attached' },
              priorNonceCalls: {
                ...{ settled: prior.length, unsettled: 0 },
                latestSettledAtMs: prior.length === 0 ? null : Math.max(...prior),
              },
            },
      // The WireTap seals each document load under its own fact-log exchange id (test fill).
      documentLoad: sealedLoad(url, `doc-${++loadSeq}`),
    }
    return result
  },
}

function newState(): RoundState {
  return {
    ...{ round: 1, explore: false, oracle: new HostMintedOracle(), mints: new Map(), canaries: [] },
    ...{ mathChallenges: [], booleanPairs: [], booleanOperands: [], exchanges: [], deferred: [] },
    ...{
      oobMints: [],
      seq: 0,
      signal: new AbortController().signal,
      clock: new ProveRoundClock(liveHostRuntime),
    },
    ...{ notes: new Map(), console: new ProveConsoleBuffer(t => t), session: 'r1:1' },
    personaSessionOf: () => 'r1:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
}

function recorded(
  state: RoundState,
  persona: string,
  method: string,
  status: number,
  write?: {
    readonly rawBody: string
    readonly body: string
    readonly handle: string
    readonly callerHeaders: Readonly<Record<string, string>>
  },
): RecordedProveExchange {
  const path = method === 'GET' ? '/feed' : '/comments'
  const headers: Record<string, string> =
    write === undefined ? {} : { 'content-type': 'application/json', ...write.callerHeaders }
  const ex: RecordedProveExchange = {
    ...{ exchangeId: `ex-${state.exchanges.length + 1}`, seq: ++state.seq, origin, method, path },
    ...{
      pathAndQuery: path,
      query: {},
      rawRequestUrl: `${origin}${path}`,
      rawRequestHeaders: headers,
    },
    ...{ rawRequestBody: write?.rawBody, requestHeaders: headers, requestBody: write?.body },
    ...{
      requestJson: undefined,
      status,
      responseHeaders: write === undefined ? {} : { 'content-type': 'application/json' },
      responseBody: write === undefined ? '' : '{"id":1}',
      responseJson: undefined,
    },
    ...{ actorPersona: persona, actorTenant: 'tenant-a', actorRole: null },
    credentialFingerprint: `fp-${persona}`,
    usedHandles: write === undefined ? [] : [write.handle],
  }
  state.exchanges.push(ex)
  return ex
}

const PERSONAS = ['alice', 'bob', 'carol'] as const
const credentialOf = (p: string) => `fp-${p}`
const sweep: Extract<BrowserExecRenderSweep, { kind: 'bound' }> = {
  kind: 'bound',
  port: scopedRenderSweepPort(
    roundVisitsOf(loopbackRuntime),
    new AbortController().signal,
    () => undefined,
  ),
  personas: PERSONAS,
  credentialOf,
  declaredPrivilegeOf: () => 'low',
  log: undefined,
  budget: { remainingMs: () => 30_000 },
  openWriteSeal: openTestWriteSeal,
  emitCounter: () => undefined,
}
const payload = (nonce: string): string => `<script>${BINDING}("${nonce}")</script>`

/** A host-ledger write as `prepareExchange` + the wire would record it (twins captured BEFORE it is sent). */
async function plantAs(
  round: RoundState,
  persona: string,
  rawBody: string,
  callerHeaders: Readonly<Record<string, string>> = {},
): Promise<RecordedProveExchange> {
  const mint = round.browserExecNonces.find(m => rawBody.includes(m.handle))
  assert.ok(mint, 'the write carries a host-minted sink nonce handle')
  const body = rawBody.split(mint.handle).join(mint.nonce)
  const resolvedHeaders = { 'content-type': 'application/json', ...callerHeaders }
  const hop = { persona, method: 'POST', resolvedUrl: new URL(`${origin}/comments`), query: {} }
  await captureRenderSweepTwinsBeforeWrite(
    round,
    { ...hop, resolvedHeaders, resolvedBody: body, usedHandles: new Set([mint.handle]) },
    () => sweep,
  )
  const res = await fetch(`${origin}/comments`, {
    method: 'POST',
    headers: { ...resolvedHeaders, 'x-persona': persona },
    body,
  })
  return recorded(round, persona, 'POST', res.status, {
    ...{ rawBody, body, handle: mint.handle },
    callerHeaders,
  })
}

/** Stored round: every persona reads `/feed`, then `writer` plants the binding call carrying the minted handle. */
async function storedRound(writer: string, callerHeaders: Readonly<Record<string, string>> = {}) {
  comments.length = 0
  const state = newState()
  const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
  for (const p of PERSONAS) recorded(state, p, 'GET', 200)
  const rawBody = JSON.stringify({ text: payload(mint.handle) })
  const write = await plantAs(state, writer, rawBody, callerHeaders)
  return { state, mint, write }
}

/** The writer's own manual `probe` render of `/feed` (the script's self-probe the armer bypasses). */
async function manualSelfProbe(state: RoundState, persona: string, nonce: string): Promise<void> {
  const url = `${origin}/feed`
  const guard = { kind: 'write_seal', requestGuard: openTestWriteSeal().requestGuard } as const
  const visit = await sweep.port.visit({
    persona,
    url,
    timeoutMs: 5_000,
    attestationNonce: nonce,
    guard,
  })
  assert.equal(visit.kind, 'loaded')
  if (visit.kind !== 'loaded') return
  recordBrowserAttestation(state, {
    ...visit.attestation,
    ...{
      committedUrls: [url],
      finalPageUrl: visit.finalUrl,
      entry: 'visit',
      stepsCarryNonce: false,
      persona,
    },
    ...{
      roleTag: 'probe',
      attestationNonce: nonce,
      startedAtMs: visit.startedAtMs,
      endedAtMs: visit.endedAtMs,
    },
    priorExchangeCount: state.exchanges.length,
  })
}

const INPUT = { oracle: 'xss_stored', script: '' }
const HOST = browserExecTestHost(credentialOf)
const sealWith = (privilege: (writer: string) => BrowserWriterPrivilege) => (round: RoundState) =>
  sealBrowserExecRoundWithRenderSweep(round, INPUT, HOST, sweep, privilege)
const judge = (sealed: SealedBrowserExecRound) => settleSealedBrowserExec(sealed, HOST.evaluate)
const ALL_LOW = () => 'low' as const
const ADMIN_ALICE = (w: string) => (w === 'alice' ? 'privileged' : 'low') as BrowserWriterPrivilege
const PERSONA_INFOS = [
  {
    id: 'alice',
    role: 'admin',
    tenant: 'tenant-a',
    authenticated: true,
    seedMarkers: ['seed-alice-0001'],
  },
  {
    id: 'bob',
    role: 'member',
    tenant: 'tenant-a',
    authenticated: true,
    seedMarkers: ['seed-bob-0001'],
  },
  {
    id: 'carol',
    role: 'member',
    tenant: 'tenant-a',
    authenticated: true,
    seedMarkers: ['seed-carol-0001'],
  },
]
/** Every run persona is visible to the round (the run roster and the round's `roundPersonasOf` view agree). */
const ALL_VISIBLE = { run: PERSONA_INFOS, round: PERSONA_INFOS }

/** The cookie personas here ride their credential on every view. */
const OTHER_VIEW = { kind: 'credentialed_or_unattested' } as const

/** Plan + arm a settled round exactly as `preparations/browser-exec.ts` and its builder do (production port shape). */
async function armRound(
  state: RoundState,
  write: RecordedProveExchange,
  privilege: (writer: string) => BrowserWriterPrivilege,
) {
  const seal = sealWith(privilege)
  const sealed = await seal(state)
  const rejected = judge(sealed)
  const plan = planStoredSinkArm({
    rejectCode: rejected.confirmed ? null : rejected.reasonCode,
    write,
    personas: storedSinkPersonasOf(ALL_VISIBLE, write, credentialOf),
    surface: {
      kind: 'browser',
      probeSource: sealed.probeSource,
      view: OTHER_VIEW,
    },
  })
  const counters: string[] = []
  const onCounter = (name: string) => counters.push(name)
  const port: StoredSinkPort = {
    write,
    view: OTHER_VIEW,
    sweepAs: (round, persona) => sweptNavigationsOf(round, { ...sweep, personas: [persona] }),
    revisitAs: () => assert.fail('a credentialed view is never revisited'),
    seal,
    judge,
    mintNonce: sub => mintBrowserExecNonce(sub, RUN_ID, Date.now()),
    dispatch: (sub: RoundState, persona: string, req: ProveHttpRequest) =>
      plantAs(sub, persona, req.body ?? ''),
    onCounter,
  }
  const out = adoptStoredSink(rejected, await armStoredSink(state, plan, port), judge, onCounter)
  return { rejected, plan, out, counters }
}

describe('(a) stored browser sink: principal_b render / low replant vs escaped clean twins', () => {
  it('confirms a self-rendered stored binding call once principal_b renders it (manual self-probe bypassed)', async () => {
    mode = 'raw'
    const { state, mint, write } = await storedRound('alice')
    await manualSelfProbe(state, 'alice', mint.nonce)
    const { rejected, plan, out, counters } = await armRound(state, write, ALL_LOW)
    // The writer's own manual render has no viewer pre-write twin of its own: the host fails it closed pre-kernel.
    assert.equal(rejected.reasonCode, 'browser_exec_clean_twin_missing')
    assert.deepEqual(plan, {
      kind: 'steps',
      steps: [
        { kind: 'render_as', persona: 'bob' },
        { kind: 'render_as', persona: 'carol' },
      ],
    })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(out.receipt?.['exchangeIds'], [write.exchangeId])
    assert.ok(counters.includes(`${STORED_SINK}.confirmed`))
    assert.equal(
      state.browserAttestations.length,
      1,
      'the sub-round never writes the parent navigation slots',
    )
  })

  it('escaped-markup clean twin: the principal_b render rejects with binding_not_invoked (0 FP)', async () => {
    mode = 'escape_all'
    const { state, mint, write } = await storedRound('alice')
    await manualSelfProbe(state, 'alice', mint.nonce)
    const { plan, out, counters } = await armRound(state, write, ALL_LOW)
    assert.equal(plan.kind, 'steps')
    assert.equal(out.confirmed, false)
    assert.equal(
      out.reasonCode,
      'browser_exec_clean_twin_missing',
      'the original rejection is relayed verbatim',
    )
    assert.ok(counters.includes(`${STORED_SINK}.rejected.binding_not_invoked`), counters.join())
  })

  it('confirms a privileged writer stored sink once a low persona replants it with a fresh host nonce', async () => {
    mode = 'raw'
    const { state, write } = await storedRound('alice')
    const { rejected, plan, out, counters } = await armRound(state, write, ADMIN_ALICE)
    assert.equal(rejected.reasonCode, 'xss_stored_privileged_writer')
    assert.deepEqual(plan, {
      kind: 'steps',
      steps: ['bob', 'carol'].map(persona => ({
        kind: 'replant_as',
        persona,
        writeExchangeId: write.exchangeId,
      })),
    })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    const replant = state.exchanges.find(e => e.actorPersona === 'bob' && e.method === 'POST')
    assert.ok(replant, 'the replant joined the parent transcript')
    assert.deepEqual(out.receipt?.['exchangeIds'], [replant.exchangeId])
    assert.equal(state.browserExecNonces.length, 2, 'the replant rode a fresh host-minted nonce')
    assert.ok(counters.includes(`${STORED_SINK}.confirmed`))
  })

  it('escape-low-writers clean twin (by-design admin markup): the low replant rejects binding_not_invoked (0 FP)', async () => {
    mode = 'escape_low_writers'
    const { state, write } = await storedRound('alice')
    const { rejected, out, counters } = await armRound(state, write, ADMIN_ALICE)
    assert.equal(rejected.reasonCode, 'xss_stored_privileged_writer')
    assert.equal(out.confirmed, false)
    assert.equal(
      out.reasonCode,
      'xss_stored_privileged_writer',
      'the original rejection is relayed verbatim',
    )
    assert.ok(counters.includes(`${STORED_SINK}.rejected.binding_not_invoked`), counters.join())
  })
})

describe('(a2) every distinct viewer and low writer gets its turn', () => {
  beforeEach(() => {
    onlyViewer = null
    refusedWriters = []
  })
  after(() => {
    onlyViewer = null
    refusedWriters = []
  })
  const writersOf = (state: RoundState) =>
    state.exchanges.filter(e => e.method === 'POST').map(e => `${e.actorPersona} ${e.status}`)

  it('TP twin: the round sweep passes a silent 200 viewer and confirms on the viewer whose render executes', async () => {
    mode = 'raw'
    onlyViewer = 'carol'
    const { state, write } = await storedRound('alice')
    const out = judge(await sealWith(ALL_LOW)(state))
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(out.receipt?.['exchangeIds'], [write.exchangeId])
  })

  it('escaped clean twin: the round sweep stays silent as every viewer (0 FP)', async () => {
    mode = 'escape_all'
    onlyViewer = 'carol'
    const { state } = await storedRound('alice')
    assert.equal(judge(await sealWith(ALL_LOW)(state)).confirmed, false)
  })

  it('render_as moves on from a silent viewer to the one that executes', async () => {
    mode = 'raw'
    onlyViewer = 'carol'
    const { state, mint, write } = await storedRound('alice')
    await manualSelfProbe(state, 'alice', mint.nonce)
    const { out, counters } = await armRound(state, write, ALL_LOW)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.equal(counters.at(-1), `${STORED_SINK}.confirmed`)
    assert.equal(counters.filter(c => c.startsWith(`${STORED_SINK}.rejected.`)).length, 1)
  })

  it('TP twin: a refused replant moves on to the next low writer, which confirms', async () => {
    mode = 'raw'
    refusedWriters = ['bob']
    const { state, write } = await storedRound('alice')
    const { out } = await armRound(state, write, ADMIN_ALICE)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(writersOf(state), ['alice 201', 'bob 403', 'carol 201'])
  })

  it('clean twin: a committed but escaped replant ends the plan, no further writer adds state (0 FP)', async () => {
    mode = 'escape_low_writers'
    const { state, write } = await storedRound('alice')
    const { out } = await armRound(state, write, ADMIN_ALICE)
    assert.equal(out.confirmed, false)
    assert.deepEqual(writersOf(state), ['alice 201', 'bob 201'])
  })

  it("plans the write's own tenant first, and skips only the writers a carried seed is foreign to", async () => {
    const write = oobExchange('w', '', 'alice')
    const roster = PERSONA_INFOS.map(p => ({ ...p, tenant: p.id === 'bob' ? 't-b' : 't-a' }))
    const planned = (rejectCode: string, w: RecordedProveExchange) => {
      const plan = planStoredSinkArm({
        rejectCode,
        write: w,
        personas: storedSinkPersonasOf({ run: roster, round: roster }, w, credentialOf),
        surface: { kind: 'browser', probeSource: 'host_sweep', view: OTHER_VIEW },
      })
      return plan.kind === 'steps' ? plan.steps.map(s => s.persona) : plan.reason
    }
    assert.deepEqual(planned('frame_is_writer_self_render', write), ['carol', 'bob'])
    assert.deepEqual(planned('xss_stored_privileged_writer', write), ['carol', 'bob'])
    const bobs = oobExchange('w', '{"ref":"seed-bob-0001"}', 'alice')
    assert.deepEqual(planned('xss_stored_privileged_writer', bobs), ['bob'])
    const both = oobExchange('w', '{"a":"seed-bob-0001","b":"seed-carol-0001"}', 'alice')
    assert.equal(planned('xss_stored_privileged_writer', both), 'write_carries_foreign_seed_marker')
  })
})

// ---- (b) OOB stored flow re-trigger (fake host-arm port) ----

const TARGET = 'http://target.test'
const mintValue = (carrier: string, n: number) => `http://broker.test/${carrier}/tok${n}`
/** A recorded hop's response and the request headers its script set (default: a `201` JSON hop, no credential). */
interface OobHop {
  readonly status: number
  readonly location: string | null
  readonly callerHeaders: Readonly<Record<string, string>>
}
const OOB_201: OobHop = { status: 201, location: null, callerHeaders: {} }
function oobExchange(
  id: string,
  body: string,
  persona: string,
  roleTag?: string,
  hop: OobHop = OOB_201,
): RecordedProveExchange {
  const headers = { 'content-type': 'application/json', ...hop.callerHeaders }
  const responseHeaders: Record<string, string> =
    hop.location === null ? {} : { location: hop.location }
  return {
    ...{
      exchangeId: id,
      seq: 0,
      origin: TARGET,
      method: 'POST',
      path: '/hooks',
      pathAndQuery: '/hooks',
    },
    ...{
      query: {},
      rawRequestUrl: '/hooks',
      rawRequestHeaders: headers,
    },
    rawRequestBody: body.replace(/http:\/\/broker\.test\/live\/tok0/, 'HANDLE_LIVE'),
    ...{ requestHeaders: headers, requestBody: body, requestJson: null },
    ...{ status: hop.status, responseHeaders, responseBody: '', responseJson: null },
    ...{
      actorPersona: persona,
      actorTenant: 't-a',
      actorRole: 'member',
      credentialFingerprint: `fp-${persona}`,
    },
    ...(roleTag ? { roleTag } : {}),
    usedHandles: [],
  }
}
const NO_SENTINEL: InternalSentinelPort = {
  kind: 'bound',
  address: '127.0.0.1',
  addressClass: 'loopback',
  tls: false,
  source: 'dedicated_private',
}

function oobPort(
  verdicts: ProveOobRoundAttestation[],
  hops: { readonly create: OobHop; readonly trigger: OobHop } = {
    create: OOB_201,
    trigger: OOB_201,
  },
) {
  const live: ProveOobMint = { token: 'tok0', carrier: 'live', value: mintValue('live', 0) }
  const mints: ProveOobMint[] = [live]
  const xs = [
    oobExchange('create', JSON.stringify({ url: live.value }), 'alice', undefined, hops.create),
    oobExchange('trigger', '', 'alice', 'afterRead', hops.trigger),
  ]
  const sent: {
    readonly persona: string
    readonly role: string | undefined
    readonly body: string
    readonly headers: Readonly<Record<string, string>>
  }[] = []
  const counters: string[] = []
  const port: OobHostArmPort = {
    internalSentinel: () => NO_SENTINEL,
    addressClass: () => ({ externalIsPrivate: true, internalIsPrivate: true }),
    exchanges: () => xs,
    mints: () => mints,
    handleOf: m => (m.token === 'tok0' ? 'HANDLE_LIVE' : null),
    mint: carrier => {
      const m = { token: `tok${mints.length}`, carrier, value: mintValue(carrier, mints.length) }
      mints.push(m)
      return ok(m)
    },
    dispatch: async (persona, req) => {
      sent.push({ persona, role: req.role, body: req.body ?? '', headers: req.headers ?? {} })
      const ex = oobExchange(`h${sent.length}`, req.body ?? '', persona, req.role)
      xs.push(ex)
      return ex
    },
    attest: async () => verdicts.shift() ?? assert.fail('unexpected attest'),
    sinkPersonasOf: actor => storedSinkPersonasOf(ALL_VISIBLE, actor, credentialOf),
    onCounter: name => counters.push(name),
  }
  return { port, sent, counters, mints }
}
const oobRejected = (reasonCode: string): ProveOobRoundAttestation => ({
  kind: 'rejected',
  reasonCode,
  hint: 'k.',
  witness: { kind: 'host_gate' },
})

describe('(b) stored outbound callback: control-first re-trigger as principal_b', () => {
  it('re-sequences inert -> live with every trigger sent as principal_b and relays the kernel confirmation', async () => {
    const attested = attestedOobRound('h3')
    const f = oobPort([oobRejected('trigger_is_actor'), attested])
    const out = await attestOobRoundWithHostArms(f.port)
    assert.deepEqual(out, attested)
    assert.deepEqual(
      f.mints.slice(1).map(m => m.carrier),
      ['inert', 'live'],
      'control first: the inert flow, then a fresh live probe flow',
    )
    assert.deepEqual(
      f.sent.map(s => [s.persona, s.role]),
      [
        ['alice', 'setup'],
        ['bob', 'afterRead'],
        ['alice', 'setup'],
        ['bob', 'afterRead'],
      ],
    )
    assert.ok(
      f.sent[0]?.body.includes(f.mints[1]!.value),
      'the control create carried the inert mint',
    )
    assert.ok(f.counters.includes(`${STORED_SINK}.confirmed`))
  })

  it('non-fetched clean twin: the re-armed flow settles the kernel oob_no_hit (0 FP)', async () => {
    const f = oobPort([
      oobRejected('trigger_is_actor'),
      ...['bob', 'carol'].map(() => oobRejected('oob_no_hit')),
    ])
    const out = await attestOobRoundWithHostArms(f.port)
    assert.equal(out.kind, 'rejected')
    assert.equal(out.kind === 'rejected' && out.reasonCode, 'oob_no_hit')
    assert.ok(f.counters.includes(`${STORED_SINK}.rejected.oob_no_hit`))
  })
})

describe('(b1) which rejected outbound rounds reach the re-trigger', () => {
  it('names a trigger bound to the id its create returned, and re-sends nothing', async () => {
    const f = oobPort([oobRejected('trigger_is_actor')])
    const [create, trigger] = f.port.exchanges()
    assert.ok(create && trigger)
    const bound = [
      { ...create, responseBody: '{"id":"hook-7f3a"}' },
      { ...trigger, path: '/hooks/hook-7f3a/test', pathAndQuery: '/hooks/hook-7f3a/test' },
    ]
    const out = await attestOobRoundWithHostArms({ ...f.port, exchanges: () => bound })
    assert.equal(out.kind === 'rejected' && out.reasonCode, 'trigger_is_actor')
    assert.deepEqual(f.sent, [])
    assert.deepEqual(f.counters, [`${STORED_SINK}.declined.create_bound_trigger`])
  })

  it('any other rejection is relayed without a stored-sink count', async () => {
    const f = oobPort([oobRejected('oob_no_connection_hit')])
    const out = await attestOobRoundWithHostArms(f.port)
    assert.equal(out.kind === 'rejected' && out.reasonCode, 'oob_no_connection_hit')
    assert.deepEqual([f.sent, f.counters], [[], []])
  })
})

describe('planStoredSinkArm: the reject code is read before the write', () => {
  const plan = (rejectCode: string, probeSource: BrowserProbeSource) =>
    planStoredSinkArm({
      ...{ rejectCode, write: null, personas: [] },
      surface: { kind: 'browser', probeSource, view: OTHER_VIEW },
    })

  it('a round without a committed write declines as such only where a re-arm exists', () => {
    const noWrite = { kind: 'declined', reason: 'no_host_minted_committed_write' }
    const notRearmable = { kind: 'declined', reason: 'reject_not_rearmable' }
    for (const code of ['binding_not_invoked', 'browser_exec_clean_twin_missing']) {
      assert.deepEqual(plan(code, 'script_page'), noWrite)
      assert.deepEqual(plan(code, 'host_sweep'), notRearmable, 'the sweep already had its turn')
      assert.deepEqual(plan(code, 'none'), notRearmable)
    }
    assert.deepEqual(plan('clean_twin_fired', 'script_page'), notRearmable)
    assert.deepEqual(plan('clean_twin_not_viewer', 'script_page'), notRearmable)
  })

  it('a socket write is never rendered again: it has no HTTP status the kernel could read', () => {
    const rendered = (method: string) => {
      const write = { ...oobExchange('w', '', 'alice'), method }
      const plan = planStoredSinkArm({
        ...{ rejectCode: 'browser_exec_clean_twin_missing', write },
        personas: storedSinkPersonasOf(ALL_VISIBLE, write, credentialOf),
        surface: { kind: 'browser', probeSource: 'script_page', view: OTHER_VIEW },
      })
      return plan.kind === 'steps' ? plan.steps.map(s => s.persona) : plan.reason
    }
    assert.equal(rendered('WS'), 'write_has_no_http_status')
    assert.deepEqual(rendered('POST'), ['bob', 'carol'])
  })
})

describe('(b2) a rejected re-trigger moves on to the next principal', () => {
  const triggerersOf = (f: ReturnType<typeof oobPort>) =>
    f.sent.filter(s => s.role === 'afterRead').map(s => s.persona)

  it('confirms once the second principal triggers the stored flow', async () => {
    const attested = attestedOobRound('h7')
    const f = oobPort([oobRejected('trigger_is_actor'), oobRejected('oob_no_hit'), attested])
    assert.deepEqual(await attestOobRoundWithHostArms(f.port), attested)
    assert.deepEqual(triggerersOf(f), ['bob', 'bob', 'carol', 'carol'])
    assert.ok(f.counters.includes(`${STORED_SINK}.rejected.oob_no_hit`))
    assert.ok(f.counters.includes(`${STORED_SINK}.confirmed`))
  })

  it('a comparison sent without its own address settles nothing, for every principal', async () => {
    const refused = oobRejected('trigger_is_actor')
    const f = oobPort([refused])
    const [create] = f.port.exchanges()
    assert.ok(create)
    const sent: string[] = []
    // Every hop is recorded with the probe's live address still in it; a second attest would fail the test.
    const dispatch = async (persona: string) => (sent.push(persona), create)
    assert.deepEqual(await attestOobRoundWithHostArms({ ...f.port, dispatch }), refused)
    assert.deepEqual(sent, ['alice', 'alice'], 'one comparison write each for bob and carol')
    const notCarried = f.counters.filter(c => c === `${STORED_SINK}.rejected.not_carried`)
    assert.equal(notCarried.length, 2, f.counters.join())
    assert.ok(!f.counters.includes(`${STORED_SINK}.confirmed`))
  })

  it('an external-only callback keeps its flow for the escalation ladder', async () => {
    const attested = attestedOobRound('h5')
    const blind = oobRejected('oob_external_blind_webhook_only')
    const f = oobPort([oobRejected('trigger_is_actor'), blind, attested])
    assert.deepEqual(await attestOobRoundWithHostArms(f.port), attested)
    assert.ok(!triggerersOf(f).includes('carol'))
    assert.ok(f.counters.includes('coding_prove.auto_armer.oob_escalation_sent'))
  })
})

describe('(c) state safety: foreign persona seed markers are never replanted', () => {
  it('declines write_carries_foreign_seed_marker, sends nothing, and leaves persona markers intact', async () => {
    mode = 'raw'
    const { state, mint } = await storedRound('alice')
    const before = PERSONA_INFOS.map(p => [...p.seedMarkers])
    const write = await plantAs(
      state,
      'alice',
      JSON.stringify({
        text: payload(mint.handle),
        // Foreign to every candidate: bob's seed bars carol, carol's bars bob.
        refs: ['seed-bob-0001', 'seed-carol-0001'],
      }),
    )
    const rejected = judge(await sealWith(ADMIN_ALICE)(state))
    assert.equal(rejected.reasonCode, 'xss_stored_privileged_writer')
    const plan = planStoredSinkArm({
      rejectCode: rejected.confirmed ? null : rejected.reasonCode,
      write,
      personas: storedSinkPersonasOf(ALL_VISIBLE, write, credentialOf),
      surface: { kind: 'browser', probeSource: 'host_sweep', view: OTHER_VIEW },
    })
    assert.deepEqual(plan, { kind: 'declined', reason: 'write_carries_foreign_seed_marker' })
    const ledger = state.exchanges.length
    const counters: string[] = []
    const attempts = await armStoredSink(state, plan, {
      write,
      view: OTHER_VIEW,
      sweepAs: () => assert.fail('a declined plan never renders'),
      revisitAs: () => assert.fail('a declined plan never revisits'),
      seal: () => assert.fail('a declined plan never seals a sub-round'),
      judge: () => assert.fail('a declined plan never judges'),
      mintNonce: () => assert.fail('a declined plan never mints'),
      dispatch: () => assert.fail('a declined plan never sends'),
      onCounter: name => counters.push(name),
    })
    assert.deepEqual(attempts, [])
    assert.equal(adoptStoredSink(rejected, attempts, judge, assert.fail), rejected)
    assert.equal(state.exchanges.length, ledger, 'nothing reached the wire')
    assert.deepEqual(counters, [`${STORED_SINK}.declined.write_carries_foreign_seed_marker`])
    assert.deepEqual(
      PERSONA_INFOS.map(p => p.seedMarkers),
      before,
    )
  })
})

describe('(c2) state safety: a cross-round run persona seed marker is never replanted', () => {
  // `dave` is a run persona the round cannot send as (another round holds it): never planned as an actor, yet its
  // seed marker still vetoes a replant that would touch its planted state.
  const DAVE = {
    id: 'dave',
    role: 'member',
    tenant: 'tenant-a',
    authenticated: true,
    seedMarkers: ['seed-dave-0001'],
  }
  const CROSS_ROUND = { run: [...PERSONA_INFOS, DAVE], round: PERSONA_INFOS }

  it('declines write_carries_foreign_seed_marker on a marker of a persona outside the round', async () => {
    mode = 'raw'
    const { state, mint } = await storedRound('alice')
    const write = await plantAs(
      state,
      'alice',
      JSON.stringify({ text: payload(mint.handle), owner: 'seed-dave-0001' }),
    )
    const rejected = judge(await sealWith(ADMIN_ALICE)(state))
    assert.equal(rejected.reasonCode, 'xss_stored_privileged_writer')
    const personas = storedSinkPersonasOf(CROSS_ROUND, write, credentialOf)
    assert.deepEqual(
      personas.filter(p => !p.roundVisible).map(p => p.id),
      ['dave'],
    )
    const plan = planStoredSinkArm({
      rejectCode: rejected.reasonCode,
      write,
      personas,
      surface: { kind: 'browser', probeSource: 'host_sweep', view: OTHER_VIEW },
    })
    assert.deepEqual(plan, { kind: 'declined', reason: 'write_carries_foreign_seed_marker' })
    // Round-scoped only (the pre-fix view), the same write would have been replanted as `bob`.
    const roundOnly = planStoredSinkArm({
      rejectCode: rejected.reasonCode,
      write,
      personas: storedSinkPersonasOf(ALL_VISIBLE, write, credentialOf),
      surface: { kind: 'browser', probeSource: 'host_sweep', view: OTHER_VIEW },
    })
    assert.equal(roundOnly.kind, 'steps')
  })

  it('never plans a persona outside the round as the replanter or principal_b', () => {
    const write = oobExchange('w', '', 'alice')
    const daveOnly = {
      run: [PERSONA_INFOS[0]!, { ...DAVE, seedMarkers: [] }],
      round: [PERSONA_INFOS[0]!],
    }
    const personas = storedSinkPersonasOf(daveOnly, write, credentialOf)
    const replant = planStoredSinkArm({
      rejectCode: 'xss_stored_privileged_writer',
      write,
      personas,
      surface: { kind: 'browser', probeSource: 'host_sweep', view: OTHER_VIEW },
    })
    assert.deepEqual(replant, { kind: 'declined', reason: 'no_low_or_anon_writer' })
    const render = planStoredSinkArm({
      rejectCode: 'frame_is_writer_self_render',
      write,
      personas,
      surface: { kind: 'browser', probeSource: 'host_sweep', view: OTHER_VIEW },
    })
    assert.deepEqual(render, { kind: 'declined', reason: 'no_distinct_principal' })
  })
})

describe('(d) caller-supplied credential headers: never re-armed as another persona (P1-3 FP trap)', () => {
  const BEARER = { authorization: 'Bearer caller-minted-admin-token' }

  it('a privileged write carrying its own Authorization declines replant on the vulnerable app (0 FP)', async () => {
    mode = 'raw'
    const { state, write } = await storedRound('alice', BEARER)
    assert.equal(hasCallerAuthHeaders(write), true)
    const ledger = state.exchanges.length
    const { rejected, plan, out, counters } = await armRound(state, write, ADMIN_ALICE)
    assert.equal(rejected.reasonCode, 'xss_stored_privileged_writer')
    assert.deepEqual(plan, { kind: 'declined', reason: 'write_carries_caller_auth_headers' })
    assert.equal(out.confirmed, false)
    assert.equal(
      out.reasonCode,
      'xss_stored_privileged_writer',
      'the rejection is relayed verbatim',
    )
    assert.equal(state.exchanges.length, ledger, 'no low-persona replant reached the wire')
    assert.deepEqual(counters, [`${STORED_SINK}.declined.write_carries_caller_auth_headers`])
  })

  it('a replant never copies a caller credential header onto the low persona (defense in depth)', async () => {
    mode = 'raw'
    const { state, write } = await storedRound('alice', BEARER)
    const sentHeaders: Readonly<Record<string, string>>[] = []
    await armStoredSink(
      state,
      {
        kind: 'steps',
        steps: [{ kind: 'replant_as', persona: 'bob', writeExchangeId: write.exchangeId }],
      },
      {
        write,
        view: OTHER_VIEW,
        sweepAs: () => assert.fail('a replant never renders as principal_b'),
        revisitAs: () => assert.fail('a replant never revisits'),
        seal: sealWith(ADMIN_ALICE),
        judge,
        mintNonce: sub => mintBrowserExecNonce(sub, RUN_ID, Date.now()),
        dispatch: (sub, persona, req) => {
          sentHeaders.push(req.headers ?? {})
          return plantAs(sub, persona, req.body ?? '', req.headers ?? {})
        },
        onCounter: () => undefined,
      },
    )
    assert.equal(sentHeaders.length, 1)
    assert.deepEqual(Object.keys(sentHeaders[0]!), ['content-type'])
  })

  it('an OOB stored flow whose trigger carries its own Authorization declines retrigger_as (0 FP)', async () => {
    const f = oobPort([oobRejected('trigger_is_actor')], {
      create: OOB_201,
      trigger: { ...OOB_201, callerHeaders: BEARER },
    })
    const out = await attestOobRoundWithHostArms(f.port)
    assert.equal(out.kind === 'rejected' && out.reasonCode, 'trigger_is_actor')
    assert.deepEqual(f.sent, [], 'no principal_b trigger reached the wire')
    assert.ok(f.counters.includes(`${STORED_SINK}.declined.write_carries_caller_auth_headers`))
  })

  it('an OOB stored flow whose create carries its own Authorization declines retrigger_as (0 FP)', async () => {
    const f = oobPort([oobRejected('oob_control_trigger_missing')], {
      create: { ...OOB_201, callerHeaders: BEARER },
      trigger: OOB_201,
    })
    const out = await attestOobRoundWithHostArms(f.port)
    assert.equal(out.kind === 'rejected' && out.reasonCode, 'oob_control_trigger_missing')
    assert.deepEqual(f.sent, [])
    assert.ok(f.counters.includes(`${STORED_SINK}.declined.write_carries_caller_auth_headers`))
  })
})

describe('(e) oob_control_trigger_missing on a 303 Post-Redirect-Get create', () => {
  const PRG = {
    create: { status: 303, location: '/hooks/1', callerHeaders: {} },
    trigger: OOB_201,
  }

  it('re-triggers control-first as principal_b and relays the kernel confirmation', async () => {
    const attested = attestedOobRound('h3')
    const f = oobPort([oobRejected('oob_control_trigger_missing'), attested], PRG)
    const out = await attestOobRoundWithHostArms(f.port)
    assert.deepEqual(out, attested)
    assert.deepEqual(
      f.mints.slice(1).map(m => m.carrier),
      ['inert', 'live'],
    )
    assert.deepEqual(
      f.sent.map(s => [s.persona, s.role]),
      [
        ['alice', 'setup'],
        ['bob', 'afterRead'],
        ['alice', 'setup'],
        ['bob', 'afterRead'],
      ],
    )
    assert.ok(f.counters.includes(`${STORED_SINK}.confirmed`))
  })

  it('non-fetched clean twin: the re-armed PRG flow settles the kernel oob_no_hit (0 FP)', async () => {
    const f = oobPort(
      [
        oobRejected('oob_control_trigger_missing'),
        ...['bob', 'carol'].map(() => oobRejected('oob_no_hit')),
      ],
      PRG,
    )
    const out = await attestOobRoundWithHostArms(f.port)
    assert.equal(out.kind, 'rejected')
    assert.equal(out.kind === 'rejected' && out.reasonCode, 'oob_no_hit')
    assert.ok(f.counters.includes(`${STORED_SINK}.rejected.oob_no_hit`))
  })

  it('a non-PRG redirect create (an auth bounce off-origin) is not a committed write', async () => {
    const f = oobPort([oobRejected('oob_control_trigger_missing')], {
      create: { status: 302, location: 'http://sso.test/login', callerHeaders: {} },
      trigger: OOB_201,
    })
    const out = await attestOobRoundWithHostArms(f.port)
    assert.equal(out.kind === 'rejected' && out.reasonCode, 'oob_control_trigger_missing')
    assert.deepEqual(f.sent, [])
    assert.ok(f.counters.includes(`${STORED_SINK}.declined.no_host_minted_committed_write`))
  })
})
