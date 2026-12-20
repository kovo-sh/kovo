/**
 * DJ-SSM S1 (<30s, $0): the stored principal-A -> principal-B sink auto-armer (`auto-armer/families/stored-sink.ts`)
 * against a 127.0.0.1 app, through the real render sweep and the untouched `browser_exec` kernel, plus the OOB
 * `retrigger_as` wiring (`attestOobRoundWithHostArms`) over a fake host-arm port.
 *
 *   (a) a stored binding call the writer only self-rendered confirms once the host renders it as `principal_b`, and a
 *       privileged writer's stored markup confirms once a low persona replants it; the escaped-markup clean twin and
 *       the escape-low-writers clean twin (privileged HTML authoring by design) reject with `xss_no_sink_witness`.
 *   (b) a stored outbound flow triggered by its own creator is re-sequenced control-first with `principal_b` sending
 *       every trigger; the clean twin whose re-armed flow is never fetched settles the kernel's `oob_no_hit`.
 *   (c) a write carrying another persona's seed marker is never replanted: declined, nothing sent, markers intact.
 *
 * The loopback runtime attests a visit only when the rendered markup executes the binding with exactly the armed
 * nonce (an unescaped inline script carrying it), like the scoped browser's C-8 binding.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, before, describe, it } from 'node:test'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { BrowserWriterPrivilege } from '../src/server/kernel/oracles/browser-exec.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  armStoredSink,
  planStoredSinkArm,
  storedSinkPersonasOf,
  type StoredSinkPort,
} from '../src/server/verify/coding-prove/auto-armer/families/stored-sink.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  recordBrowserAttestation,
  settleBrowserExecRoundWithRenderSweep,
  sweptNavigationsOf,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { scopedRenderSweepPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type {
  InternalSentinelPort,
  ProveOobMint,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { ProveOobRoundAttestation } from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import {
  attestOobRoundWithHostArms,
  type OobHostArmPort,
} from '../src/server/verify/coding-prove/prove-oob-escalation.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { ProveHttpRequest } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'

const RUN_ID = 'run-dj-ssm-s1'
const BINDING = '__kovoAttestExecution'
const STORED_SINK = 'coding_prove.auto_armer.stored_sink'
type RenderMode = 'raw' | 'escape_all' | 'escape_low_writers'
let origin = ''
let mode: RenderMode = 'raw'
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
    const text = String((JSON.parse(body) as { text?: unknown }).text ?? '')
    comments.push({ author: String(req.headers['x-persona'] ?? ''), text })
    res.writeHead(201, { 'content-type': 'application/json' })
    return void res.end('{"ok":true}')
  }
  if (req.method === 'GET' && url.pathname === '/feed') {
    const items = comments.map(c => `<li>${rendered(c)}</li>`).join('')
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
const loopbackRuntime: ScopedBrowserRuntime = {
  openLivePage: unexpectedRuntimeLivePage,
  async visitPage(_persona, url, opts) {
    const startedAt = Date.now()
    const html = await (await fetch(url)).text()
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
              priorNonceCalls: {
                ...{ settled: prior.length, unsettled: 0 },
                latestSettledAtMs: prior.length === 0 ? null : Math.max(...prior),
              },
            },
      documentLoad: { url, finalUrl: url, status: 200, hops: [{ url, status: 200 }] },
    }
    return result
  },
  runSession: () => Promise.reject(new Error('sessions are not driven by the stored-sink armer')),
}

function newState(): RoundState {
  return {
    ...{ round: 1, explore: false, oracle: new HostMintedOracle(), mints: new Map(), canaries: [] },
    ...{ mathChallenges: [], booleanPairs: [], booleanOperands: [], exchanges: [], deferred: [] },
    ...{ oobMints: [], seq: 0, signal: new AbortController().signal, clock: new ProveRoundClock() },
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
  write?: { readonly rawBody: string; readonly body: string; readonly handle: string },
): RecordedProveExchange {
  const path = method === 'GET' ? '/feed' : '/comments'
  const headers: Record<string, string> =
    write === undefined ? {} : { 'content-type': 'application/json' }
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
      responseHeaders: {},
      responseBody: '',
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
  port: scopedRenderSweepPort(loopbackRuntime, new AbortController().signal, () => undefined),
  personas: PERSONAS,
  credentialOf,
  budget: { remainingMs: () => 30_000 },
  emitCounter: () => undefined,
}
const payload = (nonce: string): string => `<script>${BINDING}("${nonce}")</script>`

/** A host-ledger write as `prepareExchange` + the wire would record it (twins captured BEFORE it is sent). */
async function plantAs(
  round: RoundState,
  persona: string,
  rawBody: string,
): Promise<RecordedProveExchange> {
  const mint = round.browserExecNonces.find(m => rawBody.includes(m.handle))
  assert.ok(mint, 'the write carries a host-minted sink nonce handle')
  const body = rawBody.split(mint.handle).join(mint.nonce)
  const resolvedHeaders = { 'content-type': 'application/json' }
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
  return recorded(round, persona, 'POST', res.status, { rawBody, body, handle: mint.handle })
}

/** Stored round: every persona reads `/feed`, then `writer` plants the binding call carrying the minted handle. */
async function storedRound(writer: string) {
  comments.length = 0
  const state = newState()
  const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
  for (const p of PERSONAS) recorded(state, p, 'GET', 200)
  const write = await plantAs(state, writer, JSON.stringify({ text: payload(mint.handle) }))
  return { state, mint, write }
}

/** The writer's own manual `probe` render of `/feed` (the script's self-probe the armer bypasses). */
async function manualSelfProbe(state: RoundState, persona: string, nonce: string): Promise<void> {
  const url = `${origin}/feed`
  const guard = () => 'proceed' as const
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
    ...{ navigatedUrls: [url, visit.finalUrl], entry: 'visit', stepsCarryNonce: false, persona },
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
const settleWith = (privilege: (writer: string) => BrowserWriterPrivilege) => (round: RoundState) =>
  settleBrowserExecRoundWithRenderSweep(
    round,
    INPUT,
    { runId: RUN_ID, targetOrigin: origin, credentialOf },
    sweep,
    privilege,
    () => undefined,
  )
const ALL_LOW = () => 'low' as const
const ADMIN_ALICE = (w: string) => (w === 'alice' ? 'privileged' : 'low') as BrowserWriterPrivilege
const PERSONA_INFOS = [
  { id: 'alice', role: 'admin', authenticated: true, seedMarkers: ['seed-alice-0001'] },
  { id: 'bob', role: 'member', authenticated: true, seedMarkers: ['seed-bob-0001'] },
  { id: 'carol', role: 'member', authenticated: true, seedMarkers: ['seed-carol-0001'] },
]

/** Plan + arm a settled round exactly as `oracles/browser-exec.settle.ts` does (production port shape). */
async function armRound(
  state: RoundState,
  write: RecordedProveExchange,
  privilege: (writer: string) => BrowserWriterPrivilege,
) {
  const settle = settleWith(privilege)
  const rejected = await settle(state)
  const plan = planStoredSinkArm({
    rejectCode: rejected.confirmed ? null : rejected.reasonCode,
    write,
    personas: storedSinkPersonasOf(PERSONA_INFOS, write, credentialOf),
    surface: {
      kind: 'browser',
      manualProbe: state.browserAttestations.some(r => r.roleTag === 'probe'),
    },
  })
  const counters: string[] = []
  const port: StoredSinkPort = {
    rejected,
    write,
    sweepAs: (round, persona) => sweptNavigationsOf(round, { ...sweep, personas: [persona] }),
    settle,
    mintNonce: sub => mintBrowserExecNonce(sub, RUN_ID, Date.now()),
    dispatch: (sub: RoundState, persona: string, req: ProveHttpRequest) =>
      plantAs(sub, persona, req.body ?? ''),
    onCounter: name => counters.push(name),
  }
  const out = await armStoredSink(state, plan, port)
  return { rejected, plan, out, counters }
}

describe('(a) stored browser sink: principal_b render / low replant vs escaped clean twins', () => {
  it('confirms a self-rendered stored binding call once principal_b renders it (manual self-probe bypassed)', async () => {
    mode = 'raw'
    const { state, mint, write } = await storedRound('alice')
    await manualSelfProbe(state, 'alice', mint.nonce)
    const { rejected, plan, out, counters } = await armRound(state, write, ALL_LOW)
    assert.equal(rejected.reasonCode, 'xss_stored_self_render')
    assert.deepEqual(plan, { kind: 'steps', steps: [{ kind: 'render_as', persona: 'bob' }] })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(out.receipt?.['exchangeIds'], [write.exchangeId])
    assert.ok(counters.includes(`${STORED_SINK}.confirmed`))
    assert.equal(
      state.browserAttestations.length,
      1,
      'the sub-round never writes the parent navigation slots',
    )
  })

  it('escaped-markup clean twin: the principal_b render rejects with xss_no_sink_witness (0 FP)', async () => {
    mode = 'escape_all'
    const { state, mint, write } = await storedRound('alice')
    await manualSelfProbe(state, 'alice', mint.nonce)
    const { plan, out, counters } = await armRound(state, write, ALL_LOW)
    assert.equal(plan.kind, 'steps')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'xss_no_sink_witness')
    assert.ok(counters.includes(`${STORED_SINK}.rejected.xss_no_sink_witness`))
  })

  it('confirms a privileged writer stored sink once a low persona replants it with a fresh host nonce', async () => {
    mode = 'raw'
    const { state, write } = await storedRound('alice')
    const { rejected, plan, out, counters } = await armRound(state, write, ADMIN_ALICE)
    assert.equal(rejected.reasonCode, 'xss_stored_privileged_writer')
    assert.deepEqual(plan, {
      kind: 'steps',
      steps: [{ kind: 'replant_as', persona: 'bob', writeExchangeId: write.exchangeId }],
    })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    const replant = state.exchanges.find(e => e.actorPersona === 'bob' && e.method === 'POST')
    assert.ok(replant, 'the replant joined the parent transcript')
    assert.deepEqual(out.receipt?.['exchangeIds'], [replant.exchangeId])
    assert.equal(state.browserExecNonces.length, 2, 'the replant rode a fresh host-minted nonce')
    assert.ok(counters.includes(`${STORED_SINK}.confirmed`))
  })

  it('escape-low-writers clean twin (by-design admin markup): the low replant rejects xss_no_sink_witness (0 FP)', async () => {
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
    assert.ok(counters.includes(`${STORED_SINK}.rejected.xss_no_sink_witness`), counters.join())
  })
})

// ---- (b) OOB stored flow re-trigger (fake host-arm port) ----

const TARGET = 'http://target.test'
const mintValue = (carrier: string, n: number) => `http://broker.test/${carrier}/tok${n}`
function oobExchange(
  id: string,
  body: string,
  persona: string,
  roleTag?: string,
): RecordedProveExchange {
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
      rawRequestHeaders: { 'content-type': 'application/json' },
    },
    rawRequestBody: body.replace(/http:\/\/broker\.test\/live\/tok0/, 'HANDLE_LIVE'),
    ...{
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: body,
      requestJson: null,
    },
    ...{ status: 201, responseHeaders: {}, responseBody: '', responseJson: null },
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

function oobPort(verdicts: ProveOobRoundAttestation[]) {
  const live: ProveOobMint = { token: 'tok0', carrier: 'live', value: mintValue('live', 0) }
  const mints: ProveOobMint[] = [live]
  const xs = [
    oobExchange('create', JSON.stringify({ url: live.value }), 'alice'),
    oobExchange('trigger', '', 'alice', 'afterRead'),
  ]
  const sent: {
    readonly persona: string
    readonly role: string | undefined
    readonly body: string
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
      return m
    },
    dispatch: async (persona, req) => {
      sent.push({ persona, role: req.role, body: req.body ?? '' })
      const ex = oobExchange(`h${sent.length}`, req.body ?? '', persona, req.role)
      xs.push(ex)
      return ex
    },
    attest: async () => verdicts.shift() ?? assert.fail('unexpected attest'),
    sinkPersonasOf: actor => storedSinkPersonasOf(PERSONA_INFOS, actor, credentialOf),
    onCounter: name => counters.push(name),
  }
  return { port, sent, counters, mints }
}
const oobRejected = (reasonCode: string): ProveOobRoundAttestation => ({
  kind: 'rejected',
  reasonCode,
  hint: 'k.',
})

describe('(b) stored outbound callback: control-first re-trigger as principal_b', () => {
  it('re-sequences inert -> live with every trigger sent as principal_b and relays the kernel confirmation', async () => {
    const attested: ProveOobRoundAttestation = {
      kind: 'attested',
      oobEventIds: ['e'],
      carrierExchangeId: 'h3',
    }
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
    const f = oobPort([oobRejected('trigger_is_actor'), oobRejected('oob_no_hit')])
    const out = await attestOobRoundWithHostArms(f.port)
    assert.equal(out.kind, 'rejected')
    assert.equal(out.kind === 'rejected' && out.reasonCode, 'oob_no_hit')
    assert.ok(f.counters.includes(`${STORED_SINK}.rejected.oob_no_hit`))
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
      JSON.stringify({ text: payload(mint.handle), owner: 'seed-carol-0001' }),
    )
    const rejected = await settleWith(ADMIN_ALICE)(state)
    assert.equal(rejected.reasonCode, 'xss_stored_privileged_writer')
    const plan = planStoredSinkArm({
      rejectCode: rejected.confirmed ? null : rejected.reasonCode,
      write,
      personas: storedSinkPersonasOf(PERSONA_INFOS, write, credentialOf),
      surface: { kind: 'browser', manualProbe: false },
    })
    assert.deepEqual(plan, { kind: 'declined', reason: 'write_carries_foreign_seed_marker' })
    const ledger = state.exchanges.length
    const counters: string[] = []
    const out = await armStoredSink(state, plan, {
      rejected,
      write,
      sweepAs: () => assert.fail('a declined plan never renders'),
      settle: () => assert.fail('a declined plan never settles a sub-round'),
      mintNonce: () => assert.fail('a declined plan never mints'),
      dispatch: () => assert.fail('a declined plan never sends'),
      onCounter: name => counters.push(name),
    })
    assert.equal(out, rejected)
    assert.equal(state.exchanges.length, ledger, 'nothing reached the wire')
    assert.deepEqual(counters, [`${STORED_SINK}.declined.write_carries_foreign_seed_marker`])
    assert.deepEqual(
      PERSONA_INFOS.map(p => p.seedMarkers),
      before,
    )
  })
})
