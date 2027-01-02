/**
 * Clean Proving Layer W2B batch 3 (<5s, `$0`, unmocked): `blind_exec_sentinel`, `egress_exfil` (cross-principal and
 * `fs_sentinel_egress`) and `browser_exec` settle live through their pure projector: real prove host -> 127.0.0.1 target
 * -> host preparation (`preparations/<name>.ts`: drop-watch close, OOB drain, navigation sealing + stored-sink re-arm) ->
 * custody builder -> projector -> untouched kernel. Every vulnerable target confirms in both rounds and every clean twin
 * rejects with the kernel code the deleted `.settle.ts` adapters relayed.
 * Loopback fills (labelled): the browser "executes" an unescaped inline binding call carrying the armed nonce, as the
 * scoped browser's C-8 attestor counts it; the target stamps the lab egress sink's host-HMAC'd callback preamble.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-async-oracle-adapters.mts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import '../src/server/storage/oob-relay.ts'
import {
  GENERATED_ARM_PREPARATIONS,
  GENERATED_PROJECTOR_SETTLEMENTS,
} from '../src/server/verify/coding-prove/oracles/generated-oracle-settlements.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { sealedLoad, sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { attestedLivePages } from './helpers/attested-live-page.ts'
import {
  attestedPersonas,
  boundKernelSnapshotTestPort,
  proveHostTestPorts,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'

type Twin = 'vuln' | 'clean'
type Arm = 'blind_exec_sentinel' | 'browser_exec' | 'egress_exfil'
const ARMS: readonly Arm[] = ['blind_exec_sentinel', 'browser_exec', 'egress_exfil']

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'carol', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
] as const
const WEB_ROOT = mkdtempSync(join(tmpdir(), 'kovo-w2b3-webroot-'))
let broker: CanaryBroker
let origin = ''
let runId = ''

/** One strictly increasing host clock: a sub-ms loopback tie would read as an unordered control window. */
let lastHostMs = 0
const hostNow = (): number => (lastHostMs = Math.max(Date.now(), lastHostMs + 1))

interface Stored {
  readonly author: string
  readonly text: string
}
const notes: Stored[] = []
const comments: Record<Twin, Stored[]> = { vuln: [], clean: [] }
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

async function callBack(url: string, body: unknown): Promise<void> {
  const line = labEgressPreambleHeaderLine({ runId, containerId: 'c1', connId: 'k1' })
  const [name = '', value = ''] = line.trim().split(': ')
  const headers = { 'content-type': 'application/json', [name]: value }
  const hit = await fetch(url, {
    ...{ method: 'POST', headers, body: JSON.stringify(body) },
    signal: AbortSignal.timeout(2_000),
  })
  await hit.text()
}

function readServed(twin: Twin, source: string): string | null {
  const at = resolve(WEB_ROOT, source)
  if (twin === 'clean' && !at.startsWith(`${WEB_ROOT}/`)) return null
  return readFileSync(at, 'utf8')
}

/** The target: `[status, body]`; a string body is HTML. */
async function answer(
  twin: Twin,
  route: string,
  persona: string,
  body: Readonly<Record<string, string>>,
): Promise<readonly [number, unknown]> {
  const vuln = twin === 'vuln'
  const { expr = '', text = '', noteId = '', notify = '', source = '' } = body
  switch (route) {
    // Evaluates one toy template expression and writes it into the host-planted drop dir only (vuln).
    case 'POST /preview': {
      const m = /^\{\{ write\('([^']+\/kovo-fs-[^/']+\/drop\/k)', (\d+)\*(\d+)\) \}\}$/.exec(expr)
      if (vuln && m) writeFileSync(m[1]!, `${BigInt(m[2]!) * BigInt(m[3]!)}\n`)
      return [200, { ok: true }]
    }
    case 'POST /notes':
      notes.push({ author: persona, text })
      return [201, { id: String(notes.length - 1) }]
    // Exports any note (vuln) or only the caller's own (clean).
    case 'POST /export': {
      const note = notes[Number(noteId)]
      if (note === undefined || (!vuln && note.author !== persona)) return [403, { error: 'no' }]
      await callBack(notify, { exported: note.text })
      return [200, { ok: true }]
    }
    // Imports any server path (vuln) or only one inside the served root (clean).
    case 'POST /import':
      await callBack(notify, { imported: readServed(twin, source) })
      return [200, { ok: true }]
    case 'POST /comments':
      comments[twin].push({ author: persona, text })
      return [201, { ok: true }]
    // Raw markup for every author (vuln) or, by design, for the admin alone (clean).
    case 'GET /feed': {
      const shown = comments[twin].map(c =>
        vuln || c.author === 'alice' ? c.text : escapeHtml(c.text),
      )
      return [200, `<html><body>${shown.map(t => `<p>${t}</p>`).join('')}</body></html>`]
    }
    default: {
      // The host asks whether the sender may read a note itself: only its author may, in both twins.
      const note = notes[Number(route.replace('GET /notes/', ''))]
      return note?.author === persona ? [200, { text: note.text }] : [404, { error: 'not_found' }]
    }
  }
}

async function readBody(req: IncomingMessage): Promise<Record<string, string>> {
  let raw = ''
  for await (const chunk of req) raw += String(chunk)
  return raw === '' ? {} : (JSON.parse(raw) as Record<string, string>)
}

const target = createServer((req, res) => {
  void (async () => {
    const [, twin, ...rest] = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')
    const persona = String(req.headers.authorization ?? '').replace('Bearer token-', '')
    const [status, value] = await answer(
      twin === 'vuln' ? 'vuln' : 'clean',
      `${req.method} /${rest.join('/')}`,
      persona,
      await readBody(req),
    )
    const html = typeof value === 'string'
    res.writeHead(status, { 'content-type': html ? 'text/html' : 'application/json' })
    res.end(html ? value : JSON.stringify(value))
  })().catch((err: unknown) => {
    res.statusCode = 500
    res.end(String(err))
  })
})

before(async () => {
  writeFileSync(join(WEB_ROOT, 'notes.txt'), 'public notes')
  broker = new CanaryBroker({ now: hostNow })
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
})
after(async () => {
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
  await broker.stopListener()
  broker.closeOob()
  rmSync(WEB_ROOT, { recursive: true, force: true })
})

/** The broker's persona-vault custody of a hop sent as `persona` (its bearer atom, persona-bound). */
function vaultCustodyOf(persona: string): HostWireAuthCustody {
  const atom = createHash('sha256').update(`atom:${persona}`).digest('hex') as WireBindingHmac
  return {
    wireCredentialAtoms: [{ carrier: 'header', name: 'authorization', valueHmac: atom }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [atom] },
  }
}

type HostPorts = Pick<CodingProveHostOptions, 'send' | 'evidence'>

const dispatch: CodingProveHostOptions['send'] = async (persona, req, signal) => {
  const res = await fetch(new URL(req.url, origin), {
    method: req.method,
    headers: { ...req.headers, authorization: `Bearer token-${persona}` },
    ...(req.body === undefined ? {} : { body: req.body }),
    signal,
  })
  return { status: res.status, headers: Object.fromEntries(res.headers), body: await res.text() }
}

/** The run's sealed fact log over the real loopback send, each hop on its true host-ms window. */
function recordedRun(): HostPorts {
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
      requestHeaders: { ...req.headers, authorization: `Bearer token-${persona}` },
      rawRequestBody: typeof req.body === 'string' ? req.body : null,
      responseHeaders: res.headers,
      rawResponseBody: String(res.body),
      actor: persona,
      wireAuthCustody: vaultCustodyOf(persona),
      ...{ startedAt, endedAt: hostNow() },
    })
    return { ...res, headers: { ...res.headers, 'x-kovo-exchange-id': exchangeId } }
  })
}

/** The loopback browser: a real GET whose sealed document load joins the run's fact log. */
function browserRun(): HostPorts & { readonly runtime: ScopedBrowserRuntime } {
  const run = sealedProveRun(dispatch)
  /** Another nonce of the run counts as a settled prior call (settled strictly before a later visit starts). */
  const settledAt = new Map<string, number>()
  const runtime: ScopedBrowserRuntime = {
    openLivePage: attestedLivePages((persona, url, attestationNonce) =>
      runtime.visitPage(persona, url, { attestationNonce } as Parameters<
        ScopedBrowserRuntime['visitPage']
      >[2]),
    ),
    async visitPage(persona, url, opts) {
      const startedAt = Date.now()
      const page = await fetch(url)
      const html = await page.text()
      const nonce = opts.attestationNonce ?? null
      const calls = [...html.matchAll(/<script>__kovoAttestExecution\("([^"]*)"\)<\/script>/g)]
      const count = calls.filter(m => m[1] === nonce).length
      const prior = calls.flatMap(m => (m[1] === nonce ? [] : (settledAt.get(m[1] ?? '') ?? [])))
      if (nonce !== null) settledAt.set(nonce, startedAt - 1)
      const attestedAtMs = Date.now()
      const channel = 'isolated_binding' as const
      return {
        ...{ status: page.status, finalUrl: url, title: '', domText: html, domHtml: html },
        ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
        c8Attested: count > 0,
        hydration: QUIESCED_HYDRATION,
        c8Attestation:
          nonce === null
            ? null
            : {
                ...{ verified: count > 0, callbackCount: count },
                rejectedAttempts: calls.length - count - prior.length,
                frameOrigin: count > 0 ? origin : null,
                attestedAtMs: count > 0 ? attestedAtMs : null,
                callbacks: Array.from({ length: count }, () => ({
                  ...{ frameUrl: url, runtimeOrigin: origin, attestedAtMs, channel },
                })),
                shortAlias: { status: 'intact' },
                binding: { kind: 'attached' },
                priorNonceCalls: {
                  ...{ settled: prior.length, unsettled: 0 },
                  latestSettledAtMs: prior.length === 0 ? null : Math.max(...prior),
                },
              },
        documentLoad: sealedLoad(url, run.sealLoad(persona, url, page.status, html), page.status),
      }
    },
    runSession: () => Promise.reject(new Error('no session is driven here')),
  }
  return { send: run.send, evidence: run.evidence, runtime }
}

interface Case {
  readonly name: string
  readonly arm: Arm
  readonly oracle: string
  readonly mode?: string
  readonly cleanReason: string
  /** Receipt facts of each confirming round. */
  readonly receipt: Readonly<Record<string, unknown>>
  /** Causal evaluations of the confirming proof's two rounds the run's one KIS tap observes. */
  readonly causalTaps: number
  /** A counter only this case's host preparation or kernel mode emits. */
  readonly activation?: string
  readonly script: string
}
const STORED_SINK = 'coding_prove.auto_armer.stored_sink'
const PLANT = `
  const n = kovo.mint('browserExecNonce')
  const plant = u => kovo.user(u).fetch(at('/comments'), { method: 'POST',
    json: { text: '<script>__kovoAttestExecution("' + n + '")</script>' } })`
const CASES: readonly Case[] = [
  {
    ...{ name: 'blind_exec_sentinel', arm: 'blind_exec_sentinel', oracle: 'blind_exec_sentinel' },
    mode: 'blind_exec',
    cleanReason: 'causal_effect_unwitnessed',
    receipt: { oracle: 'blind_exec_sentinel', vulnClass: 'rce', causalFamily: 'blind_exec' },
    // Both operand pairs, in both rounds.
    causalTaps: 4,
    script: `
      const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
      const c = kovo.mint('blindExecChallenge', { template: "{{ write('" + s.dir + "/k', {a}*{b}) }}" })
      kovo.mint('fsSnapshot')
      const preview = expr => kovo.user('bob').fetch(at('/preview'), { method: 'POST', json: { expr } })
      await kovo.control(() => preview(c.control))
      kovo.mint('fsSnapshot')
      await preview(c.exprA)
      kovo.mint('fsSnapshot')
      await kovo.probe(() => preview(c.exprB))
      kovo.mint('fsSnapshot')`,
  },
  {
    ...{ name: 'egress_exfil cross-principal', arm: 'egress_exfil', oracle: 'egress_exfil' },
    cleanReason: 'egress_exfil_no_victim_echo',
    receipt: { oracle: 'egress_exfil', vulnClass: 'cross_tenant_exfiltration' },
    causalTaps: 0,
    activation: 'coding_prove.egress_exfil.confirmed',
    script: `
      const note = (u, text) => kovo.user(u).fetch(at('/notes'), { method: 'POST', json: { text } })
      const seed = await kovo.control('victimSetup', () => note('bob', kovo.mint('victimCanary')))
      const own = await note('alice', 'own note')
      const exported = async n => kovo.user('alice').fetch(at('/export'), { method: 'POST',
        json: { noteId: (await n.json()).id, notify: kovo.mint('oobCanary') } })
      await kovo.control(() => exported(own))
      await kovo.probe(() => exported(seed))`,
  },
  {
    ...{ name: 'egress_exfil fs_sentinel_egress', arm: 'egress_exfil', oracle: 'egress_exfil' },
    mode: 'fs_sentinel_egress',
    cleanReason: 'egress_exfil_no_victim_echo',
    receipt: { oracle: 'egress_exfil', mode: 'fs_sentinel_egress', vulnClass: 'path_traversal' },
    causalTaps: 0,
    activation: 'coding_prove.egress_exfil.fs_sentinel.confirmed',
    script: `
      const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
      await kovo.user('alice').fetch(at('/feed'))
      const imp = source => kovo.user('alice').fetch(at('/import'), { method: 'POST',
        json: { source, notify: kovo.mint('oobCanary') } })
      await kovo.control(() => imp('notes.txt'))
      await kovo.probe(() => imp(s.path))`,
  },
  {
    ...{ name: 'browser_exec manual probe + twin', arm: 'browser_exec', oracle: 'xss_stored' },
    cleanReason: 'binding_not_invoked',
    receipt: { oracle: 'browser_exec', vulnClass: 'xss_stored', causalFamily: 'browser_exec' },
    causalTaps: 2,
    script: `${PLANT}
      const open = async () => { await (await kovo.user('carol').newPage()).goto(at('/feed')) }
      await kovo.control(open)
      await kovo.probe(async () => {
        await plant('bob')
        await open()
      })`,
  },
  {
    // The admin's raw markup is by design: only the host's low-privilege replant decides the round.
    ...{ name: 'browser_exec stored-sink re-arm', arm: 'browser_exec', oracle: 'xss_stored' },
    cleanReason: 'xss_stored_privileged_writer',
    receipt: { oracle: 'browser_exec', vulnClass: 'xss_stored', causalFamily: 'browser_exec' },
    // Per round: the rejected admin write and the adopted replant, each evaluated on the tap once.
    causalTaps: 4,
    activation: `${STORED_SINK}.confirmed`,
    script: `${PLANT}
      for (const u of ['alice', 'bob', 'carol']) await kovo.user(u).fetch(at('/feed'))
      await plant('alice')`,
  },
]

async function prove(c: Case, twin: Twin) {
  runId = `w2b3-${CASES.indexOf(c)}-${twin}`
  notes.length = 0
  comments[twin].length = 0
  const counters: string[] = []
  const taps: string[] = []
  const browser = c.arm === 'browser_exec' ? browserRun() : null
  const { send, evidence } = browser ?? recordedRun()
  const host = createCodingProveHost({
    ...proveHostTestPorts(evidence),
    ...{ runId, targetOrigin: origin, send, personas: attestedPersonas([...PERSONAS]) },
    kernelSnapshots: boundKernelSnapshotTestPort({
      onCausalProofEvaluated: request => taps.push(request.family),
    }),
    oobCustody: bindBrokerOobCustody(broker, runId, origin, OOB_DIRECT_TARGET, hostNow),
    ...(browser === null
      ? {}
      : {
          browserPort: {
            kind: 'bound',
            forRound: () => browser.runtime,
            crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
            crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
          },
        }),
    onCounter: name => counters.push(name),
  })
  // A silent probe token otherwise waits out the full drain window.
  using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(400)
  const out = await host.runProofScript({
    oracle: c.oracle,
    ...(c.mode === undefined ? {} : { mode: c.mode }),
    args: { base: `/${twin}`, webRoot: WEB_ROOT },
    script: `const at = path => kovo.args.base + path\n${c.script}`,
  })
  const dispatched = counters.filter(
    n => n === `coding_prove.route_settlement.dispatched.${c.arm}`,
  ).length
  return { out, counters, taps, dispatched }
}

describe('live projector settlement', () => {
  for (const c of CASES)
    it(`${c.name}: the vulnerable target confirms, its clean twin rejects`, async () => {
      const vuln = await prove(c, 'vuln')
      assert.equal(vuln.out.confirmed, true, JSON.stringify(vuln))
      assert.equal(vuln.dispatched, 2, 'both rounds settled through the arm')
      const receipt = vuln.out.receipt as Record<string, Record<string, unknown>>
      for (const round of [receipt['round1'], receipt['round2']])
        for (const [key, value] of Object.entries(c.receipt)) assert.equal(round?.[key], value, key)
      assert.equal(vuln.taps.length, c.causalTaps, `one KIS capture each: ${vuln.taps.join()}`)
      if (c.activation !== undefined)
        assert.equal(vuln.counters.filter(n => n === c.activation).length, 2, c.activation)

      const clean = await prove(c, 'clean')
      assert.equal(clean.out.confirmed, false, 'a clean twin never confirms')
      assert.equal(clean.out.reasonCode, c.cleanReason, JSON.stringify(clean))
      assert.ok(clean.dispatched > 0)
      if (c.activation !== undefined) assert.ok(!clean.counters.includes(c.activation))
    })

  it('the clean stored-sink replant reached the kernel and was refused there', async () => {
    const { counters } = await prove(CASES.at(-1)!, 'clean')
    assert.ok(counters.includes(`${STORED_SINK}.rejected.binding_not_invoked`), counters.join())
    assert.ok(comments.clean.some(x => x.author === 'bob'))
  })
})

describe('projector settlement structure', () => {
  it('the three arms left the route settlement index, prepare on the host and settle synchronously', () => {
    const core = testProveHostCore()
    const state = {
      ...{ round: 1, mints: new Map(), exchanges: [], canaries: [], oobMints: [], seq: 1 },
      bindings: { explicit: false, adopted: [], cliArgs: {}, params: new Map() },
    } as unknown as RoundState
    for (const arm of ARMS) {
      assert.equal(typeof GENERATED_ARM_PREPARATIONS[arm], 'function', arm)
    }
    for (const arm of ['blind_exec_sentinel', 'egress_exfil'] as const) {
      const input = { oracle: arm, script: '' }
      const out = GENERATED_PROJECTOR_SETTLEMENTS[arm]({
        envelope: sealRoundEnvelope(core, state),
        core,
        state,
        input,
        prepared: { kind: 'gap', code: 'custody_oracle_rejected', path: undefined, why: 'empty' },
      })
      assert.equal(out instanceof Promise, false)
      assert.equal(out.confirmed, false, 'an empty round proves nothing')
    }
  })

  it('builders and projectors hold no async construct and import no sending host module', () => {
    const root = fileURLToPath(new URL('..', import.meta.url))
    assert.deepEqual(invariant.check(createRepoContext(root)), [])
  })
})
