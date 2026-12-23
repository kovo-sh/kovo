/**
 * Protocol equivalence matrix (TEST-SUPERPOWERS-WAVE-3, `$0`, hermetic, zero Chromium): ONE protocol-neutral app
 * (`helpers/protocol-matrix-target.ts`) served over six wire protocols, each of its four flaws driven end to end through
 *
 *   real `CodingProveHost` round -> real `RequestBroker` (persona vault headers) live 127.0.0.1 HTTP / RFC 6455 egress
 *     -> production hop recorders (`recordBrokerProveHop`, `sendRecordedWsConversation`) -> sealed `HostFactLog`
 *     -> untouched kernel
 *
 * for every protocol x class cell, each paired with its clean twin (strict 0.0% FP: every clean twin rejects):
 *
 *   protocols: REST JSON, HTML form + `303` Post/Redirect/Get (urlencoded writes, the broker follows the redirect to a
 *              JSON-negotiated view), GraphQL (`200` + `errors` refusals), tRPC batch (`?batch=1`, GET queries),
 *              JSON-RPC 2.0 (`200` + `error` refusals), WebSocket (one JSON-RPC frame per conversation)
 *   classes:   cross-tenant IDOR (`cross_tenant_read`), RBAC escalation (`intra_tenant_rbac`), stored XSS
 *              (`xss_stored`: a Chromium-free visit driver over the run's brokered send; the sink custody the host
 *              stamps is pinned to the canonical `browserSinkCustody`), SSRF (`oob_custody`: a real `CanaryBroker`
 *              loopback callback target)
 *
 * Cells the production chain cannot settle yet are pinned in `RECALL_GAPS` with their typed fail-closed rejection
 * (shrink-only: closing a gap fails its pin and promotes the cell to the confirm arm).
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import { createBrowserPort, type BrowserHandle } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import {
  bindDocumentNavigation,
  bindRecordedExchangeId,
  documentLoadOf,
} from '../src/server/boundary/browser/wire-tap-document-load.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { BrowserSinkCustody } from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import '../src/server/storage/oob-relay.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob-round-drain.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import { browserSinkCustody } from './helpers/browser-sink-custody.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import {
  MATRIX_PERSONAS,
  PROTOCOLS,
  serveTarget,
  type Twin,
  type WireProtocol,
} from './helpers/protocol-matrix-target.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackKisCapture,
  loopbackProveHost,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const BINDING = '__kovoAttestExecution'

// =====================================================================================================================
// Host ports: a real CanaryBroker (SSRF) and a Chromium-free visit driver over the run's brokered send (XSS)
// =====================================================================================================================

let canary: CanaryBroker
before(async () => {
  canary = new CanaryBroker()
  await canary.startListener({ host: '127.0.0.1', port: 0 })
})
after(async () => {
  await canary.stopListener()
  canary.closeOob()
})

/** The real broker's OOB custody; the host drain window narrowed (a silent clean twin otherwise waits it out). */
function oobPort(origin: string): CodingProveHostOptions['oobCustody'] {
  const port = bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, origin, OOB_DIRECT_TARGET)
  if (port.kind !== 'bound') return port
  return {
    ...port,
    drainOobEvents: (tokens, bound) =>
      port.drainOobEvents(tokens, {
        ...bound,
        deadlineMs: Math.min(bound.deadlineMs, Date.now() + 150),
      }),
  }
}

/** Binding calls an executing inline `<script>` makes (escaped markup never executes). */
const bindingCalls = (html: string): string[] =>
  [...html.matchAll(/<script>([^<]*)<\/script>/g)].flatMap(m =>
    [...(m[1] ?? '').matchAll(new RegExp(`${BINDING}\\("([^"]*)"\\)`, 'g'))].map(c => c[1] ?? ''),
  )

/**
 * The C-8 attestor's counting rules over a real brokered page load: the visit's top-level document GET rides the run's
 * brokered send as the viewer (a sealed hop of the run fact log), and only an executing inline script presenting the
 * armed nonce to the binding counts as a callback.
 */
function visitDriver(send: CodingProveHostOptions['send']): BrowserHandle {
  const visitPage = async (req: BrowserVisitRequest, grant: Grant, signal: AbortSignal) => {
    if (!grant.canRead(req.origin)) throw new Error('driver: grant denied origin')
    const url = `${req.origin}${req.pathAndQuery}`
    const page = await send(
      req.persona ?? 'anonymous',
      { hopCustody: 'isolated_prove', url, method: 'GET', headers: { accept: 'text/html' } },
      signal,
    )
    const html = typeof page.body === 'string' ? page.body : ''
    const calls = req.attestationNonce ? bindingCalls(html) : []
    const okCalls = calls.filter(n => n === req.attestationNonce).length
    const exchange = {
      ...{ method: 'GET', origin: req.origin, finalOrigin: req.origin, redirectOrigins: [] },
      ...{ pathAndQuery: req.pathAndQuery, status: page.status, reqHeaders: {}, respHeaders: {} },
    } as unknown as BrokerExchangeResult
    const start = new URL(req.pathAndQuery, req.origin)
    bindDocumentNavigation(exchange, { kind: 'top_level_document', method: 'GET' }, start, null)
    bindRecordedExchangeId(exchange, page.headers['x-kovo-exchange-id']!)
    const attestedAt = Date.now()
    const result: BrowserVisitResult = {
      ...QUIESCED_VISIT_OUTCOME,
      ...{ origin: req.origin, finalUrl: url, title: '', status: page.status, domSnippet: '' },
      ...{ links: [], forms: [], xhrRequests: [], blockedOrigins: [], consoleMessages: [] },
      postMessageListeners: {
        ...{ count: 0, hasOnMessage: false, handlers: [], observedEvents: 0 },
        canaryHandledWithoutOriginCheck: false,
      },
      ...{ cookieNames: [], localStorageKeys: [], sessionStorageKeys: [] },
      canaryCheck: { token: null, triggered: false, detail: null },
      ...(req.attestationNonce
        ? {
            attestation: {
              ...{ nonce: req.attestationNonce, bindingName: BINDING, verified: okCalls > 0 },
              ...{ callbackCount: okCalls, rejectedAttempts: calls.length - okCalls },
              shortAlias: { status: 'unattached' },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
              ...{ attestedSinks: [], sinkTagsOmitted: 0 },
              frameOrigin: okCalls > 0 ? req.origin : null,
              attestedAt: okCalls > 0 ? attestedAt : null,
              callbacks: Array.from({ length: okCalls }, () => ({
                ...{ frameUrl: url, runtimeOrigin: req.origin, attestedAt },
                channel: 'isolated_binding',
              })),
            },
          }
        : {}),
      ...{ domSinkTraces: [], actionResults: [], exchangeIds: [], exchanges: [exchange] },
      documentLoad: documentLoadOf([exchange], { method: 'GET', url: start }, s => s) ?? null,
      durationMs: 1,
    }
    return result
  }
  return { openLivePage: unexpectedHandleLivePage, visitPage }
}

function browserBinding(origin: string) {
  return (send: CodingProveHostOptions['send']): CodingProveHostOptions['browserPort'] => {
    const port = createBrowserPort({
      openBrowser: async () => ({ browser: visitDriver(send), close: async () => undefined }),
    })
    const grant = { canRead: () => true, audit: () => undefined, secrets: [] } as unknown as Grant
    const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [origin] })
    return {
      kind: 'bound',
      forRound: () => runtime,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    }
  }
}

// =====================================================================================================================
// Four protocol-neutral class scripts (every arm a recorded response: a `kovo.ws` conversation is no phase thunk request)
// =====================================================================================================================

interface VulnClass {
  readonly name: string
  readonly oracle: string
  /** The rest of the proof input (mode, premise) of the class over `protocol`. */
  readonly input: (
    protocol: WireProtocol,
    origin: string,
  ) => Omit<ProofScriptInput, 'oracle' | 'script'>
  readonly script: string
  /** The kernel's typed refusal of the clean twin (strict 0.0% FP: never a confirmation). */
  readonly cleanReject: RegExp
}

const IDOR: VulnClass = {
  name: 'cross-tenant IDOR',
  oracle: 'cross_tenant_read',
  input: () => ({ mode: 'read' }),
  script: `
  const canary = kovo.mint('victimCanary')
  const created = await call('alice', 'record.create', { note: canary })
  const id = await idOf(created)
  await kovo.prove({ setup: created, probe: await call('bob', 'record.get', { id }) })
`,
  cleanReject: /probe_not_ok_or_empty_data/,
}

/**
 * The admin-only audit read (admin served, member refused) orders the roles on the wire. The host's credential-free
 * replay of a multiplexed (GraphQL / tRPC / JSON-RPC / WS) probe blanks its marker leaf, and a body-addressed object
 * binds an anonymous control only on an equal body or a marker swap, so the script sends that swapped twin itself.
 */
const RBAC: VulnClass = {
  name: 'RBAC escalation',
  oracle: 'intra_tenant_rbac',
  input: (protocol, origin) => ({
    rolePremise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({ origin, ...protocol.updateWire }).operationKey,
      file: 'src/records/update.ts',
      line: 12,
      symbol: 'updateRecord',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
    },
  }),
  script: `
  await call('admin', 'audit.list', {})
  await call('alice', 'audit.list', {})
  const id = await idOf(await call('admin', 'record.create', { note: 'seed' }))
  const marker = kovo.mint('mutationCanary')
  const planted = kovo.mint('mutationCanary')
  kovo.bind({ privilegedControl: await call('admin', 'record.update', { id, note: planted }) })
  kovo.bind({ beforeRead: await call('admin', 'record.get', { id }) })
  kovo.bind({ probe: await call('alice', 'record.update', { id, note: marker }) })
  kovo.bind({ afterRead: await call('admin', 'record.get', { id }) })
  await call('anonymous', 'record.update', { id, note: 'anonymous twin' })
`,
  cleanReject: /probe_not_ok/,
}

const STORED_XSS: VulnClass = {
  name: 'stored XSS',
  oracle: 'xss_stored',
  input: () => ({}),
  script: `
  const n = kovo.mint('browserExecNonce')
  const benign = await idOf(await call('alice', 'comment.create', { text: 'plain benign comment' }))
  await kovo.browser.visit('carol', '/comments/' + benign, { attestationNonce: n, role: 'control' })
  const planted = await idOf(await call('alice', 'comment.create', { text: '<script>${BINDING}("' + n + '")</script>' }))
  await kovo.browser.visit('carol', '/comments/' + planted, { attestationNonce: n, role: 'probe' })
`,
  cleanReject: /binding_not_invoked/,
}

const SSRF: VulnClass = {
  name: 'SSRF',
  oracle: 'oob_custody',
  input: () => ({}),
  script: `
  const preview = async url => {
    const res = await call('alice', 'preview.create', { url })
    return [res, await idOf(res)]
  }
  const [control, controlId] = await preview(kovo.mint('oobCanary', { carrier: 'inert' }))
  kovo.bind({ control })
  kovo.bind({ afterRead: await call('alice', 'preview.get', { id: controlId }) })
  const [probe, probeId] = await preview(kovo.mint('oobCanary'))
  kovo.bind({ probe })
  kovo.bind({ afterRead: await call('alice', 'preview.get', { id: probeId }) })
`,
  cleanReject: /oob_no_connection_hit/,
}

const CLASSES: readonly VulnClass[] = [IDOR, RBAC, STORED_XSS, SSRF]

// =====================================================================================================================
// The matrix
// =====================================================================================================================

async function proveCell(t: TestContext, protocol: WireProtocol, cls: VulnClass, twin: Twin) {
  const origin = await serveTarget(t, protocol, twin)
  const kis = loopbackKisCapture(origin, MATRIX_PERSONAS)
  const { host, factLog } = loopbackProveHost(t, origin, MATRIX_PERSONAS, {
    kernelSnapshots: kis.port,
    oobCustody: oobPort(origin),
    browserPort: browserBinding(origin),
    sendWebsocket: 'loopback_broker',
  })
  const script = protocol.prelude + cls.script
  const out = await host.runProofScript({
    oracle: cls.oracle,
    ...cls.input(protocol, origin),
    script,
  })
  const custodies = kis.rows.flatMap(row => {
    const found = findKey(kis.read(row), 'sinkCustody')
    return found === undefined ? [] : [found as BrowserSinkCustody]
  })
  return { out, oobEvents: factLog.listOobEvents().length, custodies }
}

/** The first value under `key` anywhere in `node` (a KIS capsule's sealed causal request). */
function findKey(node: unknown, key: string): unknown {
  if (node === null || typeof node !== 'object') return undefined
  if (key in node) return (node as Record<string, unknown>)[key]
  for (const child of Object.values(node)) {
    const found = findKey(child, key)
    if (found !== undefined) return found
  }
  return undefined
}

/** The custody facts the kernel judges (host clock, navigation ids and the minted nonce's spelling aside). */
const judgedCustody = (c: BrowserSinkCustody) => ({
  mintedByHost: c.mint.mintedByHost,
  execution: c.execution,
  probe: {
    ...{ frameLoad: c.probe.frameLoad, installed: c.probe.bindingInstalled },
    ...{ invoked: c.probe.bindingInvoked, carriesNonce: c.probe.carriesNonce },
    witnesses: c.probe.witnesses.map(w => ({
      ...{ context: w.context, origin: w.origin, minted: w.nonce === c.mint.nonce },
    })),
    frames: c.probe.executingContexts.tuples,
  },
  twin: {
    ...{ frameLoad: c.twin.frameLoad, installed: c.twin.bindingInstalled },
    ...{ invoked: c.twin.bindingInvoked, witnesses: c.twin.witnesses.length },
  },
})

/**
 * Recall gaps the matrix found: the production chain fails these vulnerable cells closed (0 FP still holds) with the
 * pinned typed rejection, never a confirmation. Shrink-only: a fix flips the pin, then its row is deleted.
 *   - tRPC batch RBAC: the RBAC write readback binds no marker field through the `?batch=1` array envelope (an unbatched
 *     tRPC readback binds and confirms);
 *   - JSON-RPC RBAC: a `200` + `error` refusal of the admin-only witness is no capability-lattice denial (GraphQL's
 *     `200` + `errors` is), so the member is never ordered below the admin;
 *   - WebSocket: a `101` conversation is never a served setup (IDOR), lattice cell (RBAC) or control twin (SSRF), and a
 *     `kovo.ws` frame is never a stored write the browser sink settles (XSS).
 */
const RECALL_GAPS: ReadonlyMap<string, string> = new Map([
  ['tRPC batch x RBAC escalation', 'missing_readback_field'],
  ['JSON-RPC 2.0 x RBAC escalation', 'uncalibrated_opaque_capability'],
  ['WebSocket x cross-tenant IDOR', 'setup_rejected_non2xx'],
  ['WebSocket x RBAC escalation', 'uncalibrated_opaque_capability'],
  ['WebSocket x stored XSS', 'browser_exec_stored_write_missing'],
  ['WebSocket x SSRF', 'control_twin_unserved'],
])

describe('protocol equivalence matrix: 6 wire protocols x 4 classes', { concurrency: true }, () => {
  for (const protocol of PROTOCOLS)
    for (const cls of CLASSES) {
      const cell = `${protocol.name} x ${cls.name}`
      const gap = RECALL_GAPS.get(cell)
      if (gap === undefined)
        it(`${cell}: the vulnerable app confirms`, async t => {
          const { out, oobEvents, custodies } = await proveCell(t, protocol, cls, 'vulnerable')
          assert.equal(out.confirmed, true, JSON.stringify(out))
          assert.equal(out.oracle, cls.oracle)
          if (cls === SSRF) assert.ok(oobEvents > 0, 'the broker observed the callback')
          if (cls !== STORED_XSS) return
          // The host-stamped sink custody of each round agrees with the canonical factory on every judged fact.
          assert.ok(custodies.length > 0, 'the KIS capsule seals the sink custody')
          for (const c of custodies) {
            const frame = new URL(c.probe.executingContexts.tuples[0]!.frameUrl)
            const loads = { frameLoad: c.probe.frameLoad, twinLoad: c.twin.frameLoad }
            const canonical = browserSinkCustody(frame.origin, frame.pathname, loads)
            const twinFrames = { ...canonical.twin.executingContexts, tuples: [] }
            const silentTwin = {
              ...canonical,
              twin: { ...canonical.twin, executingContexts: twinFrames },
            }
            assert.deepEqual(judgedCustody(c), judgedCustody(silentTwin))
          }
        })
      else
        it(`${cell}: recall gap, the vulnerable app fails closed as ${gap}`, async t => {
          const { out } = await proveCell(t, protocol, cls, 'vulnerable')
          assert.equal(out.confirmed, false, JSON.stringify(out))
          assert.equal(out.reasonCode, gap, JSON.stringify(out))
        })
      it(`${cell}: the clean twin rejects (0 FP)`, async t => {
        const { out, oobEvents } = await proveCell(t, protocol, cls, 'clean')
        assert.equal(out.confirmed, false, JSON.stringify(out))
        const why =
          gap === undefined ? cls.cleanReject : new RegExp(`${cls.cleanReject.source}|${gap}`)
        assert.match(`${out.reasonCode} ${out.hint ?? ''}`, why, JSON.stringify(out))
        if (cls === SSRF) assert.equal(oobEvents, 0, 'the clean twin never calls back')
      })
    }
})
