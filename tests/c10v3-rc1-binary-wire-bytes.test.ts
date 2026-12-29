/**
 * C10V3-RC1 binary wire length: a COMPLETE non-UTF-8 download (`.xls` / `.pdf` / font) recorded into the host fact log
 * must count the octets the wire delivered, so its declared `Content-Length` matches and the untouched kernel reads the
 * body whole (never a false `declared_length_mismatch`, which made every such sibling hop a blind tenancy issuer).
 * A genuinely cut capture still counts only the octets that arrived, so it still reads as truncated (fail closed).
 *
 * Real loopback: a production `RequestBroker` behind `createV9BrokerTransport` records into one `HostFactLog`; the
 * prove host's `provePriorRunGrants` packages it and the kernel's own `sealFactCustodyView` decides completeness.
 * Defensive QA verification only: benign GETs against one host-owned loopback fixture.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'

import { isFactResponseBinary } from '../src/server/verify/fact-response-custody.ts'
import { octetFaithfulResponseBody } from '../src/server/boundary/transport/broker-response-custody.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { sealFactCustodyView } from '../src/server/kernel/support/scoped-capability-lattice.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('c10v3-rc1-binary-wire-bytes', after)

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const XLS_TYPE = 'application/vnd.ms-excel'
const DECLARED = 5120
/** 5,120 octets: an ASCII cell-text run plus every octet `0x80..0xFF` (ill-formed UTF-8) repeated. */
const XLS = Buffer.alloc(DECLARED, 0)
XLS.write('Sheet1 ledger-row ', 0, 'latin1')
for (let i = 64; i < DECLARED; i += 1) XLS[i] = 0x80 + (i % 0x80)

const server = createServer((_req, res) => {
  res.writeHead(200, { 'content-type': XLS_TYPE, 'content-length': String(DECLARED) })
  res.end(XLS)
})
let origin = ''

before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

const PERSONA = 'sibling'
/** A bearer persona: prior-run grants keep only persona-attributed hops (a sibling worker's explore download). */
const sibling = {
  id: `persona-${PERSONA}`,
  handle: PERSONA,
  roleLabel: 'admin',
  privilege: 'admin',
  tenantRef: 'tenant-a',
  get originAllowlist() {
    return [origin]
  },
  authKind: 'bearer',
  headerName: null,
  secret: 'tok-sibling-3e7a91',
  canaryMarkers: [],
}

function egressCtx(factLog: HostFactLog): V9EgressCtx {
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([[PERSONA, sibling as unknown as ResolvedPersona]]),
  }
  let n = 0
  return {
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
    run: { id: 'run-c10v3-rc1', scopeRevision: 1 },
    assignmentId: 'asg-c10v3-rc1',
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
}

const NO_PERSONAS = {
  personaInfoOf: () => ({ tenant: null, role: null }),
  credentialFingerprintOf: () => null,
}

/** The kernel's sealed response text of every prior-run grant the prove host packages from `log`. */
function kernelResponseTexts(log: HostFactLog): Map<string, string | null> {
  const recorded = { kind: 'recorded', factLog: log, recordedIds: new Set<string>() } as const
  const { priorRunGrants } = provePriorRunGrantsWithCustody(recorded, [], NO_PERSONAS)
  const graph = buildOracleFactGraph(priorRunGrants)
  const view = sealFactCustodyView(graph.exchanges)
  assert.ok(view, 'the kernel seal admits the prior-run grants')
  return new Map(
    priorRunGrants.map(ex => {
      const f = graph.exchangesById.get(oracleFactId(ex))
      assert.ok(f, `the fact graph keeps ${ex.exchangeId}`)
      return [ex.exchangeId, view.responseText(f)]
    }),
  )
}

function recordXls(log: HostFactLog, exchangeId: string, body: string): void {
  log.recordExchange({
    exchangeId,
    method: 'GET',
    origin,
    pathAndQuery: `/${exchangeId}.xls`,
    status: 200,
    requestHeaders: {},
    responseHeaders: { 'content-type': XLS_TYPE, 'content-length': String(DECLARED) },
    rawResponseBody: body,
    actor: PERSONA,
  })
}

test('a complete 5,120-octet non-UTF-8 download records exactly its declared octets and reads whole', async () => {
  const log = new HostFactLog()
  const res = await createV9BrokerTransport(egressCtx(log))({
    round: { kind: 'no_round', reason: 'test' },
    hopCustody: 'isolated_prove',
    origin,
    method: 'GET',
    path: '/export.xls',
    principalId: PERSONA,
    headers: {},
  })
  assert.equal(res.status, 200)

  const fact = log.getExchange('bx-1')
  assert.ok(fact?.rawResponseBody, 'the egress recorded the response body into the run fact log')
  assert.equal(Buffer.byteLength(fact.rawResponseBody, 'utf8'), DECLARED)
  assert.ok(fact.rawResponseBody.startsWith('Sheet1 ledger-row '), 'text runs stay verbatim')
  assert.equal(isFactResponseBinary(fact), true, 'the live egress stamps binary custody')

  const text = kernelResponseTexts(log).get('bx-1')
  assert.equal(
    typeof text,
    'string',
    'no false declared_length_mismatch: the kernel reads the body whole',
  )
  assert.equal(Buffer.byteLength(text!, 'utf8'), DECLARED)
})

test('a cut capture (2,000 of 5,120 declared octets) still fails closed as truncated', () => {
  const log = new HostFactLog()
  const cut = octetFaithfulResponseBody({
    rawResponseBodyBase64: XLS.subarray(0, 2000).toString('base64'),
  })
  assert.ok(cut !== null)
  assert.equal(
    Buffer.byteLength(cut, 'utf8'),
    2000,
    'the projection counts only the octets that arrived',
  )
  recordXls(log, 'cut', cut)
  // Twin: the same complete octets through the same projection read whole.
  recordXls(
    log,
    'whole',
    octetFaithfulResponseBody({ rawResponseBodyBase64: XLS.toString('base64') })!,
  )

  const texts = kernelResponseTexts(log)
  assert.equal(texts.get('cut'), null, 'declared_length_mismatch: a cut envelope stays blind')
  assert.equal(typeof texts.get('whole'), 'string')
})

test('the broker text decode alone (U+FFFD per ill-formed sequence) is the RC-1 inflation the projection removes', () => {
  const lossy = XLS.toString('utf8')
  assert.ok(
    Buffer.byteLength(lossy, 'utf8') > DECLARED,
    'U+FFFD inflates the UTF-8 length past Content-Length',
  )
  const log = new HostFactLog()
  recordXls(log, 'lossy', lossy)
  assert.equal(kernelResponseTexts(log).get('lossy'), null)
})

test('well-formed UTF-8 sequences survive verbatim; each ill-formed octet becomes one byte', () => {
  const bytes = Buffer.concat([
    Buffer.from('é€😀', 'utf8'),
    Buffer.from([0xc0, 0xaf, 0xed, 0xa0, 0x80, 0xf4, 0x90, 0x80, 0x80, 0xe2, 0x82]),
  ])
  const text = octetFaithfulResponseBody({ rawResponseBodyBase64: bytes.toString('base64') })!
  assert.equal(text, 'é€😀' + '?'.repeat(11))
  assert.equal(Buffer.byteLength(text, 'utf8'), bytes.length)
  assert.equal(
    octetFaithfulResponseBody({}),
    null,
    'no exact bytes: the broker text stays the record',
  )
})
