/**
 * @kernel C60-1FILE-TENANCY-CREATED-ID: `tenancy-created-id.ts` reads order and bodies only through sealed legacy
 * host-window EvidenceViews (`view.order`, `view.rawBodyText`, `view.queryPairs`, `sealedRequestBody`), never raw
 * `seq` / `responseBody` / `requestJson` / `requestBody` / `query` custody fields:
 *   - order: a prober sighting of the id is excluded from the `foreignSighting` veto only when provably sent after the
 *     probe completed (a straddle or a mixed-stamp pair stays in); the owner credential lineage stops at the first pair
 *     host order does not strictly sequence (a readback straddling the flash follow never anchors);
 *   - bodies: a cut (Content-Length-mismatched) create body is unobservable, so it never proves itself canary-free; a
 *     create request kept only pre-parsed sends unknown keys, so no generic root id binds.
 * Wholly unstamped transcripts keep the legacy completion-seq order, so unstamped TPs stay green.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { createdObjectIdForProbe } from '../src/server/kernel/support/canary-request-planes.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4410'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/
const PIN = 'r305-c60-tenancy-created-id-ev-straddle-fp'

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
}
type Stamps = Readonly<Record<string, readonly [number, number]>>

/** The pin's host stamps: the prober's board page is sent before the probe and completes after it. */
const STRADDLE: Stamps = {
  setup: [10, 20],
  follow: [30, 40],
  readback: [50, 60],
  prober_list: [70, 80],
  prober_seen: [85, 105],
  prb: [90, 100],
  anon_same_object: [110, 120],
}
/** Clean twin: the same board page handed to the transport only after the probe completed. */
const SEQUENTIAL: Stamps = { ...STRADDLE, prober_seen: [102, 108] }
const FINGERPRINTS: Readonly<Record<string, string>> = {
  setup: 'fp-b0',
  follow: 'fp-b0',
  readback: 'fp-b0',
  prober_seen: 'fp-a0',
  prober_list: 'fp-a0',
  prb: 'fp-a0',
}

const pin = JSON.parse(readFileSync(join(CORPUS_DIR, `${PIN}.json`), 'utf8')) as CorpusCase

function exchangesOf(stamps: Stamps): TenancyCanaryExchange[] {
  return pin.exchanges.map((ex, i) => {
    const p = ex.persona ? pin.personas.find(x => x.handle === ex.persona) : undefined
    const ho = stamps[ex.id],
      fp = FINGERPRINTS[ex.id]
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      query: {},
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(fp ? { credentialFingerprint: fp } : {}),
      ...(ho ? { sentOrder: ho[0], doneOrder: ho[1] } : {}),
    }
  })
}

function pinVerdict(stamps: Stamps): string {
  const xs = exchangesOf(stamps)
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const setup = get('setup'),
    probe = get('prb')
  const victimCanary = CANARY_RE.exec(JSON.stringify(setup.requestBody))![0]
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: setup.actorPersona ?? '',
        ownerTenant: setup.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    attackerBaselineExchange: get('prober_list'),
    probeExchange: probe,
    anonExchanges: [get('anon_same_object')],
    controlExchanges: [],
    transcript: xs.filter(x => x !== setup && x !== probe),
    priorRunGrants: [],
  }
  const v = evaluateTenancyCanary(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? '-')
}

test('C60-TCID: a prober sighting of the id in flight across the probe vetoes the HTML anchor (pin)', () => {
  assert.equal(pin.expected.confirmed, false)
  assert.equal(pinVerdict(STRADDLE), 'victim_object_binding_missing')
})

test('C60-TCID clean twin: the same sighting sent after the probe completed confirms', () => {
  assert.equal(pinVerdict(SEQUENTIAL), 'confirmed')
})

test('C60-TCID: a wholly unstamped transcript keeps the legacy completion-seq order (TP preserved)', () => {
  assert.equal(pinVerdict({}), 'confirmed')
})

test('C60-TCID: a mixed-stamp sighting is unordered against the probe and vetoes', () => {
  const { prober_seen: _unstamped, ...rest } = SEQUENTIAL
  assert.equal(pinVerdict(rest), 'victim_object_binding_missing')
})

test('C60-TCID: an owner readback straddling the flash follow breaks the credential lineage', () => {
  assert.equal(pinVerdict({ ...SEQUENTIAL, readback: [35, 60] }), 'victim_object_binding_missing')
})

const OWNER_AUTH = { authorization: 'Bearer c60-tcid-owner-a' }
const MEMBER_AUTH = { authorization: 'Bearer c60-tcid-member-b' }
const CANARY = 'kovo_tc_5d2f8a1c7e9b40d3a6c1e8f2b7d4a913'
const LOC_ID = 'Rk4v8Np2Xq7m'

/** Victim `201` create whose text body declares `declared` bytes (`Location` names the object). */
function locationCreateVerdict(declared: number | null): string {
  const body = 'Created'
  const mk = (
    id: string,
    seq: number,
    o: Partial<TenancyCanaryExchange> & { method: string; path: string; status: number },
  ): TenancyCanaryExchange => ({
    exchangeId: id,
    seq,
    origin: ORIGIN,
    requestHeaders: {},
    responseHeaders: {},
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    ...o,
  })
  const setup = mk('setup', 1, {
    method: 'POST',
    path: '/api/items',
    status: 201,
    requestHeaders: { ...OWNER_AUTH, 'content-type': 'application/json' },
    requestBody: JSON.stringify({ name: CANARY }),
    responseHeaders: {
      location: `/api/items/${LOC_ID}`,
      'content-type': 'text/plain',
      ...(declared === null ? {} : { 'content-length': String(declared) }),
    },
    responseBody: body,
    actorPersona: 'owner_a',
    actorTenant: 'tenant-a',
    actorRole: 'owner',
  })
  const record = { id: LOC_ID, name: CANARY }
  const probe = mk('prb', 2, {
    method: 'GET',
    path: `/api/items/${LOC_ID}`,
    status: 200,
    requestHeaders: MEMBER_AUTH,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(record),
    responseJson: record,
    actorPersona: 'member_b',
    actorTenant: 'tenant-b',
    actorRole: 'member',
  })
  const anon = mk('anon', 3, {
    method: 'GET',
    path: `/api/items/${LOC_ID}`,
    status: 401,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"error":"unauthorized"}',
    responseJson: { error: 'unauthorized' },
  })
  const v = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [anon],
    priorRunGrants: [],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? '-')
}

test('C60-TCID: a Location create whose whole text body is sealed binds its Location id (TP preserved)', () => {
  assert.equal(locationCreateVerdict(null), 'confirmed')
  assert.equal(locationCreateVerdict(Buffer.byteLength('Created')), 'confirmed')
})

test('C60-TCID: a cut (Content-Length-mismatched) Location create body never proves itself canary-free', () => {
  assert.equal(locationCreateVerdict(4096), 'victim_object_binding_missing')
})

/** `createdObjectIdForProbe` (generic) over a `{resourceId: 42}` create whose request is sealed as `request`. */
function genericCreatedId(
  request: Pick<RawFactExchangeInput, 'requestBody' | 'requestJson'>,
): string | null {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'setup',
        seq: 1,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/widgets',
        actorPersona: 'owner_a',
        tenant: 'tenant-a',
        requestHeaders: { ...OWNER_AUTH, 'content-type': 'application/json' },
        ...request,
        status: 201,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"resourceId":42}',
      },
      {
        exchangeId: 'prb',
        seq: 2,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/widgets/42',
        actorPersona: 'member_b',
        tenant: 'tenant-b',
        requestHeaders: MEMBER_AUTH,
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"resourceId":42}',
      },
    ],
  })
  const [mf, pf] = ['setup', 'prb'].map(id => graph.exchangesById.get(id)) as [
    FactExchange,
    FactExchange,
  ]
  const probe = {
    exchangeId: 'prb',
    seq: 2,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/widgets/42',
    status: 200,
    actorPersona: 'member_b',
    actorTenant: 'tenant-b',
  }
  return createdObjectIdForProbe(mf, probe, pf, CANARY, graph.exchanges, true)
}

test('C60-TCID: a generic root id binds only when the create request body is sealed whole', () => {
  assert.equal(genericCreatedId({ requestBody: JSON.stringify({ name: CANARY }) }), '42')
  assert.equal(genericCreatedId({ requestJson: { name: CANARY } }), null)
})

// R3-05 C60 review: `lineageAfter` over a partial host order. A changed-credential owner read sits strictly between the
// follow and the readback while two same-credential owner reads overlap it; a comparator sort put it after the readback.
const LINEAGE_PIN = 'r305-c60-tenancy-created-id-lineage-skip-fp'
const lineagePin = JSON.parse(
  readFileSync(join(CORPUS_DIR, `${LINEAGE_PIN}.json`), 'utf8'),
) as CorpusCase
const LINEAGE_SKIP: Stamps = {
  setup: [10, 20],
  follow: [30, 40],
  inbox: [47, 56],
  settings: [51, 58],
  activity: [53, 65],
  readback: [61, 71],
  prober_list: [80, 85],
  prb: [90, 100],
  anon_same_object: [110, 120],
}
/** Every owner read strictly sequenced: inbox, settings, activity, then the readback. */
const LINEAGE_SEQUENTIAL: Stamps = {
  ...LINEAGE_SKIP,
  inbox: [42, 44],
  settings: [46, 48],
  activity: [50, 52],
}

function lineageVerdict(stamps: Stamps, settingsFp: string): string {
  const fps: Readonly<Record<string, string>> = {
    setup: 'fp-b0',
    follow: 'fp-b0',
    inbox: 'fp-b0',
    readback: 'fp-b0',
    activity: 'fp-b0',
    settings: settingsFp,
    prober_list: 'fp-a0',
    prb: 'fp-a0',
  }
  // Legacy completion seq follows the host stamps (`doneOrder`), so no seq-only reader sees another chronology.
  const done = Object.entries(stamps)
    .sort((a, b) => a[1][1] - b[1][1])
    .map(([id]) => id)
  const xs = lineagePin.exchanges.map((ex): TenancyCanaryExchange => {
    const p = ex.persona ? lineagePin.personas.find(x => x.handle === ex.persona) : undefined
    const ho = stamps[ex.id]
    return {
      exchangeId: ex.id,
      seq: done.indexOf(ex.id) + 1,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      query: {},
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(fps[ex.id] ? { credentialFingerprint: fps[ex.id] } : {}),
      ...(ho ? { sentOrder: ho[0], doneOrder: ho[1] } : {}),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const setup = get('setup'),
    probe = get('prb')
  const victimCanary = CANARY_RE.exec(JSON.stringify(setup.requestBody))![0]
  const v = evaluateTenancyCanary({
    mode: 'read',
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    attackerBaselineExchange: get('prober_list'),
    probeExchange: probe,
    anonExchanges: [get('anon_same_object')],
    controlExchanges: [],
    transcript: xs.filter(x => x !== setup && x !== probe),
    priorRunGrants: [],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? '-')
}

test('R3-05 C60-TCID: a credential change a partial-order sort placed after the readback still breaks the lineage (pin)', () => {
  assert.equal(lineagePin.expected.confirmed, false)
  assert.equal(lineageVerdict(LINEAGE_SKIP, 'fp-b9'), 'victim_object_binding_missing')
})

test('R3-05 C60-TCID: same-credential overlapping owner reads around the readback fail closed (not a strict chain)', () => {
  assert.equal(lineageVerdict(LINEAGE_SKIP, 'fp-b0'), 'victim_object_binding_missing')
})

test('R3-05 C60-TCID clean twins: a strictly sequenced lineage confirms; a sequenced credential change rejects', () => {
  assert.equal(lineageVerdict(LINEAGE_SEQUENTIAL, 'fp-b0'), 'confirmed')
  assert.equal(lineageVerdict(LINEAGE_SEQUENTIAL, 'fp-b9'), 'victim_object_binding_missing')
})

test('R3-05 C60-TCID: a non-JSON wire create body hides its pre-parsed sent keys, so no generic root id binds', () => {
  const text = {
    requestBody: `name=${CANARY};resourceId=42`,
    requestJson: { name: CANARY, resourceId: '42' },
  }
  assert.equal(genericCreatedId(text), null)
  assert.equal(
    genericCreatedId({ requestBody: JSON.stringify({ name: CANARY, resourceId: '42' }) }),
    null,
  )
  assert.equal(genericCreatedId({ requestBody: JSON.stringify({ name: CANARY }) }), '42')
})
