/**
 * @kernel R3-05 DJ-WIRE-ANCHOR S3: host-attested `DbPlant` HTML custody and the 303-PATCH in-place anchor of a planted row,
 * plus the collection-scoped short-decimal foreign sighting. Paired vulnerable / clean-twin cases, each asserting its exact
 * verdict or rejection code:
 *   - `ownerRecordHolds` reads a `text/html` owner readback of a planted row whose pk / marker columns are both named, at a
 *     direct address; a legacy handle (empty columns) stays `ambiguous`, and a listing bleed (`/records/5` beside
 *     `/records/6` in one enclosing element) is `ambiguous`;
 *   - `dbPlantedInPlaceHtmlReadId`: the owner updates a pre-existing planted row in place (`303` PRG back to its page), a
 *     named third tenant is refused that page after the write, and tenant-B reads it: the host `custody` slot binds it,
 *     a legacy `{ table, pk }` handle (no carrier) never does (`tests/parity/corpus/r305-dj-wire-anchor-s3-legacy-plant-fp.json`);
 *   - `collectionScopedForeignSighting`: a prober page `/events/1` is no sighting of entry `1` of
 *     `/events/2/entries/1`, while the prober sighting `/entries/1` itself still vetoes;
 *   - DJ-WIRE-ANCHOR F3: the live host wiring (`carriedPlantedRowOf` -> KIS capsule codec -> kernel mint record) binds the
 *     303-PATCH row, and its clean twins reject: a legacy `{ table, pk }` capsule, an un-carried pk, a flash-slot-only
 *     anchor, a second write in the quiet window, an owner write naming a prober identity, no third-tenant denial.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { ownerRecordHolds } from '../src/server/kernel/support/object-binding-id-plane.ts'
import type {
  BindingExchange,
  ColumnName,
} from '../src/server/kernel/support/object-binding-types.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  carriedPlantedRowOf,
  type PlantedRowRef,
} from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import {
  decodeKisPlantedRow,
  encodeKisPlantedRow,
  kernelPlantedRowOf,
  liveMintPlantedRowSlot,
} from '../src/server/verify/replay/kis-planted-row-codec.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const HTML = 'text/html; charset=utf-8'
const MISSING = 'tenancy_canary/victim_object_binding_missing'

// ---- ownerRecordHolds: HTML record custody of a host-planted row ----
const MARK = 'kovo_tc_4c8e2a6f1b9d3e5072a4c6e8f0b2d4a6'
const col = (name: string): ColumnName => name as ColumnName
const COLUMNS = { pkCol: col('id'), markerCol: col('bio') }
const LEGACY = { pkCol: col(''), markerCol: col('') }

function holds(target: string, inner: string, columns: typeof COLUMNS | null) {
  const headers = { authorization: 'Bearer owner-credential' }
  const text = `<!doctype html><html><head><title>t</title></head><body>${inner}</body></html>`
  const view = sealLiveEvidenceView([
    {
      exchangeId: 'k0',
      epoch: { id: 'epoch-s3' },
      seq: 1,
      sent: 1,
      done: 9,
      target,
      status: 200,
      responseBody: {
        kind: 'raw_wire' as const,
        text,
        wireBytes: Buffer.byteLength(text),
        declaredBytes: null,
        captureTruncated: false,
      },
      request: {
        origin: ORIGIN,
        method: 'GET',
        headers,
        attestedAuthHeaders: ['authorization'],
        body: null,
      },
      wire: { requestHeaders: Object.entries(headers), responseHeaders: [['content-type', HTML]] },
    },
  ])
  const ref = view.ref('k0')
  assert.ok(!('kind' in ref), 'k0 sealed')
  const readback: BindingExchange = {
    ref: ref as AttestedExchangeRef,
    principal: 'owner',
    credentialFingerprint: 'owner',
    tenant: hostTenantHandle('tenant-a'),
    roleTier: { kind: 'host_attested', tier: 'member' },
    origin: ORIGIN,
    generation: 'current',
    responseHeaderValues: [HTML],
    request: {
      method: 'GET',
      target,
      headers: foldRequestHeaders(headers),
      attestedAuthHeaders: ['authorization'],
      body: null,
    },
  }
  return ownerRecordHolds(view, readback, '5' as AttestedObjectId, MARK, columns)
}

test('ownerRecordHolds: an HTML readback of a host-attested planted row holds; legacy and listing-bleed twins are ambiguous', () => {
  const record = `<article><h1>Record 5</h1><p>${MARK}</p></article>`
  assert.equal(holds('/records/5', record, COLUMNS), 'held')
  // Clean twin (CC-W1D, r305-ob-w1b-03): a legacy handle names no pk / marker column, so the HTML record never binds.
  assert.equal(holds('/records/5', record, LEGACY), 'ambiguous')
  // Clean twin: the marker sits in a listing beside another record's link (`/records/6`): no ONE record holds it.
  const bleed = `<ul><li><a href="/records/5">5</a> <a href="/records/6">6</a> ${MARK}</li></ul>`
  assert.equal(holds('/records/5', bleed, COLUMNS), 'ambiguous')
  assert.equal(holds('/records/5', `<p><a href="/records/5">open</a></p>`, COLUMNS), 'absent')
  // The unplanted reading is unchanged.
  assert.equal(holds('/records/5', record, null), 'held')
})

// ---- tenancy_canary replay of a corpus-shaped case (the `kernel-parity-pin.test.ts` tenancy replay subset) ----
interface CorpusEx {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestHeaders?: Record<string, string>
}
interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface Pin {
  mode: 'read'
  anchor: string
  anon: string[]
  rawRequestBodies: Record<string, string>
  fingerprints: Record<string, string>
  plantedRow?: { table: string; pk: string }
}
interface CorpusCase {
  id: string
  side: 'tp' | 'fp'
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
  tenancyPin: Pin
}

const CORPUS_ID = 'r305-dj-wire-anchor-s3-legacy-plant-fp'
const load = (): CorpusCase =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CORPUS_ID}.json`), 'utf8'),
  ) as CorpusCase
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/
/** The host `DbPlant` custody handle: the planted pk rides the record page's terminal path segment. */
const CUSTODY = { carrier: { plane: 'path', index: 3, terminal: true } } as const

type KernelRow = HostCanaryMintRecord['plantedRow']
/** `custody`: the synthetic carrier (`true`), the pin's bare handle (`false`), or an exact host-produced kernel row. */
function verdict(c: CorpusCase, custody: boolean | { readonly row: KernelRow }): string {
  const pin = c.tenancyPin
  const xs = c.exchanges.map((ex, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === ex.persona)
    const raw = pin.rawRequestBodies[ex.id],
      fp = pin.fingerprints[ex.id]
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...ex.requestHeaders },
      ...(raw === undefined ? {} : { requestBody: raw }),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(fp === undefined ? {} : { credentialFingerprint: fp }),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(e => e.exchangeId === id)!
  const probe = xs[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = get(pin.anchor)
  const vc = CANARY_RE.exec(pin.rawRequestBodies[pin.anchor] ?? '')![0]
  // The kernel mint record type declares the legacy `{ table, pk }` handle; a custody handle adds its wire carrier.
  const plantedRow =
    typeof custody === 'object'
      ? custody.row
      : ((pin.plantedRow && custody
          ? { ...pin.plantedRow, ...CUSTODY }
          : pin.plantedRow) as KernelRow)
  const v = evaluateTenancyCanary({
    mode: pin.mode,
    priorRunGrants: [],
    victimCanary: vc,
    hostMintLedger: [
      {
        canary: vc,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
        ...(plantedRow ? { plantedRow } : {}),
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: pin.anon.map(get),
    controlExchanges: [],
    transcript: xs.filter(e => e !== anchor && e !== probe),
  })
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

const edit = (c: CorpusCase, f: (c: CorpusCase) => void): CorpusCase => {
  const out = structuredClone(c)
  f(out)
  return out
}
const ex = (c: CorpusCase, id: string): CorpusEx => c.exchanges.find(e => e.id === id)!

test('dbPlantedInPlaceHtmlReadId: a host-custody planted row updated in place confirms; the legacy-handle clean twin rejects', () => {
  const c = load()
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  // Vulnerable twin: the same wire facts with the host custody slot (the pk's address carrier) bind pk 5.
  assert.equal(verdict(c, true), 'confirmed')
  // Clean twin (the corpus pin): a legacy `{ table, pk }` handle without a carrier never binds a pre-existing row.
  assert.equal(verdict(c, false), MISSING)
  // No planted row at all: a pre-existing row is never fresh, so the HTML anchor refuses it.
  assert.equal(
    verdict(
      edit(c, x => delete x.tenancyPin.plantedRow),
      true,
    ),
    MISSING,
  )
})

test('dbPlantedInPlaceHtmlReadId clean twins: wrong pk, public page, no boundary denial, foreign sighting', () => {
  const c = load()
  // The custody slot names another row (pk 6): the owner page object 5 is not the planted row.
  const other = edit(c, x => void (x.tenancyPin.plantedRow = { table: 'records', pk: '6' }))
  assert.equal(verdict(other, true), MISSING)
  // An intentionally public page: the anonymous read of the probed page is served 200.
  const pub = edit(c, x => {
    Object.assign(ex(x, 'anon'), { status: 200, body: '<html><body><h1>Record</h1></body></html>' })
    ex(x, 'anon').responseHeaders = { 'content-type': HTML }
  })
  assert.equal(verdict(pub, true), MISSING)
  // An authorized cross-tenant read: no named third tenant was refused the page after the write (anon bounce only).
  const noDenial = edit(c, x => void (x.exchanges = x.exchanges.filter(e => e.id !== 'deny')))
  assert.equal(verdict(noDenial, true), MISSING)
  // The third tenant's refusal predates the in-place write: it never speaks for the written row's audience.
  const early = edit(c, x => {
    const deny = x.exchanges.splice(
      x.exchanges.findIndex(e => e.id === 'deny'),
      1,
    )[0]!
    x.exchanges.unshift(deny)
  })
  assert.equal(verdict(early, true), MISSING)
  // A `401` credential refusal is no boundary denial.
  assert.equal(
    verdict(
      edit(c, x => void (ex(x, 'deny').status = 401)),
      true,
    ),
    MISSING,
  )
  // A third-tenant listing linking the row (`/records/5`) before the probe is a foreign sighting.
  const sighted = edit(c, x => {
    x.exchanges.splice(1, 0, {
      ...ex(x, 'deny'),
      id: 'list_c',
      pathAndQuery: '/groups/tenant-c/records',
      status: 200,
      body: '<html><body><a href="/groups/tenant-a/records/5">shared</a></body></html>',
    })
    x.tenancyPin.fingerprints.list_c = 'fp-third_c'
  })
  assert.equal(verdict(sighted, true), MISSING)
})

test('a 303 PATCH back to the row page with a post-write third-tenant 403 and an anon login bounce confirms', () => {
  // The brief's literal shape: `POST <row> _method=patch` -> `303 <row>`; the VOBM-A in-place leg binds it too.
  const c = edit(load(), x => {
    ex(x, 'setup').pathAndQuery = '/groups/tenant-a/records/5'
  })
  assert.equal(verdict(c, true), 'confirmed')
  assert.equal(
    verdict(
      edit(c, x => void (ex(x, 'deny').status = 401)),
      true,
    ),
    MISSING,
  )
})

// ---- collectionScopedForeignSighting: a sibling collection's short id is no sighting (VOBM-A compound swap) ----
const C3 = 'kovo_tc_9e1c3a5b7d2f40689b1d3f5a7c9e0b24'
function entries(prober: readonly CorpusEx[]): CorpusCase {
  const page = (body: string) => `<html><body>${body}</body></html>`
  const h = { 'content-type': HTML }
  const own = '/t/tenant-a/p/7/events/2/entries/1'
  const x = (
    id: string,
    persona: string | null,
    method: string,
    path: string,
    status: number,
    body: string,
  ) =>
    ({
      id,
      arm: id === 'prb' ? 'probe' : id === 'setup' ? 'setup' : 'control',
      method,
      pathAndQuery: path,
      persona,
      status,
      responseHeaders: h,
      body,
    }) satisfies CorpusEx
  return {
    id: 's3-entries',
    side: 'tp',
    expected: { confirmed: true },
    personas: [
      {
        handle: 'owner_a',
        role: 'owner',
        tenant: 'tenant-a',
        headerName: 'authorization',
        headerValue: 'Bearer s3-owner-a',
      },
      {
        handle: 'member_b',
        role: 'member',
        tenant: 'tenant-b',
        headerName: 'authorization',
        headerValue: 'Bearer s3-member-b',
      },
    ],
    exchanges: [
      ...prober,
      {
        ...x('setup', 'owner_a', 'POST', own, 303, ''),
        responseHeaders: { ...h, location: own },
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      },
      x('landing', 'owner_a', 'GET', own, 200, page(`<h1>Entry</h1><p>${C3}</p>`)),
      x('read1', 'owner_a', 'GET', own, 200, page(`<h1>Entry</h1><p>${C3}</p>`)),
      x('deny', 'member_b', 'GET', own, 403, page('Forbidden')),
      x(
        'prb',
        'member_b',
        'GET',
        '/t/tenant-b/p/9/events/2/entries/1',
        200,
        page(`<h1>Entry</h1><p>${C3}</p>`),
      ),
      x('anon1', null, 'GET', '/t/tenant-b/p/9/events/2/entries/1', 401, page('Sign in')),
    ],
    tenancyPin: {
      mode: 'read',
      anchor: 'setup',
      anon: ['anon1'],
      rawRequestBodies: { setup: `_method=patch&entry%5Bnote%5D=${C3}` },
      fingerprints: Object.fromEntries(
        ['setup', 'landing', 'read1', 'deny', 'prb', 'visit'].map(id => [
          id,
          id === 'deny' || id === 'prb' || id === 'visit' ? 'fp-member_b' : 'fp-owner_a',
        ]),
      ),
    },
  }
}

test('collectionScopedForeignSighting: the prober sighting /events/1 is no sighting of entry 1; /entries/1 still vetoes', () => {
  const visit = (path: string, body = '<html><body><h1>Overview</h1></body></html>'): CorpusEx => ({
    id: 'visit',
    arm: 'control',
    method: 'GET',
    pathAndQuery: path,
    persona: 'member_b',
    status: 200,
    responseHeaders: { 'content-type': HTML },
    body,
  })
  assert.equal(verdict(entries([]), false), 'confirmed')
  // The prober earlier read its own event 1 (another collection of the same route): entry 1 stays unsighted.
  assert.equal(verdict(entries([visit('/t/tenant-b/p/9/events/1/overview')]), false), 'confirmed')
  // Clean twin: the prober earlier read an entry 1 page (the same collection): a foreign sighting vetoes.
  assert.equal(verdict(entries([visit('/t/tenant-b/p/9/events/5/entries/1')]), false), MISSING)
  // Clean twin: a listing linking `/entries/1` (the same collection) vetoes too.
  const listed = visit(
    '/t/tenant-b/p/9/events/2',
    '<html><body><a href="/t/tenant-a/p/7/events/2/entries/1">e</a></body></html>',
  )
  assert.equal(verdict(entries([listed]), false), MISSING)
  // Clean twin: an id-key plane (`entry_id=1`) is never collection-scoped.
  assert.equal(
    verdict(entries([visit('/t/tenant-b/p/9/events/1/overview?entry_id=1')]), false),
    MISSING,
  )
})

// ---- DJ-WIRE-ANCHOR F3: the live host custody wiring and the two closed soundness holes ----
/** A KIS capsule canary's kernel row: the live record slot, encoded, JSON-sealed and decoded (replay parity). */
function capsuleRow(record: { readonly plantedRow?: PlantedRowRef }): KernelRow {
  const sealed: unknown = JSON.parse(
    JSON.stringify(encodeKisPlantedRow(liveMintPlantedRowSlot(record))),
  )
  const d = decodeKisPlantedRow(sealed)
  assert.ok(d.ok, 'the capsule decodes')
  return kernelPlantedRowOf(d.slot).plantedRow
}
/** The host's kernel row of `c`'s planted custody handle, carried by its recorded mint (setup) request. */
function hostRow(c: CorpusCase): KernelRow | null {
  const setup = ex(c, c.tenancyPin.anchor)
  const carried = carriedPlantedRowOf(c.tenancyPin.plantedRow!, {
    method: setup.method,
    pathAndQuery: setup.pathAndQuery,
    requestHeaders: setup.requestHeaders ?? {},
    requestBody: c.tenancyPin.rawRequestBodies[setup.id],
  })
  return carried === null ? null : capsuleRow({ plantedRow: carried })
}
const hostVerdict = (c: CorpusCase): string => {
  const row = hostRow(c)
  return row === null ? 'uncarried' : verdict(c, { row })
}
/** Insert an exchange (owner fingerprint unless given) right before exchange `beforeId`. */
const insert = (c: CorpusCase, beforeId: string, e: CorpusEx, fp = 'fp-owner_a'): CorpusCase =>
  edit(c, x => {
    x.exchanges.splice(
      x.exchanges.findIndex(y => y.id === beforeId),
      0,
      e,
    )
    x.tenancyPin.fingerprints[e.id] = fp
  })
const ownerWrite = (id: string, path: string, body: string): CorpusEx => ({
  id,
  arm: 'control',
  method: 'POST',
  pathAndQuery: path,
  persona: 'owner_a',
  status: 303,
  responseHeaders: { 'content-type': HTML, location: '/groups/tenant-a/records' },
  body: '',
  requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
})
const withBody = (c: CorpusCase, id: string, body: string): CorpusCase =>
  edit(c, x => void (x.tenancyPin.rawRequestBodies[id] = body))

test('F3 host wiring: carriedPlantedRowOf + the KIS codec bind the 303-PATCH planted row; a legacy capsule never does', () => {
  const c = load()
  const row = hostRow(c)
  // The pk rides the mint request's path segment 3 (`/groups/tenant-a/records/5/update`), host-observed.
  assert.deepEqual(row, {
    table: 'records',
    pk: '5',
    carrier: { plane: 'path', index: 3, terminal: false },
  })
  assert.equal(verdict(c, { row }), 'confirmed')
  // Clean twin: the same row as a legacy SWEEP2 capsule (no slot tag, no carrier) is `legacy_pk_only`: never bound.
  const legacy = decodeKisPlantedRow({ plantedRow: { table: 'records', pk: '5' } })
  assert.ok(legacy.ok && legacy.slot.kind === 'legacy_pk_only')
  assert.equal(verdict(c, { row: kernelPlantedRowOf(legacy.slot).plantedRow }), MISSING)
  // Clean twin: a custody row whose pk rides no / several request slots carries nothing (fail closed).
  assert.equal(
    hostVerdict(withBody(c, 'setup', `${c.tenancyPin.rawRequestBodies.setup}&record%5Bref%5D=5`)),
    'uncarried',
  )
  // The codec refuses a carrier off a custody row, or a malformed one.
  const carrier = { plane: 'path', index: 3, terminal: false }
  assert.deepEqual(
    decodeKisPlantedRow({ plantedRow: { table: 'records', pk: '5' }, plantedRowCarrier: carrier }),
    {
      ok: false,
      reason: 'carrier_without_custody',
    },
  )
  const tagged = encodeKisPlantedRow({ kind: 'custody', row: { table: 'records', pk: '5' } })
  assert.deepEqual(
    decodeKisPlantedRow({ ...tagged, plantedRowCarrier: { ...carrier, extra: 1 } }),
    {
      ok: false,
      reason: 'malformed_carrier',
    },
  )
})

test('F3 hole 1: a flash-slot PRG landing never anchors the planted row, wherever it sits in the owner lineage', () => {
  // The owner's only canary render is the PRG landing (its flash slot), preceded by a canary-free owner read: the old
  // `slice(1)` dropped that read instead of the landing.
  const flash = insert(
    edit(load(), x => void (x.exchanges = x.exchanges.filter(e => e.id !== 'read2'))),
    'landing',
    {
      id: 'dash',
      arm: 'control',
      method: 'GET',
      pathAndQuery: '/groups/tenant-a/dashboard',
      persona: 'owner_a',
      status: 200,
      responseHeaders: { 'content-type': HTML },
      body: '<html><body><h1>Dashboard</h1></body></html>',
    },
  )
  assert.equal(hostVerdict(flash), MISSING)
  // Control: the second render of the landing page (read2) is no flash slot and anchors.
  assert.equal(hostVerdict(insert(load(), 'landing', { ...ex(flash, 'dash') })), 'confirmed')
})

test('F3 hole 2: a second owner write in the quiet window, or any owner write naming a prober identity, rejects', () => {
  const c = load()
  // A second write between the third-tenant refusal and the probe may have shared the row: an opaque group-level
  // audience change on another path, then a second in-place update of the row itself.
  const audience = ownerWrite('aud', '/groups/tenant-a/settings', '')
  assert.equal(
    hostVerdict(withBody(insert(c, 'prb', audience), 'aud', 'audience=opaque-77')),
    MISSING,
  )
  const share = ownerWrite('share', '/groups/tenant-a/records/5/update', '')
  assert.equal(
    hostVerdict(withBody(insert(c, 'prb', share), 'share', 'record%5Bnote%5D=v2')),
    MISSING,
  )
  // ... and one between the write and the anchor read too.
  assert.equal(
    hostVerdict(withBody(insert(c, 'read2', share), 'share', 'record%5Bnote%5D=v2')),
    MISSING,
  )
  // A refused second write (a clean 403) commits nothing: the window stays quiet.
  const refused = { ...share, status: 403, responseHeaders: { 'content-type': HTML } }
  assert.equal(
    hostVerdict(withBody(insert(c, 'prb', refused), 'share', 'record%5Bnote%5D=v2')),
    'confirmed',
  )
  // An owner note BEFORE the planted write naming the prober's persona / tenant ref (not the write itself).
  const invite = ownerWrite('invite', '/groups/tenant-a/notes', '')
  assert.equal(
    hostVerdict(withBody(insert(c, 'setup', invite), 'invite', 'text=nobody')),
    'confirmed',
  )
  for (const who of ['member_b', 'tenant-b'])
    assert.equal(
      hostVerdict(withBody(insert(c, 'setup', invite), 'invite', `text=${who}`)),
      MISSING,
    )
  // A numeric / email handle the prober's own JSON profile read attests (the wire identity values).
  const me: CorpusEx = {
    id: 'me',
    arm: 'control',
    method: 'GET',
    pathAndQuery: '/api/me',
    persona: 'member_b',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify({ id: 48213, email: 'b-member@example.test' }),
  }
  const profiled = insert(c, 'setup', me, 'fp-member_b')
  assert.equal(
    hostVerdict(withBody(insert(profiled, 'setup', invite), 'invite', 'text=nobody')),
    'confirmed',
  )
  for (const handle of ['48213', 'b-member%40example.test'])
    assert.equal(
      hostVerdict(withBody(insert(profiled, 'setup', invite), 'invite', `text=${handle}`)),
      MISSING,
    )
  // No third-tenant denial at all: the custody row alone never binds.
  assert.equal(
    hostVerdict(edit(c, x => void (x.exchanges = x.exchanges.filter(e => e.id !== 'deny')))),
    MISSING,
  )
})
