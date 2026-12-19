// @kernel
/**
 * C101 M3: the credential-free `missing_authentication` causal family (`existing_entity_anon_mutation`). An anonymous
 * UPDATE (128-bit owner-read typed delta) or DELETE (verified twin delete) of an existing entity whose canonical read
 * the anonymous and an outsider principal are wire-denied confirms through `kernel.evaluateCausalProof` and replays
 * identically from its KIS capsule. Clean twins reject: an anonymous create / append (contact form, guest checkout),
 * an update carrying an owner-minted invite token (accept-invite), an anonymously readable entity, an un-mutated
 * readback, a delete whose twin vanished too, and an un-deleted entity.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureCausalProofSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { causalKisVerdictOf } from '../src/server/verify/replay/kis-causal-capsule.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Request = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>

const NOTE = '/api/notes/n-1'
const TWIN = '/api/notes/n-0'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const MINTS: readonly HostDeltaMint[] = [
  { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
]
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
const FIELD: CodecPath = [{ kind: 'key', key: 'code' }]
const INVITE = 'inv-7f3a9c2e5b1d'

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const create = (id: string, extra: Record<string, unknown> = {}): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/notes',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: '{"code":"0"}',
  ...res(201, { id, code: '0', ...extra }),
})
const read = (who: string | null, status: number, body: unknown, path = NOTE): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...res(status, body),
})
const DENIED = { error: 'denied' }
const write = (method: string, path: string, body: unknown, served: unknown): Raw => ({
  method,
  pathAndQuery: path,
  requestHeaders: { ...plane(null), 'content-type': 'application/json' },
  requestBody: JSON.stringify(body),
  ...res(200, served),
})
const ledgerOf = (raws: readonly Raw[]): RawFactExchangeInput[] =>
  raws.map((r, i) => ({ origin: ORIGIN, ...r, exchangeId: `ex-${i + 1}`, seq: i + 1 }))
const id = (n: number): string => `ex-${n}`

interface UpdateShape {
  readonly created?: Record<string, unknown>
  /** A request header every read and the probe carry (the anonymous plane must equal the owner's read plane). */
  readonly header?: Record<string, string>
  readonly anonRead?: Raw
  readonly probe?: Raw
  readonly readback?: string
}
/** ex-1 owner create, ex-2 anon read, ex-3 outsider read, ex-4 owner baseline, ex-5 anon write, ex-6 owner readback. */
function update(o: UpdateShape = {}): Request {
  const h = (r: Raw): Raw => ({ ...r, requestHeaders: { ...r.requestHeaders, ...o.header } })
  const raws = [
    create('n-1', o.created),
    h(o.anonRead ?? read(null, 401, DENIED)),
    h(read('outsider', 403, DENIED)),
    h(read('owner', 200, { id: 'n-1', code: '0' })),
    h(o.probe ?? write('PATCH', NOTE, { code: MINT }, { id: 'n-1', code: MINT })),
    h(read('owner', 200, { id: 'n-1', code: o.readback ?? MINT })),
  ]
  return {
    family: 'missing_authentication',
    ledger: ledgerOf(raws),
    premises: [],
    probe: id(5),
    control: { kind: 'anon_read_denied', anonRead: id(2), outsiderRead: id(3) },
    mutation: {
      kind: 'update',
      delta: {
        kind: 'typed_state_delta',
        create: id(1),
        entityPath: ENTITY,
        fieldPath: FIELD,
        hostMints: MINTS,
        rounds: [{ mintId: 'm-1', baseline: id(4), write: id(5), readback: id(6) }],
        otherWrites: [],
      },
    },
  }
}

interface DeleteShape {
  readonly ownerAfter?: Raw
  readonly twinAfter?: Raw
  readonly probe?: Raw
  /** How many leading owner twin reads stay (the view ballot needs 3: one before each entity exchange). */
  readonly twinViews?: number
  /** Reads the twin before the owner's `404` (a TTL counted from the create clean twin). */
  readonly twinReadFirst?: boolean
}
const TWIN_VIEW = read('owner', 200, { id: 'n-0', code: '0' }, TWIN)
/**
 * ex-1 twin create, ex-2 create, then each entity exchange (ex-4 anon read, ex-6 outsider read, ex-8 owner read)
 * follows one more owner twin read (ex-3/5/7, the view ballot), ex-9 delete, ex-10 owner `404`, ex-11 twin read.
 */
function remove(o: DeleteShape = {}): Request {
  const views = o.twinViews ?? 3
  const twin = (n: number): Raw =>
    n < views ? TWIN_VIEW : read('owner', 200, { id: 'n-1', code: '0' }, '/api/other')
  const after = [
    o.ownerAfter ?? read('owner', 404, { error: 'not found' }),
    o.twinAfter ?? TWIN_VIEW,
  ]
  const raws = [
    create('n-0'),
    create('n-1'),
    twin(0),
    read(null, 401, DENIED),
    twin(1),
    read('outsider', 403, DENIED),
    twin(2),
    read('owner', 200, { id: 'n-1', code: '0' }),
    o.probe ?? {
      method: 'DELETE',
      pathAndQuery: NOTE,
      requestHeaders: plane(null),
      ...res(200, { id: 'n-1', deleted: true }),
    },
    ...(o.twinReadFirst === true ? after.toReversed() : after),
  ]
  const [ownerAfter, twinAfter] = o.twinReadFirst === true ? [id(11), id(10)] : [id(10), id(11)]
  return {
    family: 'missing_authentication',
    ledger: ledgerOf(raws),
    premises: [],
    probe: id(9),
    control: { kind: 'anon_read_denied', anonRead: id(4), outsiderRead: id(6) },
    mutation: {
      kind: 'delete',
      create: id(2),
      entityPath: ENTITY,
      ownerBefore: id(8),
      ownerAfter,
      twinCreate: id(1),
      twinAfter,
      otherWrites: [],
    },
  }
}

function kisRoundTrip(req: CausalProofRequest, live: CausalProofFacadeResult): void {
  const snap = sanitizeKernelInputSnapshot(captureCausalProofSnapshot(req, live, { opId: 'op-1' }))
  const parsed = parseKernelInputSnapshot(JSON.stringify(snap))
  assert.ok(parsed, 'the persisted capsule passes its structural gate')
  assert.equal(parsed.causal?.family, 'missing_authentication')
  const replay = evaluateSnapshot(parsed)
  assert.ok(replay)
  const { confirmed, reasonCode, reason } = replay
  assert.deepEqual({ confirmed, reasonCode, reason }, causalKisVerdictOf(live))
}

const why = (r: CausalProofFacadeResult): string =>
  r.ok ? 'confirmed' : `${r.rejectCode}:${'reason' in r.unsat ? r.unsat.reason : r.unsat.code}`

describe('existing_entity_anon_mutation: confirming anonymous update / delete', () => {
  test('anonymous PATCH of a read-denied owner entity carrying no owner secret confirms and replays', () => {
    const req = update()
    const r = kernel.evaluateCausalProof(req)
    assert.equal(r.ok, true, why(r))
    assert.equal(r.family, 'missing_authentication')
    kisRoundTrip(req, r)
  })
  test('anonymous DELETE witnessed by an owner 404 beside a still-served twin confirms and replays', () => {
    const req = remove()
    const r = kernel.evaluateCausalProof(req)
    assert.equal(r.ok, true, why(r))
    kisRoundTrip(req, r)
  })
})

describe('existing_entity_anon_mutation: clean twins reject', () => {
  const rejects = (req: Request, reason: string): void => {
    const r = kernel.evaluateCausalProof(req)
    assert.equal(r.ok, false, 'a clean twin never confirms')
    assert.match(why(r), new RegExp(`${reason}$`))
    kisRoundTrip(req, r)
  }
  test('anonymous create / append (contact form, guest checkout) is never an existing-entity mutation', () => {
    const append = write('POST', NOTE, { code: MINT }, { id: 'n-1', code: MINT })
    rejects(update({ probe: append }), 'probe_method_not_entity_mutation')
  })
  test('anonymous update carrying an owner-minted invite token (accept-invite) rejects', () => {
    const accept = write('PATCH', NOTE, { code: MINT, token: INVITE }, { id: 'n-1', code: MINT })
    rejects(update({ created: { invite: INVITE }, probe: accept }), 'probe_body_not_host_minted')
    const query = write('PATCH', `${NOTE}?invite=${INVITE}`, { code: MINT }, { id: 'n-1' })
    rejects(update({ created: { invite: INVITE }, probe: query }), 'probe_target_not_entity_read')
    const plain = write('PATCH', NOTE, { code: MINT }, { id: 'n-1', code: MINT })
    const carried = { ...plain, requestHeaders: { ...plain.requestHeaders, 'x-invite': INVITE } }
    rejects(update({ created: { invite: INVITE }, probe: carried }), 'probe_header_plane_drift')
    const everywhere = { created: { invite: INVITE }, header: { 'x-invite': INVITE } }
    rejects(update(everywhere), 'owner_secret_carried')
  })
  test('a write-scoped key the ledger never served, in a non-transport header or query, is authentication', () => {
    // R3-05 review pin r305-c101-w15-missing-authn-write-scoped-key-carrier-fp: every read echoes the carrier.
    rejects(update({ header: { 'x-device-key': 'ik-5d0c71a9' } }), 'probe_carrier_not_transport')
    const keyed = `${NOTE}?edit_key=ek-5d0c71a9`
    const req = update()
    const ledger = req.ledger.map(r =>
      r.pathAndQuery === NOTE ? { ...r, pathAndQuery: keyed } : r,
    )
    rejects({ ...req, ledger }, 'probe_carrier_not_transport')
  })
  test('a write served on another origin than the denied owner read is no missing guard', () => {
    // R3-05 review: the denials guard the read origin only (an internal service plane is another origin).
    const elsewhere = (req: Request, probe: string): Request => ({
      ...req,
      ledger: req.ledger.map(r =>
        r.exchangeId === probe ? { ...r, origin: 'https://internal.example.test:9000' } : r,
      ),
    })
    rejects(elsewhere(update(), id(5)), 'probe_origin_not_entity_read')
    rejects(elsewhere(remove(), id(9)), 'probe_origin_not_entity_read')
  })
  test('an entity the anonymous caller may read is public by design', () => {
    rejects(update({ anonRead: read(null, 200, { id: 'n-1', code: '0' }) }), 'anon_read_not_denied')
  })
  test('an un-mutated owner readback witnesses nothing', () => {
    rejects(update({ readback: '0' }), 'effect_no_delta')
  })
  test('a delete whose twin also vanished, or whose entity is still served, rejects', () => {
    rejects(
      remove({ twinAfter: read('owner', 404, { error: 'gone' }, TWIN) }),
      'twin_after_unbound',
    )
    const still = read('owner', 200, { id: 'n-1', code: '0' })
    rejects(remove({ ownerAfter: still }), 'after_not_absent')
  })
  test('a delete the entity outlived only by its own expiry (queued no-op DELETE) rejects', () => {
    // R3-05 review pin r305-c101-w15-missing-authn-twin-delete-view-expiry-fp: the anonymous DELETE is a served
    // queued no-op (its worker enforces authz); the entity vanishes by a read-triggered expiry (read-once, view limit)
    // or a TTL from its create, and the twin was never exposed to the same reads, or was read before that expiry.
    const queued: Raw = {
      method: 'DELETE',
      pathAndQuery: NOTE,
      requestHeaders: plane(null),
      ...res(202, { status: 'queued' }),
    }
    for (const views of [0, 1, 2])
      rejects(remove({ probe: queued, twinViews: views }), 'twin_views_trail_entity')
    rejects(remove({ probe: queued, twinReadFirst: true }), 'twin_read_precedes_entity_read')
  })
})
