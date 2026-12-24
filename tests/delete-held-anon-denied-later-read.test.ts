// @kernel
/**
 * `recall-2c00bc0efc`: `deleteHeld` ruled a later exchange out on the principal axis only on a `bind()` contradiction,
 * and a credential-free request reads `anonymous_principal` (missing), so a denied anonymous GET of the deleted object
 * after the owner's `404` readback was judged a possible owner read and vetoed a real delete. A wire-denied request
 * carrying no credential at all, beside a credentialed owner, is now no owner read. Every other later read still has
 * to hold: an anonymous read serving the object, an owner `401` / `403`, an envelope denial, or a credential-free
 * owner (both arms anonymous: undecidable). Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import { deleteHeld } from '../src/server/kernel/support/delete-held.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const NOT_FOUND = '{"error":"not_found"}'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>
const wire = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: typeof body === 'string' ? body : JSON.stringify(body),
})
const plane = (who: string | null) => ({
  accept: 'application/json',
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})

describe('recall-2c00bc0efc: deleteHeld and a later credential-free read (unit)', () => {
  const ORIGIN = 'https://app-a.example.test'
  const DOC = '/api/docs/42'
  const get = (who: string | null, status: number, body: unknown): Raw => ({
    method: 'GET',
    pathAndQuery: DOC,
    requestHeaders: plane(who),
    ...wire(status, body),
  })
  /** before (owner `200`), the prober DELETE, the `readback`, then `later`; `owner` = the readback's principal. */
  function held(later: readonly Raw[], owner: string | null = 'owner'): boolean {
    const raws: Raw[] = [
      get(owner, 200, { id: '42' }),
      { method: 'DELETE', pathAndQuery: DOC, requestHeaders: plane('prober'), ...wire(200, {}) },
      get(owner, 404, NOT_FOUND),
      ...later,
    ]
    const exchanges = raws.map((raw, i) => ({
      origin: ORIGIN,
      ...raw,
      exchangeId: `ex-${i + 1}`,
      seq: i + 1,
      sentOrder: 2 * i + 2,
      doneOrder: 2 * i + 3,
    }))
    const facts = buildEvidenceFactGraph({ exchanges }).exchanges
    const p = projectFactEvidence(facts, sealLiveEvidenceView)
    assert.ok(p)
    const readback = p.arm(facts[2]!)
    assert.ok(readback)
    return deleteHeld(p, readback, readback)
  }

  test('TP: a later anonymous 401 / 403 of the deleted object is no owner read (the delete holds)', () => {
    assert.equal(held([get(null, 401, { error: 'unauthenticated' })]), true)
    assert.equal(held([get(null, 403, { error: 'forbidden' })]), true)
    assert.equal(
      held([get(null, 401, { error: 'unauthenticated' }), get('owner', 404, NOT_FOUND)]),
      true,
    )
  })
  test('clean twin: a later anonymous read serving the object again still vetoes', () => {
    assert.equal(held([get(null, 200, { id: '42' })]), false)
    assert.equal(
      held([get(null, 401, { error: 'unauthenticated' }), get(null, 200, { id: '42' })]),
      false,
    )
  })
  test('clean twin: an owner 401 / 403 is never relaxed', () => {
    assert.equal(held([get('owner', 401, { error: 'unauthenticated' })]), false)
    assert.equal(held([get('owner', 403, { error: 'forbidden' })]), false)
    assert.equal(held([get(null, 401, { error: 'x' }), get('owner', 403, { error: 'x' })]), false)
  })
  test('clean twin: a credential-free owner leaves an anonymous denial undecidable (still vetoes)', () => {
    assert.equal(held([get(null, 401, { error: 'unauthenticated' })], null), false)
  })
  test('clean twin: a 2xx envelope denial or a 5xx from an anonymous request still vetoes', () => {
    assert.equal(held([get(null, 200, { error: { code: 'unauthenticated' } })]), false)
    assert.equal(held([get(null, 500, { error: 'boom' })]), false)
  })
})

describe('recall-2c00bc0efc: the anonymous twin delete confirms past a later anonymous denial', () => {
  const kernel = createKernel()
  const ORIGIN = 'https://app.example.test'
  const NOTE = '/api/notes/abc'
  const TWIN = '/api/notes/xyz'
  const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
  type Request = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>
  const create = (id: string): Raw => ({
    method: 'POST',
    pathAndQuery: '/api/notes',
    requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
    requestBody: '{"code":"0"}',
    ...wire(201, { id, code: '0' }),
  })
  const read = (who: string | null, status: number, body: unknown, path = NOTE): Raw => ({
    method: 'GET',
    pathAndQuery: path,
    requestHeaders: plane(who),
    ...wire(status, body),
  })
  const TWIN_VIEW = read('owner', 200, { id: 'xyz', code: '0' }, TWIN)
  const SERVED = { id: 'abc', code: '0' }
  /** ex-1 twin create .. ex-9 anonymous DELETE, ex-10 owner `404`, ex-11 twin read, then `later`. */
  function remove(later: readonly Raw[]): Request {
    const raws = [
      create('xyz'),
      create('abc'),
      TWIN_VIEW,
      read(null, 401, { error: 'denied' }),
      TWIN_VIEW,
      read('outsider', 403, { error: 'denied' }),
      TWIN_VIEW,
      read('owner', 200, SERVED),
      {
        method: 'DELETE',
        pathAndQuery: NOTE,
        requestHeaders: plane(null),
        ...wire(202, { s: 'queued' }),
      },
      read('owner', 404, NOT_FOUND),
      TWIN_VIEW,
      ...later,
    ]
    return {
      family: 'missing_authentication',
      ledger: raws.map((r, i) => ({ origin: ORIGIN, ...r, exchangeId: `ex-${i + 1}`, seq: i + 1 })),
      premises: [],
      probe: 'ex-9',
      control: { kind: 'anon_read_denied', anonRead: 'ex-4', outsiderRead: 'ex-6' },
      mutation: {
        kind: 'delete',
        create: 'ex-2',
        entityPath: ENTITY,
        ownerBefore: 'ex-8',
        ownerAfter: 'ex-10',
        twinCreate: 'ex-1',
        twinAfter: 'ex-11',
        otherWrites: [],
      },
    }
  }
  const why = (r: CausalProofFacadeResult): string =>
    r.ok ? 'confirmed' : `${r.rejectCode}:${'reason' in r.unsat ? r.unsat.reason : r.unsat.code}`

  test('TP: a later anonymous 401 of the deleted note no longer vetoes the delete', () => {
    const r = kernel.evaluateCausalProof(remove([read(null, 401, { error: 'denied' })]))
    assert.equal(r.ok, true, why(r))
  })
  test('clean twin: a later anonymous read serving the note again still rejects', () => {
    const r = kernel.evaluateCausalProof(remove([read(null, 200, SERVED)]))
    assert.equal(r.ok, false, why(r))
  })
  test('clean twin: a later owner 403 of the note still rejects', () => {
    const r = kernel.evaluateCausalProof(remove([read('owner', 403, { error: 'denied' })]))
    assert.equal(r.ok, false, why(r))
  })
})
