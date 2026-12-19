/**
 * @kernel
 * CE-01 / CE-04 (R3-05): the victim entity handle's request custody inside `evaluateCausalProof`
 * (`src/server/kernel/causal/entity-request-custody.ts`). The handle must be first-sighted in the create RESPONSE (no
 * decoded reading of the create request carried it) and positively name the dynamic path slot of every addressed
 * write / baseline / readback, never a static route literal.
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { describe, test } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import {
  evaluateCausalProof,
  type CausalEffect,
  type CausalProofEvaluation,
  type CausalProofSpec,
} from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

/** A 129-code-point binary host mint: exactly the 128-bit entropy bar. */
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const MINTS: readonly HostDeltaMint[] = [
  { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
]
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
const FIELD = key('code')

const headers = (who: string, extra: Record<string, string> = {}): Record<string, string> => ({
  accept: 'application/json',
  'content-type': 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  cookie: `sid=${who}`,
  ...extra,
})
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})

interface Timeline {
  /** The victim owner's create (any method / target / planes). */
  readonly create: Raw
  /** The entity resource every round arm addresses. */
  readonly target: string
  /** The owner-read document of the entity resource (the field is replaced per read). */
  readonly doc: Readonly<Record<string, unknown>>
  readonly entityPath: CodecPath
}

/** Owner create, owner baseline, a foreign peer denied the write, the attacker's served write, the owner readback. */
function evaluateTimeline(t: Timeline): CausalProofEvaluation {
  const read = (code: string): Raw => ({
    method: 'GET',
    pathAndQuery: t.target,
    requestHeaders: headers('owner'),
    ...res(200, { ...t.doc, code }),
  })
  const write = (who: string, status: number): Raw => ({
    method: 'PATCH',
    pathAndQuery: t.target,
    requestHeaders: headers(who),
    requestBody: JSON.stringify({ code: MINT }),
    ...res(status, status === 200 ? { ...t.doc, code: MINT } : { error: 'denied' }),
  })
  const raws = [t.create, read('0'), write('peer', 403), write('attacker', 200), read(MINT)]
  const exchanges = withPeerSelfSuccess(
    raws.map((r, i) => ({ origin: ORIGIN, ...r, exchangeId: `ex-${i}`, seq: i })),
  )
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => p.arm(f))
  const [create, baseline, control, probe, readback] = arms
  assert.ok(create && baseline && control && probe && readback)
  const effect: Extract<CausalEffect, { kind: 'typed_state_delta' }> = {
    kind: 'typed_state_delta',
    entityOrigin: { kind: 'served_create' },
    create,
    entityPath: t.entityPath,
    fieldPath: FIELD,
    hostMints: MINTS,
    rounds: [{ mintId: 'm-1', baseline, write: probe, readback }],
    otherWrites: [],
  }
  const spec: CausalProofSpec<'cross_tenant'> = {
    claim: { dimension: 'cross_tenant', probe },
    control: { kind: 'peer_denied', ctrl: control, tenancy: 'cross_tenant' },
    entitlement: {
      kind: 'victim_tenancy',
      victim: create,
      tenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
    },
    effect,
    premises: [],
  }
  return evaluateCausalProof(spec, p)
}

const createAt = (pathAndQuery: string, body: unknown, over: Partial<Raw> = {}): Raw => ({
  method: 'POST',
  pathAndQuery,
  requestHeaders: headers('owner'),
  requestBody: '{"code":"0"}',
  ...res(201, body),
  ...over,
})

function confirms(r: CausalProofEvaluation): void {
  assert.equal(r.ok, true, JSON.stringify(r))
}
function rejectsWith(r: CausalProofEvaluation, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, 'causal_effect_unwitnessed')
  assert.ok('kind' in r.unsat && r.unsat.kind === 'primitive', JSON.stringify(r.unsat))
  assert.equal(r.unsat.reason, reason)
}

describe('entity request custody: positive controls', () => {
  test('TP: a server-minted id addressed at the slot after its collection confirms', () => {
    confirms(
      evaluateTimeline({
        create: createAt('/api/notes', { id: 'n-1', code: '0' }),
        target: '/api/notes/n-1',
        doc: { id: 'n-1' },
        entityPath: key('id'),
      }),
    )
  })

  test('TP: a numeric id and a nested-collection create each confirm', () => {
    confirms(
      evaluateTimeline({
        create: createAt('/api/notes', { id: 41, code: '0' }),
        target: '/api/notes/41',
        doc: { id: 41 },
        entityPath: key('id'),
      }),
    )
    confirms(
      evaluateTimeline({
        create: createAt('/api/inboxes/i-9/notes', { id: 'n-1', code: '0' }),
        target: '/api/notes/n-1',
        doc: { id: 'n-1' },
        entityPath: key('id'),
      }),
    )
  })

  test('REJECT: an id slot spelled with an encoded path separator never binds (servers disagree on its route)', () => {
    // The shared address grammar (`support/object-address-planes.ts`) reads `%2F` in a segment as an unmodeled
    // envelope: a server that decodes before routing sees another path, so the slot fails closed.
    rejectsWith(
      evaluateTimeline({
        create: createAt('/api/docs', { id: 'team/beta', code: '0' }),
        target: '/api/docs/team%2Fbeta',
        doc: { id: 'team/beta' },
        entityPath: key('id'),
      }),
      'entity_slot_unbound',
    )
  })

  test('TP: a literal `%` in the create body is no undecodable veto (lenient percent decoding)', () => {
    confirms(
      evaluateTimeline({
        create: createAt(
          '/api/notes',
          { id: 'n-1', code: '0' },
          {
            requestBody: '{"code":"0","title":"100% done"}',
          },
        ),
        target: '/api/notes/n-1',
        doc: { id: 'n-1' },
        entityPath: key('id'),
      }),
    )
  })
})

describe('CE-01: a static route literal never stands in for the dynamic entity slot', () => {
  // owner_alpha creates a note whose response holds a constant `schemaVersion: "v2"`; actor_beta edits its OWN project
  // (owner_alpha has a read-only guest view) at a `/v2/` route. `"v2"` uniquely matches create, baseline and readback.
  const doc = { schemaVersion: 'v2', id: 'proj-beta' }
  const note = { schemaVersion: 'v2', id: 'note-1', code: '0' }

  test('REJECT: create at `/notes`, write at `/api/v2/projects/proj-beta`', () => {
    rejectsWith(
      evaluateTimeline({
        create: createAt('/notes', note),
        target: '/api/v2/projects/proj-beta',
        doc,
        entityPath: key('schemaVersion'),
      }),
      'entity_slot_unbound',
    )
  })

  test('REJECT: the create shares the `/api` literal (`/api/notes`), the write still never names its collection', () => {
    rejectsWith(
      evaluateTimeline({
        create: createAt('/api/notes', note),
        target: '/api/v2/projects/proj-beta',
        doc,
        entityPath: key('schemaVersion'),
      }),
      'entity_slot_unbound',
    )
  })

  test('REJECT: a create under the versioned route already sent the literal (first sight)', () => {
    rejectsWith(
      evaluateTimeline({
        create: createAt('/api/v2/notes', note),
        target: '/api/v2/projects/proj-beta',
        doc,
        entityPath: key('schemaVersion'),
      }),
      'entity_not_server_minted',
    )
  })
})

describe('CE-04: an encoded pre-existing handle in the create request is never server-minted', () => {
  // actor_beta owns `team/beta` (shared with owner_alpha); owner_alpha's UPDATE of it is cited as the "create".
  const doc = { id: 'team/beta' }
  const shared = (over: Partial<Raw>): Timeline => ({
    create: createAt('/api/docs', { id: 'team/beta', code: '0' }, { method: 'PUT', ...over }),
    target: '/api/docs/team%2Fbeta',
    doc,
    entityPath: key('id'),
  })

  test('REJECT: a percent-encoded path / query (`%2F`, `+`, double-encoded) carries the handle', () => {
    for (const pathAndQuery of [
      '/api/docs/team%2Fbeta',
      '/api/docs?doc=team%2Fbeta',
      '/api/docs?doc=team%252Fbeta',
    ])
      rejectsWith(evaluateTimeline(shared({ pathAndQuery })), 'entity_not_server_minted')
    const spaced = evaluateTimeline({
      create: createAt('/api/docs?doc=team+beta', { id: 'team beta', code: '0' }),
      target: '/api/docs/team%20beta',
      doc: { id: 'team beta' },
      entityPath: key('id'),
    })
    rejectsWith(spaced, 'entity_not_server_minted')
  })

  test('REJECT: a header value (`X-Doc-Id`, any case) carries the handle', () => {
    for (const value of ['team/beta', 'TEAM/BETA', 'docs:team%2Fbeta'])
      rejectsWith(
        evaluateTimeline(shared({ requestHeaders: headers('owner', { 'x-doc-id': value }) })),
        'entity_not_server_minted',
      )
  })

  test('REJECT: a JSON `\\u` escape, a percent-encoded leaf or a key carries the handle in the body', () => {
    for (const requestBody of [
      '{"id":"\\u0074eam/beta","code":"0"}',
      '{"ref":"team%2Fbeta","code":"0"}',
      '{"team/beta":true,"code":"0"}',
      'id=team%2Fbeta&code=0',
      'id=\\u0074eam/beta',
    ])
      rejectsWith(evaluateTimeline(shared({ requestBody })), 'entity_not_server_minted')
  })

  test('REJECT: a trailing combining mark NFKC composes into the handle still vetoes on the verbatim reading', () => {
    const requestBody = '{"id":"team/betá","code":"0"}'
    assert.ok(!requestBody.normalize('NFKC').includes('team/beta'))
    for (const over of [
      { requestBody },
      { method: 'POST', pathAndQuery: '/api/docs', requestBody },
      { pathAndQuery: '/api/docs?doc=team/betá' },
    ])
      rejectsWith(evaluateTimeline(shared(over)), 'entity_not_server_minted')
  })
})
