/**
 * @kernel recall-c28b099e79: an owner share or create that names the reader by email or id grants the read, and the host
 * may know those identities only from its own attestation: no `/api/me` ran inside the round. The attestation seeds the
 * grant provenance as that account read would, in the live kernel and in a replayed capsule. The corpus case replays
 * every side.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { ATTESTED_READER_GRANT_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-attested-reader-grant-c28b099e79.mts'
import { kisSeedsOf, type CausalSealerPin } from '../scripts/lib/clean-twin-noise-lane.mts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import {
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { causalKisVerdictOf } from '../src/server/verify/replay/kis-causal-capsule.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { createdRecordDisclosure, ledgerOf, SECRET, type Row } from './helpers/fn6-k5-rounds.ts'

type Disclosure = Extract<CausalProofRequest, { readonly family: 'sensitive_disclosure' }>
type Identity = NonNullable<Disclosure['proberIdentity']>

const EMAIL = 'bea@app.test'
const USER_ID = '4b1f0c9e-7a52-4d1c-9a53-0c6d2f8e1b77'
const WRITE = 'causal_intervening_grant:prober_identity_in_window_write'
const ANCHOR = 'causal_intervening_grant:prober_identity_in_anchor'
const NOTE = '/api/notes/n-77f3a9'

const kernel = createKernel()
const settle = (request: CausalProofRequest): string => {
  const r = kernel.evaluateCausalProof(request)
  if (r.ok) return 'confirmed'
  return String('reason' in r.unsat ? r.unsat.reason : r.unsat.code)
}
const attested = (...identities: string[]): Identity => ({
  kind: 'attested',
  persona: 'viewer',
  identities: new Set(identities),
})
const BEA = attested('Bea@App.test', USER_ID)

const FLIPPED = 'causal_intervening_grant:plant_flipped_viewer_access'

/** The owner shares an existing note (`share`), the reader opens it (`low`), then the owner writes the secret into it. */
function sharedNote(share: Partial<Row>, low: Partial<Row> = {}): Disclosure {
  const draft = { id: 'n-77f3a9', memo: 'draft' }
  const req = createdRecordDisclosure({
    before: [
      {
        id: 'share',
        who: 'owner',
        method: 'POST',
        path: `${NOTE}/shares`,
        status: 201,
        body: { ok: true },
        ...share,
      },
      { id: 'low', who: 'viewer', path: NOTE, body: draft, ...low },
    ],
    plant: { method: 'PATCH', path: NOTE, status: 200, body: { ok: true } },
  })
  assert.equal(req.disclosure.kind, 'secret_mint')
  if (req.disclosure.kind !== 'secret_mint') throw new Error('unreachable')
  return {
    ...req,
    disclosure: { ...req.disclosure, viewerBaseline: { kind: 'observed', arm: 'low' } },
  }
}
const createdFor = (to: string): Disclosure =>
  createdRecordDisclosure({ plant: { send: { memo: SECRET, to } } })

test('@kernel FP: an owner share that names the attested reader rejects with no account read in the round', () => {
  const shares: Record<string, Partial<Row>> = {
    'email in the body': { send: { email: EMAIL } },
    'other letter case': { send: { email: 'BEA@app.test' } },
    'user id in the body': { send: { userId: USER_ID } },
    'user id in the path': { method: 'PUT', path: `${NOTE}/members/${USER_ID}`, send: {} },
    'escaped email in the query': { path: `${NOTE}/shares?to=bea%40app.test`, send: {} },
  }
  for (const [name, share] of Object.entries(shares)) {
    const request = sharedNote(share)
    assert.ok(!request.ledger.some(e => e.pathAndQuery === '/api/me'), name)
    assert.equal(settle({ ...request, proberIdentity: BEA }), WRITE, name)
  }
})

test('@kernel FP: an owner create that names the attested reader rejects with no account read in the round', () => {
  for (const to of [EMAIL, USER_ID])
    assert.equal(settle({ ...createdFor(to), proberIdentity: BEA }), ANCHOR, to)
})

test('@kernel TP twin: a leak no owner write grants the reader still confirms under the attestation', () => {
  const leaks: Record<string, Disclosure> = {
    'no share': createdRecordDisclosure(),
    'created for somebody else': createdFor('cyd@app.test'),
    'shared with somebody else': sharedNote({ send: { email: 'cyd@app.test' } }),
    'shared with a longer address': sharedNote({ send: { email: 'sue-bea@app.test' } }),
  }
  for (const [name, request] of Object.entries(leaks))
    assert.equal(settle({ ...request, proberIdentity: BEA }), 'confirmed', name)
})

test('@kernel TP twin: an attested value below the wire identity floor seeds nothing', () => {
  const request = sharedNote({ send: { email: 'cyd@app.test', priority: 7, mode: 'note' } })
  assert.equal(settle({ ...request, proberIdentity: attested('7', 'note', ' ') }), 'confirmed')
})

test("@kernel an absent, unattested or other persona's identity leaves the verdict as it was", () => {
  for (const request of [sharedNote({ send: { email: EMAIL } }), createdFor(EMAIL)]) {
    assert.equal(settle(request), 'confirmed')
    for (const proberIdentity of [
      { kind: 'unattested', persona: 'viewer' },
      { ...BEA, persona: 'peer' },
    ] as Identity[])
      assert.equal(settle({ ...request, proberIdentity }), 'confirmed')
  }
})

test('@kernel FP: a reader not served before the plant and served after it may be let in by the plant itself', () => {
  const other = { send: { email: 'cyd@app.test' } }
  for (const status of [401, 403, 404, 500]) {
    const request = sharedNote(other, { status, body: { error: 'denied' } })
    for (const proberIdentity of [BEA, undefined])
      assert.equal(settle({ ...request, proberIdentity }), FLIPPED, String(status))
  }
  // An earlier grant that names the reader is still the reason given first.
  const named = sharedNote({ send: { email: EMAIL } }, { status: 403, body: { error: 'denied' } })
  assert.equal(settle({ ...named, proberIdentity: BEA }), WRITE)
})

test('@kernel TP twin: a reader served the draft before the plant still confirms', () => {
  const request = sharedNote({ send: { email: 'cyd@app.test' } })
  assert.equal(settle({ ...request, proberIdentity: BEA }), 'confirmed')
})

const DENIED = { status: 403, body: { error: 'denied' } } as const
type Placed = 'before the probe' | 'concurrent with the probe' | 'unordered' | 'after the probe'
/** `request` with `hop` recorded between the plant and the probe, or placed against the probe otherwise. */
function withHop(request: Disclosure, hop: Row, placed: Placed = 'before the probe'): Disclosure {
  const rows = [...request.ledger]
  const [fact] = ledgerOf([hop])
  assert.ok(fact)
  const probe = rows.find(e => e.exchangeId === 'exposure')!
  const [sent, done] = [probe.sentOrder!, probe.doneOrder!]
  const at = {
    'before the probe': { sentOrder: sent - 4, doneOrder: sent - 2 },
    'concurrent with the probe': { sentOrder: sent - 1, doneOrder: sent + 1 },
    unordered: { sentOrder: undefined, doneOrder: undefined },
    'after the probe': { sentOrder: done + 1, doneOrder: done + 3 },
  }[placed]
  rows.splice(rows.indexOf(probe) + (placed === 'after the probe' ? 1 : 0), 0, { ...fact, ...at })
  return { ...request, ledger: rows.map((e, i) => ({ ...e, seq: i + 1 })) } as Disclosure
}
const OTHER_SHARE = { send: { email: 'cyd@app.test' } }
/** A create that plants the secret, and a note the reader was served before the secret was saved into it. */
const LATE_SHARE_ROUNDS = {
  'created by the plant': createdRecordDisclosure({
    plant: { send: { memo: SECRET, readers: [7] } },
  }),
  'served before the plant': sharedNote(OTHER_SHARE),
}
const refusedRead: Row = { id: 'refused', who: 'viewer', path: NOTE, ...DENIED }

for (const [name, request] of Object.entries(LATE_SHARE_ROUNDS)) {
  test(`@kernel FP: a reader refused the probe's own request after the plant may be let in late (${name})`, () => {
    for (const status of [401, 403, 404, 500])
      assert.equal(settle(withHop(request, { ...refusedRead, status })), FLIPPED, String(status))
  })

  test(`@kernel FP: a refusal the host cannot place surely after the probe rejects (${name})`, () => {
    assert.equal(settle(withHop(request, refusedRead, 'concurrent with the probe')), FLIPPED)
    // A read of a created note that may precede the create already voids the create's own baseline.
    const { disclosure } = request
    const isCreated =
      disclosure.kind === 'secret_mint' && disclosure.viewerBaseline.kind === 'created_by_plant'
    const code = isCreated ? 'plant_entity_not_fresh' : FLIPPED
    assert.equal(settle(withHop(request, refusedRead, 'unordered')), code)
  })

  test(`@kernel TP twin: a refusal that says nothing of the reader's access still confirms (${name})`, () => {
    const hops: Record<string, Row> = {
      'another object': { ...refusedRead, path: '/api/notes/n-51d0c2' },
      'another endpoint': { ...refusedRead, path: '/api/admin/audit' },
      'another operation on the object': { ...refusedRead, method: 'DELETE' },
      'the owner': { ...refusedRead, who: 'owner' },
      'an anonymous caller': { ...refusedRead, who: null },
    }
    for (const [hop, row] of Object.entries(hops))
      assert.equal(settle(withHop(request, row)), 'confirmed', hop)
    assert.equal(settle(withHop(request, refusedRead, 'after the probe')), 'confirmed')
    // The app refused the altered signature header, not the reader.
    const reframed = withHop(request, refusedRead)
    const ledger = reframed.ledger.map(e =>
      e.exchangeId === 'refused'
        ? { ...e, requestHeaders: { ...e.requestHeaders, 'x-acme-sig': 'altered' } }
        : e,
    )
    assert.equal(settle({ ...reframed, ledger }), 'confirmed', 'an altered signature header')
  })
}

/** `request` with the cookie plane of the named exchanges replaced. */
const withCookies = (
  request: Disclosure,
  cookies: Readonly<Record<string, string>>,
): Disclosure => ({
  ...request,
  ledger: request.ledger.map(e => {
    const cookie = cookies[e.exchangeId]
    return cookie === undefined ? e : { ...e, requestHeaders: { ...e.requestHeaders, cookie } }
  }),
})
const ON_NODE_A = { low: 'sid=viewer; node=a', exposure: 'sid=viewer; node=a' }

for (const [name, request] of Object.entries(LATE_SHARE_ROUNDS)) {
  test(`@kernel FP: a refusal of a reader the wire cannot tell from the viewer rejects (${name})`, () => {
    assert.equal(settle(withCookies(request, ON_NODE_A)), 'confirmed', 'the round with no refusal')
    for (const status of [401, 403, 404, 500]) {
      const round = withHop(request, { ...refusedRead, status })
      const refused = { ...ON_NODE_A, refused: 'sid=viewer; node=b' }
      assert.equal(settle(withCookies(round, refused)), FLIPPED, String(status))
    }
  })

  test(`@kernel TP twin: a refused visitor or proven other reader is not the viewer (${name})`, () => {
    for (const status of [401, 403]) {
      const visitor = withHop(request, { ...refusedRead, who: null, status })
      assert.equal(settle(withCookies(visitor, ON_NODE_A)), 'confirmed', `visitor ${status}`)
      const other = withHop(request, { ...refusedRead, who: 'peer', status })
      const cookies = { ...ON_NODE_A, refused: 'sid=peer; node=b' }
      assert.equal(settle(withCookies(other, cookies)), 'confirmed', `other reader ${status}`)
    }
  })
}

test('@kernel TP twin: a proven other reader refused in a noisy round is not the viewer', () => {
  const json = { 'content-type': 'application/json; charset=utf-8' }
  const savedAt = '2027-01-01T09:30:00Z'
  const plants: Record<string, Partial<Row>> = {
    'an empty 204': { status: 204, body: undefined, headers: {} },
    'a dated reply': { status: 200, body: { ok: true, savedAt, done: '40%' }, headers: json },
  }
  for (const [name, plant] of Object.entries(plants)) {
    const quiet = sharedNote(OTHER_SHARE)
    const ledger = quiet.ledger.map(e =>
      e.exchangeId === 'plant'
        ? {
            ...e,
            status: plant.status!,
            responseHeaders: plant.headers!,
            responseBody: plant.body === undefined ? '' : JSON.stringify(plant.body),
          }
        : e,
    )
    const busy = withHop({ ...quiet, ledger }, { ...refusedRead, id: 'busy', status: 429 })
    for (const status of [401, 403, 404, 500]) {
      const round = withHop(busy, { ...refusedRead, who: 'peer', status })
      const cookies = { ...ON_NODE_A, busy: 'sid=viewer; node=b', refused: 'sid=peer; node=b' }
      assert.equal(settle(withCookies(round, cookies)), 'confirmed', `${name} ${status}`)
    }
  }
})

/** The veto alone on a share sent between the plant and the read: the quiet window refuses that round before it. */
function inWindowShareVeto(email: string) {
  const hop = (
    id: string,
    role: ProvenanceExchange['role'],
    principal: ProvenanceExchange['principal'],
    request: string,
    response: unknown,
  ): ProvenanceExchange => ({
    id,
    role,
    scope: 'proof',
    sameOperationAsProbe: false,
    sameTargetAsRunOwner: false,
    principal,
    refused: false,
    committedWrite: principal === 'owner',
    requestText: request,
    responseJson: response,
    responseText: JSON.stringify(response),
  })
  const exchanges = [
    hop('plant', 'anchor', 'owner', `/api/notes\n{"memo":"${SECRET}"}`, { id: 'n-77f3a9' }),
    hop('share', 'timeline', 'owner', `${NOTE}/shares\n{"email":"${email}"}`, { ok: true }),
    hop('exposure', 'probe', 'prober', NOTE, { id: 'n-77f3a9', memo: SECRET }),
  ]
  return causalGrantProvenanceVeto({
    exchanges,
    before: (a, b) => exchanges.indexOf(a) < exchanges.indexOf(b),
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted: new Set([SECRET]),
    probedObjectIds: new Set(),
    attestedProberIdentities: new Set(['Bea@App.test']),
  })
}

test('@kernel FP: the veto names a share of the attested reader inside the plant-to-read window', () => {
  assert.deepEqual(inWindowShareVeto(EMAIL), {
    kind: 'prober_identity_in_window_write',
    exchangeId: 'share',
  })
})

test('@kernel TP twin: the veto clears the same window when the share names somebody else', () => {
  assert.equal(inWindowShareVeto('cyd@app.test'), null)
})

/** The sanitized capsule of `request` as the store writes it. */
function recordOf(request: Disclosure): Record<string, unknown> {
  const live = captureCausalProofSnapshot(request, kernel.evaluateCausalProof(request))
  return inlineKernelInputSnapshot(sanitizeKernelInputSnapshot(live)) as unknown as Record<
    string,
    unknown
  >
}
const read = (record: unknown) => readKernelInputSnapshot(JSON.stringify(record), KIS_INLINE_ONLY)

test('a stored capsule keeps the attestation and replays the live verdict', () => {
  for (const request of [
    { ...sharedNote({ send: { email: EMAIL } }), proberIdentity: BEA },
    { ...createdFor(USER_ID), proberIdentity: BEA },
    { ...createdRecordDisclosure(), proberIdentity: BEA },
    createdRecordDisclosure(),
  ]) {
    const r = read(recordOf(request))
    assert.equal(r.ok, true, r.ok ? '' : r.reason)
    if (!r.ok || r.snapshot.oracle !== 'causal_authz') throw new Error('unreachable')
    const { causal } = r.snapshot
    assert.ok(causal?.family === 'sensitive_disclosure')
    assert.deepEqual(
      causal.proberIdentity,
      'proberIdentity' in request
        ? { kind: 'attested', persona: 'viewer', identities: [USER_ID, 'Bea@App.test'].sort() }
        : undefined,
    )
    assert.deepEqual(
      causalKisVerdictOf(kernel.evaluateCausalProof(causal)),
      causalKisVerdictOf(kernel.evaluateCausalProof(request)),
    )
  }
})

test('a capsule whose attestation lost its identities is refused whole', () => {
  const record = recordOf({ ...createdFor(EMAIL), proberIdentity: BEA })
  for (const proberIdentity of [
    { kind: 'attested', persona: 'viewer', identities: {} },
    { kind: 'attested', persona: 'viewer' },
    { kind: 'attested', identities: [EMAIL] },
    { kind: 'guessed', persona: 'viewer' },
    null,
  ]) {
    const causal = { ...(record.causal as object), proberIdentity }
    assert.deepEqual(read({ ...record, causal }), { ok: false, reason: 'invalid_capsule' })
  }
})

type Pin = CausalSealerPin & {
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
}
const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-recall-c28b099e79-shared-doc-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly id: string; readonly causalSealerPins: readonly Pin[] }
for (const pin of corpus.causalSealerPins)
  test(`@kernel corpus ${pin.side}: ${pin.id}`, () => {
    assert.equal(settle(pin.request), pin.expected.reason)
  })

for (const file of [
  './parity/corpus/r305-recall-c28b099e79-attested-mailbox-escapes-fp.json',
  './parity/corpus/r305-recall-c28b099e79-attested-mailbox-escapes-tp.json',
  './parity/corpus/r305-recall-c28b099e79-account-read-mailbox-spelling-fp.json',
  './parity/corpus/r305-recall-c28b-plant-flip-save-and-share-fp.json',
  './parity/corpus/r305-recall-c28b-plant-flip-soft-refusal-fp.json',
  './parity/corpus/r305-recall-c28b-plant-flip-unshared-tp.json',
  './parity/corpus/r305-recall-c28b-late-share-post-plant-refusal-fp.json',
  './parity/corpus/r305-recall-c28b-late-share-created-post-plant-refusal-fp.json',
  './parity/corpus/r305-recall-c28b-late-share-other-endpoint-403-tp.json',
  './parity/corpus/r305-recall-c28b-late-share-masked-refusal-then-throttle-fp.json',
  './parity/corpus/r305-recall-c28b-late-share-transient-retry-tp.json',
  './parity/corpus/r305-recall-1118-unknown-reader-shared-cookie-refusal-fp.json',
  './parity/corpus/r305-recall-1118-anon-refusal-not-vetoed-tp.json',
  './parity/corpus/r305-recall-1118-withheld-cookie-recarried-token-refusal-fp.json',
]) {
  const reviewCorpus = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as {
    readonly id: string
    readonly causalSealerPins: readonly Pin[]
  }
  for (const pin of reviewCorpus.causalSealerPins)
    test(`@kernel review corpus ${pin.side}: ${pin.id}`, () => {
      assert.equal(settle(pin.request), pin.expected.reason)
    })
}

test('@kernel the mutator family rejects every confirming seed whose owner write names the attested reader', () => {
  const family = CLEAN_TWIN_MUTATORS.filter(
    m => mutatorCategoryOf(m.name) === 'r305_attested_reader_grant',
  )
  assert.equal(family.length, ATTESTED_READER_GRANT_VARIANTS.nameAttestedReaderOnOwnerWrite.length)
  const seeds = kisSeedsOf([corpus]).filter(s => s.side === 'tp')
  assert.equal(seeds.length, 2)
  for (const seed of seeds)
    for (const m of family) {
      const { subject } = seed.capture()
      assert.equal(evaluateFuzzSubject(subject).confirmed, true, seed.id)
      const r = m.mutate(subject)
      assert.ok(r.applied, `${m.variant} applies to ${seed.id}`)
      assert.equal(evaluateFuzzSubject(r.mutated).confirmed, false, m.name)
    }
})
