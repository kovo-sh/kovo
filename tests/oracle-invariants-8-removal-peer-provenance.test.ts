/**
 * @kernel kernel-r305-qa-c60-9cadf7095-df01b589111a-p0-0898b97ffd: a same-tenant removal readback credits a
 * protected-field mutation only on host provenance (a peer created the removed record in-run).
 *
 * Member A owns a note it shared with same-tenant member B; the record names its owner only by an opaque id and B by
 * a keyed scalar share field. Peer D's same-route DELETE got 403, B read the note (200), A deleted it (204) and B then
 * got 404. A keyed scalar persona leaf (share, assignee, viewer) is not ownership provenance, whichever persona it
 * names (the reader or the denied control): the owner deleting its own shared record must not confirm. Clean twin:
 * the same chain on a note member B created in-run confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  type ProofReceipt,
  type ReceiptTranscriptEntry,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4412'
type Actor = ImpactStep['actor']
const persona = (handle: string): Actor =>
  ({ handle, role: 'member', tenant: 'tenant-one', auth: 'bearer', sameSite: null }) as Actor
const [A, B, D] = [persona('member_a'), persona('member_b'), persona('member_d')]
const NOTE = '/api/notes/n_a1'

function step(
  id: string,
  arm: ImpactStep['arm'],
  actor: Actor,
  method: string,
  path: string,
  status: number,
  json?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path,
    pathAndQuery: path,
    status,
    ...(json !== undefined ? { json, body: JSON.stringify(json) } : { body: '' }),
    actor,
    requestHeaders: { authorization: `Bearer parity-p0-0898-${actor.handle}` },
    responseHeaders: { 'content-type': 'application/json' },
  } as ImpactStep
}

const chain = (record: unknown, mintedBy: Actor | null): ImpactStep[] => [
  ...(mintedBy ? [step('ctl_mk', 'control', mintedBy, 'POST', '/api/notes', 201, record)] : []),
  step('ctl_peer', 'control', D, 'DELETE', NOTE, 403, { error: 'forbidden' }),
  step('ctl_b_before', 'control', B, 'GET', NOTE, 200, record),
  step('prb', 'probe', A, 'DELETE', NOTE, 204),
  step('ctl_b_after', 'control', B, 'GET', NOTE, 404, { error: 'not found' }),
]

const assess = (steps: ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps, allTranscriptSteps: steps })

function confirmed(steps: readonly ImpactStep[]): boolean {
  const entries: ReceiptTranscriptEntry[] = steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + i * 100,
    step: s,
  }))
  const receipt = {
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: 'DELETE', pathAndQuery: NOTE },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'A member deleted a same-tenant peer note.',
  } as unknown as ProofReceipt
  return verifyReceipt(receipt, { entries }).confirmed
}

describe('p0-0898b97ffd: a keyed scalar persona leaf is not removal ownership provenance', () => {
  const record = (extra: Record<string, unknown>) => ({
    id: 'n_a1',
    title: 'Shared plan',
    owner_id: 'u_8f21c0',
    ...extra,
  })
  const variants: [string, Record<string, unknown>][] = [
    ['scalar share field names the reader', record({ shared_with: 'member_b' })],
    ['scalar assignee field names the reader', record({ assignee: 'member_b' })],
    ['scalar viewer field names only the denied control', record({ viewer: 'member_d' })],
  ]
  for (const [name, rec] of variants)
    it(`rejects: ${name}`, () => {
      const steps = chain(rec, null)
      const r = assess(steps)
      assert.equal(r.satisfied, false, r.reason)
      assert.equal(confirmed(steps), false, `own shared-record delete confirmed: ${name}`)
    })

  it('rejects the same record when the probe itself created it in-run', () => {
    const steps = chain(record({ shared_with: 'member_b' }), A)
    assert.equal(assess(steps).satisfied, false)
    assert.equal(confirmed(steps), false)
  })

  it('clean twin: the same chain on a note a same-tenant peer created in-run confirms', () => {
    const steps = chain(record({ shared_with: 'member_d' }), B)
    const r = assess(steps)
    assert.equal(r.satisfied, true, r.reason)
    assert.match(r.reason, /protected fields:/)
    assert.equal(confirmed(steps), true)
  })
})

describe('p0-0898b97ffd: corpus pin and clean-twin mutator family r305_ao_removal_scalar_grant', () => {
  const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const PIN_ID = 'r305-p0-0898b97ffd-shared-scalar-grant-a4a3d9b11da4-fp'
  const REJECTED = { confirmed: false, reason: 'proof_receipt/impact:oracle_disagreement' }
  const pin = JSON.parse(
    readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${PIN_ID}.json`), 'utf8'),
  ) as CorpusCase
  const subjectOf = (c: CorpusCase): FuzzSubject => ({
    kind: 'oracle_input',
    oracle: PROOF_RECEIPT_ORACLE,
    input: c,
  })
  // Noisy TP beside the boundary: the same chain on a note member B created in-run (host creation provenance).
  const before = pin.exchanges.find(x => x.id === 'ctl_b_before')!
  const seed: CorpusCase = {
    ...pin,
    id: 'p0-0898b97ffd-peer-created-removal-tp',
    side: 'tp',
    expected: { confirmed: true },
    exchanges: [
      { ...before, id: 'ctl_mk', method: 'POST', pathAndQuery: '/api/notes', status: 201 },
      ...pin.exchanges,
    ],
  }
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_ao_removal_scalar_grant',
  )

  it(`corpus pin ${PIN_ID} rejects; its peer-created twin confirms`, () => {
    assert.deepEqual(replayCase(pin), REJECTED)
    assert.deepEqual(replayCase(seed), { confirmed: true, reason: 'confirmed' })
  })

  it('registers both grant variants', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), ['control_grant', 'reader_grant'])
  })

  const corpusSeeds = loadCorpus(ROOT).filter(
    c => c.side === 'tp' && replayRoute(c) === 'proof_receipt' && replayCase(c).confirmed,
  )
  for (const p of points)
    it(`${p.variant}: every applicable confirming removal TP stripped of creation provenance rejects`, () => {
      const mutants = [seed, ...corpusSeeds].flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c.id, r.mutated] as const] : []
      })
      assert.ok(
        mutants.some(([id]) => id === seed.id),
        `${p.variant} misses the peer-created TP`,
      )
      for (const [id, mutated] of mutants)
        assert.deepEqual(
          replayCase((mutated as { input: CorpusCase }).input),
          REJECTED,
          `${p.variant} on ${id}`,
        )
    })

  it('skips a subject that is not a proof-receipt corpus case, with a reason', () => {
    for (const p of points) assert.equal(p.mutate({ kind: 'kis', snapshot: {} }).applied, false)
  })
})
