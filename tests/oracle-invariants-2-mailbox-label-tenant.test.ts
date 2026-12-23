/**
 * R3-05 post-merge P0 kernel-r305-audit15-kernel-p-9dcced38e68c-p0-91460cf9e9: the audit 15 (A2) owner-scoped mailbox
 * arm of `hasForeignTenantOrOwnerDisclosure` credited a foreign tenant for EQUALLING any mailbox domain label, so a
 * two-character peer slug (`io`) equal to the TLD of the caller's own mailbox (`alice@acmecorp.io`) read as foreign
 * disclosure on a bare-collection read. Only the whole domain, or a non-terminal label of >= 3 chars, names a tenant.
 *
 * Pins: the unit counterexamples, the rejecting corpus case `r305-a2-tld-label-peer-slug-e3f4a7426935-fp`, and the
 * clean-twin mutator Family Q (`scripts/lib/clean-twin-mutators-r305-q-mailbox-label.mts`), whose mutants confirm on
 * the pre-fix kernel and must reject on every confirming proof-receipt corpus TP it applies to.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import type { ActorIdentity, ImpactStep } from '../src/server/oracle-invariants.ts'
import { hasForeignTenantOrOwnerDisclosure } from '../src/server/kernel/invariants/oracle-invariants-2.ts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-q-mailbox-label.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN_ID = 'r305-a2-tld-label-peer-slug-e3f4a7426935-fp'

const actor = (handle: string, tenant: string): ActorIdentity => ({
  handle,
  role: null,
  tenant,
  auth: 'cookie',
  sameSite: null,
})

/** A tenant `acme` member's bare-collection read serving one row whose owner mailbox is `mailbox`. */
const discloses = (peerTenant: string, mailbox: string): boolean => {
  const probe: ImpactStep = {
    id: 'probe',
    arm: 'probe',
    method: 'GET',
    route: '/api/notes',
    pathAndQuery: '/api/notes',
    status: 200,
    actor: actor('alice', 'acme'),
    json: { results: [{ id: 'n1', owner_email: mailbox, title: 'Q3 plan' }] },
  }
  const peer: ImpactStep = {
    id: 'peer',
    arm: 'setup',
    method: 'GET',
    route: '/api/notes/recent',
    pathAndQuery: '/api/notes/recent',
    status: 200,
    actor: actor('bob', peerTenant),
    json: [],
  }
  return hasForeignTenantOrOwnerDisclosure([peer, probe], probe)
}

describe('P0 e3f4a7426935: a mailbox suffix label never names a short peer tenant @kernel', () => {
  test('FP counterexamples: a TLD or short suffix label equal to the peer slug is no disclosure', () => {
    assert.equal(discloses('io', 'alice@acmecorp.io'), false)
    assert.equal(discloses('co', 'alice@acmecorp.co.uk'), false)
    assert.equal(discloses('test', 'alice@acmecorp.test'), false)
    assert.equal(discloses('uk', 'alice@acmecorp.co.uk'), false)
  })

  test('recall: the whole domain or a non-terminal label of >= 3 chars still names the foreign tenant', () => {
    assert.equal(discloses('io', 'bob@io'), true)
    assert.equal(discloses('beta', 'bob@beta.test'), true)
    assert.equal(discloses('beta', 'bob@mail.beta.test'), true)
    assert.equal(discloses('beta.test', 'bob@beta.test'), true)
  })

  test('an own-tenant label still vetoes a foreign label in the same domain', () => {
    assert.equal(discloses('beta', 'bob@beta.acme.test'), false)
  })

  test(`corpus pin ${PIN_ID} rejects`, () => {
    const c = JSON.parse(
      readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${PIN_ID}.json`), 'utf8'),
    ) as CorpusCase
    assert.equal(replayRoute(c), 'proof_receipt')
    assert.deepEqual(replayCase(c), {
      confirmed: false,
      reason: 'proof_receipt/impact:oracle_disagreement',
    })
  })
})

describe('clean-twin Family Q: own row under a peer-slug mailbox suffix', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_q_mailbox_suffix_tenant',
  )
  const subjectOf = (c: CorpusCase): FuzzSubject => ({
    kind: 'oracle_input',
    oracle: PROOF_RECEIPT_ORACLE,
    input: c,
  })
  const seeds = loadCorpus(ROOT).filter(
    c => c.side === 'tp' && replayRoute(c) === 'proof_receipt' && replayCase(c).confirmed,
  )

  test('registers both suffix variants over confirming proof-receipt corpus TPs', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), ['second_level_label', 'tld_label'])
    assert.ok(seeds.length > 0, 'no confirming proof-receipt corpus TP')
  })

  for (const p of points) {
    test(`${p.variant}: every applicable proof-receipt TP's own-row twin rejects`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c.id, r.mutated] as const] : []
      })
      assert.ok(
        mutants.some(([id]) => id === 'cross-tenant-bola-tp'),
        `${p.variant} misses the cross-tenant BOLA TP`,
      )
      for (const [id, mutated] of mutants) {
        assert.equal(mutated.kind, 'oracle_input')
        // Nothing foreign is served: the authorization impact oracle disagrees with the claimed crossing.
        assert.deepEqual(
          replayCase((mutated as { input: CorpusCase }).input),
          { confirmed: false, reason: 'proof_receipt/impact:oracle_disagreement' },
          `${p.variant} on ${id}`,
        )
      }
    })
  }

  test('skips a subject that is not a proof-receipt corpus case, with a reason', () => {
    for (const p of points) {
      for (const s of [
        { kind: 'oracle_input', oracle: 'composite_receipt', input: {} },
        { kind: 'kis', snapshot: {} },
      ] as const) {
        const r = p.mutate(s)
        assert.equal(r.applied, false)
        if (!r.applied) assert.ok(r.reason.length > 0)
      }
    }
  })
})
