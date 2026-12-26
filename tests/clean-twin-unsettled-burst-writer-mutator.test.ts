/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-recall-64a60a3a8-dd25a7d3caaf-p0-73a6dafcb4: a `202 Accepted` burst
 * writer may still be queued at the post-burst readback, so its missing debit is no race loss. Clean-twin Family BQ
 * rebuilds that wire from every confirming under-debit corpus case; a balance the readback shows below zero still confirms.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  R305_BQ_FACTORIES,
  R305_BQ_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bq-unsettled-burst-writer.mts'
import {
  BASE_TS,
  proofReceiptEntries,
  REPLAY_ORIGIN,
} from '../scripts/lib/corpus-entry-builder.mts'
import { loadCorpus, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { verifyReceipt } from '../src/server/proof-receipt.ts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const VARIANTS = R305_BQ_VARIANTS.queueBurstWriter
const QUEUED = /was accepted \(202\) but not settled by the post-burst readback/

/** The host race facts of an exchange, which only the path-parity harness replays from the corpus. */
interface RaceFacts {
  readonly op?: 'http' | 'race'
  readonly evidenceRole?: string
  readonly raceBatchId?: string
  readonly startedAtOffsetMs?: number
  readonly endedAtOffsetMs?: number
}

function verdict(c: CorpusCase) {
  const pr = c.proofReceipt!
  const entries = proofReceiptEntries(c).map((entry, i) => {
    const x = c.exchanges[i]! as CorpusCase['exchanges'][number] & RaceFacts
    const headers = Object.entries(entry.step.requestHeaders ?? {}).map(([k, v]) => `${k}: ${v}`)
    return {
      ...entry,
      carrierText: [
        `${x.method} ${x.pathAndQuery}`,
        ...headers,
        ...(x.requestJson === undefined ? [] : [JSON.stringify(x.requestJson)]),
      ].join('\n'),
      op: x.op ?? ('http' as const),
      startedAt: BASE_TS + (x.startedAtOffsetMs ?? i * 100),
      endedAt: BASE_TS + (x.endedAtOffsetMs ?? i * 100 + 12),
      ...(x.evidenceRole ? { evidenceRole: x.evidenceRole } : {}),
      ...(x.raceBatchId ? { raceBatchId: x.raceBatchId } : {}),
    }
  })
  return verifyReceipt(
    {
      vulnClass: 'race_double_spend',
      target: {
        origin: REPLAY_ORIGIN,
        method: pr.targetMethod ?? 'POST',
        pathAndQuery: pr.targetPathAndQuery ?? '/',
      },
      exchangeIds: entries.map(e => e.exchangeId),
      browserTraceIds: [],
      oobEventIds: [],
      claimedDelta: pr.claimedDelta ?? c.id,
    },
    { entries },
  )
}
const caseOf = (side: 'tp' | 'fp'): CorpusCase =>
  corpus.find(c => c.id === `r305-conserved-balance-unsettled-burst-559340da07ae-${side}`)!
const answering = (c: CorpusCase, status: number): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(e => (e.status === 202 ? { ...e, status } : e)),
})

test('@kernel an under-debit of a queued burst rejects; the same wire settled is a race loss', () => {
  const v = verdict(caseOf('fp'))
  assert.equal(v.confirmed, false)
  assert.match(v.reason, QUEUED)
  // Unproven, never "the balance is conserved": a retest must not read it as a fix.
  assert.equal(v.failureCode, 'oracle_disagreement')
  const settled = verdict(answering(caseOf('fp'), 200))
  assert.equal(settled.confirmed, true, settled.reason)
  assert.equal(settled.evidence?.violationKind, 'under_debit')
})

test('@kernel TP twin: a queued burst that already drove the balance negative still confirms', () => {
  const v = verdict(caseOf('tp'))
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence?.violationKind, 'negative_balance')
})

test('@kernel Family BQ: every confirming under-debit seed rejects once a burst writer is queued', () => {
  const seeds = corpus.filter(
    c =>
      c.side === 'tp' &&
      c.proofReceipt?.vulnClass === 'race_double_spend' &&
      verdict(c).evidence?.violationKind === 'under_debit',
  )
  for (const variant of VARIANTS) {
    const mutants = seeds.flatMap(c => {
      const r = R305_BQ_FACTORIES.queueBurstWriter(variant)({
        kind: 'oracle_input',
        oracle: 'conserved_balance_receipt',
        input: c,
      })
      return r.applied && r.mutated.kind === 'oracle_input'
        ? [{ id: c.id, mutant: r.mutated.input as CorpusCase }]
        : []
    })
    assert.ok(mutants.length > 0, `${variant} applies`)
    for (const { id, mutant } of mutants) {
      const v = verdict(mutant)
      assert.equal(v.confirmed, false, `${id} ${variant}`)
      assert.match(v.reason, QUEUED, `${id} ${variant}`)
      // The queued answer is the only cause: the same reordered wire, settled, confirms.
      assert.equal(verdict(answering(mutant, 200)).confirmed, true, `${id} ${variant} settled`)
    }
  }
})
