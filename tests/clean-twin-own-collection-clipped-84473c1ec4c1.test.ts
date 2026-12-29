// @kernel @fixes kernel-r305-recall-12fecd9b9-0877c9bfb02e-p0-224a681705
/**
 * R3-05 closed loop: a member served its own collection keeps the own-collection GET veto when the JSON walk is clipped,
 * whether the collection is a list or a map keyed by id. Evidence of another tenant still lets a clipped read confirm.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DV_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dv-own-collection-clipped-84473c1ec4c1.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
// The gate under test (binds this suite's FP pin and TP twins to its boundary).
import { evaluateOwnScopeTerminalGuard } from '../src/server/kernel/oracles/family-4.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(c => c.id === 'r305-own-collection-clipped-walk-84473c1ec4c1-fp')!
const REJECTED = { confirmed: false, reason: 'terminal_impact/terminal_impact_unproven' }

test('FP pin: an own collection keyed by id holds the veto when the walk is clipped', () => {
  assert.equal(typeof evaluateOwnScopeTerminalGuard, 'function')
  assert.deepEqual(replayCase(pin), REJECTED)
})

const nested = (n: number): unknown => (n === 0 ? {} : { child: nested(n - 1) })
const accounts = (tenantId: string, n: number) =>
  Object.fromEntries(
    Array.from({ length: n }, (_, i) => [
      `acct_${i}`,
      { tenantId, owner: `person${i}@example.test`, plan: 'team' },
    ]),
  )
const serving = (json: unknown): CorpusCase => ({
  ...pin,
  exchanges: pin.exchanges.map(x =>
    x.id === 'own_prb' ? { ...x, body: JSON.stringify(json) } : x,
  ),
})

test('TP twin: a clipped report that names another tenant still confirms; an own-tenant one never does', () => {
  const reports = (tenant: string) => ({
    large: { accounts: accounts(tenant, 3000) },
    deep: { accounts: accounts(tenant, 20), layout: nested(20) },
  })
  for (const [label, json] of Object.entries(reports('tenant-a'))) {
    const v = replayCase(serving(json))
    assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
  }
  for (const [label, json] of Object.entries(reports('tenant-b')))
    assert.deepEqual(replayCase(serving(json)), REJECTED, label)
})

test('FP: family r305_dv_own_collection_clipped, every mutant of a confirming case rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_dv_own_collection_clipped',
  )
  assert.equal(points.length, R305_DV_VARIANTS.serveOwnCollectionClipped.length)
  const classes = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp' && x.composite)) {
    // One confirming seed per class: the mutant keeps only the seed's persona and class.
    const cls = c.composite!.terminalVulnClass
    if (classes.has(cls) || !replayCase(c).confirmed) continue
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: c })
      if (!r.applied) continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const v = replayCase(r.mutated.input as CorpusCase)
      assert.equal(v.confirmed, false, `${c.id} ${String(p.variant)}`)
      classes.add(cls)
    }
  }
  for (const cls of ['broken_access_control', 'privilege_escalation'])
    assert.ok(classes.has(cls), `${cls}: ${[...classes].join()}`)
})
