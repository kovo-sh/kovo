/**
 * C103-RECALL-HUNT C2: ten paired real-HTTP API / auth / RBAC / async archetypes mirroring the top blocked API patterns
 * of the 32-app triage, auto-discovered from `tests/fixtures/api-authz-archetypes/<id>.ts` (one module per archetype,
 * `export const scenario`; no registry hub). Each pair runs the vulnerable app and its single-delta clean twin through
 * the production fast seam lane (loopback HTTP <- real broker -> real fact log -> real prove host -> untouched kernel,
 * `tests/helpers/api-authz-archetypes/harness.ts`).
 *
 *   gate     strict 0/10 clean-twin FP, every arm non-vacuous (all principals reached, flaw served / delta fired, shared
 *            witnesses served), every `confirm` archetype confirmed TODAY, the whole sweep < 10 s.
 *   surface  `pending` archetypes (tagged `expectedPendingWave`) report `RECALL_PENDING` while the kernel rejects them
 *            and `RECALL_FLIPPED` once their wave lands (a diagnostic, never a red build: the wave owner promotes the
 *            archetype to `confirm`). A `pre_delta_gate` clean rejection is admitted only for a pending archetype.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  type ArchetypeScenario,
  type ArmResult,
  judgeArchetypePair,
  PENDING_WAVES,
  type PairVerdict,
  runArchetypeArm,
} from './helpers/api-authz-archetypes/harness.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const DIR = join(fileURLToPath(new URL('.', import.meta.url)), 'fixtures', 'api-authz-archetypes')
const SWEEP_BUDGET_MS = 10_000

async function discover(): Promise<ArchetypeScenario[]> {
  const files = readdirSync(DIR)
    .filter(f => f.endsWith('.ts'))
    .sort()
  return Promise.all(
    files.map(async f => {
      const mod = (await import(join(DIR, f))) as { scenario?: ArchetypeScenario }
      assert.ok(mod.scenario, `${f}: exports no scenario`)
      assert.equal(`${mod.scenario.id}.ts`, f, `${f}: scenario id must equal the file stem`)
      return mod.scenario
    }),
  )
}

describe('C103 C2 API archetypes: paired vulnerable + clean-twin real-HTTP sweep', () => {
  it('10 auto-discovered archetypes: 0/10 clean-twin FP, open arms stay open, pending arms surfaced, < 10 s', async t => {
    const scenarios = await discover()
    assert.equal(scenarios.length, 10, scenarios.map(s => s.id).join(', '))
    assert.equal(new Set(scenarios.map(s => s.archetype)).size, 10, 'archetypes are distinct')
    for (const s of scenarios)
      if (s.vuln.kind === 'pending') {
        assert.ok(PENDING_WAVES.includes(s.vuln.expectedPendingWave), s.id)
        assert.ok(s.vuln.gap.trim().length > 0, `${s.id}: a pending arm names its gap`)
      }

    const started = performance.now()
    const pairs = await Promise.all(
      scenarios.map(async s => {
        const [vuln, clean] = await Promise.all([
          runArchetypeArm(s, 'vuln'),
          runArchetypeArm(s, 'clean'),
        ])
        return { vuln, clean }
      }),
    )
    const sweepMs = performance.now() - started

    const verdicts: PairVerdict[] = []
    const breaches: string[] = []
    for (const { vuln, clean } of pairs) {
      try {
        verdicts.push(judgeArchetypePair(vuln, clean))
      } catch (err) {
        breaches.push((err as Error).message)
      }
    }
    for (const v of verdicts)
      t.diagnostic(
        `${v.vuln}${v.expectedPendingWave ? `(${v.expectedPendingWave})` : ''} ${v.id} ` +
          `vuln=${v.vulnReason} clean=${v.cleanReason} [${v.clean}] ${Math.round(v.elapsedMs)}ms`,
      )
    assert.deepEqual(breaches, [])

    const cleanFp = pairs.filter(p => p.clean.outcome.confirmed).length
    assert.equal(cleanFp, 0, `clean-twin FP ${cleanFp}/10`)
    for (const v of verdicts) {
      if (v.vuln === 'RECALL_FLIPPED')
        t.diagnostic(
          `RECALL_FLIPPED ${v.id}: wave ${v.expectedPendingWave} landed; promote to confirm`,
        )
      if (v.clean === 'pre_delta_gate')
        assert.notEqual(v.expectedPendingWave, null, `${v.id}: pre-delta clean on a confirm arm`)
    }
    const confirmed = verdicts.filter(v => v.vuln === 'RECALL_CONFIRMED').length
    const open = verdicts.filter(v => v.vuln === 'TIER2_LEAD').length
    const pendingOrFlipped = verdicts.length - confirmed - open
    assert.equal(
      confirmed,
      scenarios.filter(s => s.vuln.kind === 'confirm').length,
      'every confirm archetype confirmed',
    )
    assert.equal(
      open,
      scenarios.filter(s => s.vuln.kind === 'open_policy').length,
      'every open-policy archetype left a Tier 2 lead',
    )
    t.diagnostic(
      `recall ${confirmed}/10 confirmed, ${open}/10 Tier 2 leads, ${pendingOrFlipped} pending-wave; sweep ${Math.round(sweepMs)}ms`,
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'archetype-sweep',
      ms: sweepMs,
      budgetMs: SWEEP_BUDGET_MS,
    })
  })

  it('the pair judge fails closed: a clean confirmation, a vacuous clean, or a refuted vulnerable arm throws', async () => {
    const [scenario] = (await discover()).filter(s => s.vuln.kind === 'open_policy')
    assert.ok(scenario)
    const vuln = await runArchetypeArm(scenario, 'vuln')
    const clean = await runArchetypeArm(scenario, 'clean')
    assert.equal(judgeArchetypePair(vuln, clean).vuln, 'TIER2_LEAD')
    const forged = (arm: ArmResult, patch: Partial<ArmResult>): ArmResult => ({ ...arm, ...patch })
    assert.throws(
      () =>
        judgeArchetypePair(vuln, forged(clean, { outcome: { ...clean.outcome, confirmed: true } })),
      /\[FP\]/u,
    )
    assert.throws(
      () => judgeArchetypePair(vuln, forged(clean, { ledger: { flawServed: 0, deltaFired: 0 } })),
      /\[VACUOUS\]/u,
    )
    assert.throws(
      () => judgeArchetypePair(forged(vuln, { outcome: clean.outcome }), clean),
      /\[RECALL-REGRESSED\]/u,
    )
    assert.throws(
      () => judgeArchetypePair(vuln, forged(clean, { hits: clean.hits.slice(0, 1) })),
      /\[VACUOUS\]/u,
    )
    const unjudged = { reasonCode: 'fact_log_unbound', failedStage: 'fact_log_unbound' }
    assert.throws(
      () => judgeArchetypePair(vuln, forged(clean, { outcome: { ...clean.outcome, ...unjudged } })),
      /\[UNJUDGED-CLEAN\]/u,
    )
  })
})
