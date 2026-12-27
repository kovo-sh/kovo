/**
 * @kernel
 * R3-05 P0 `pmr-d6581f3c532d` (review `rv-b8c4864465-7b5cf89390`, R6): a host-signed DB read naming a table it could
 * not cover (`captureOmitsTables`: `omittedTables` non-empty or malformed) proves no absence, so EVERY stage reading
 * it through the shared ownership core fails closed with `db_row_diff_snapshot_truncated`. The check now lives in
 * `indexSnapshot` (after the host signature), so the read stage (`evaluateDbRowReadStage`, via
 * `verifyDbRowOwnership`) and the owner-create binding (`attestDbOwnerCreate`, via `verifyDbRowOwnership` and its own
 * `indexSnapshot` of `sCreatePre`) reject exactly as the write stage (`evaluateDbRowDiffStage`) did alone before.
 * Positive controls: complete (`omittedTables: []` or absent) reads still confirm / attest. Corpus pins:
 * `tests/parity/corpus/r305-pmr-d6581f3c532d-*.json`. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  signHostDbRowSnapshotFact,
  type DbOmittedTable,
  type DbSnapshotPhase,
  type HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import { attestDbOwnerCreate } from '../src/server/kernel/causal/db-row-create-binding.ts'
import { evaluateDbRowDiffStage } from '../src/server/kernel/causal/db-row-diff-stage.ts'
import type { DbOwnerCreateSpan } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { indexSnapshot } from '../src/server/kernel/causal/db-row-ownership.ts'
import {
  evaluateDbRowReadStage,
  isDbRowReadBracket,
} from '../src/server/kernel/causal/db-row-read-stage.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import {
  KEY,
  bracketScenario,
  reasonOf,
  settle,
  type BracketScenario,
} from './helpers/dj-dbop-bracket.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'

const TRUNCATED = 'db_row_diff_snapshot_truncated'
const ALIASES: readonly DbOmittedTable[] = [{ table: 'record_aliases', reason: 'fk_unwalkable' }]

/** Re-sign `fact` under `key` with `omittedTables` on its capture (a host-signed omission list). */
function omitting(fact: HostDbRowSnapshotFact, omitted: unknown, key = KEY): HostDbRowSnapshotFact {
  const capture = { ...fact.capture, omittedTables: omitted } as HostDbRowSnapshotFact['capture']
  const { hostSignature: _, ...unsigned } = fact
  return signHostDbRowSnapshotFact({ ...unsigned, capture }, key)
}

/** The DB stage the scenario's bracket names (read or write), called directly under the host signing key. */
function stageUnderKey(o: BracketScenario) {
  const { req, bracket } = bracketScenario(o)
  const sealed = sealLedger([...req.runWide.priorRunExchanges, ...req.ledger])
  assert.ok(sealed)
  const arm = (id: string) => {
    const a = sealed.arms.get(id)
    assert.ok(a, `no arm ${id}`)
    return a
  }
  const common = {
    p: sealed.p,
    probe: arm(bracket.probeExchangeId),
    controls: bracket.controlsInPreWindow.map(arm),
    round: req.ledger.map(r => arm(r.exchangeId)),
    run: [...sealed.arms.values()],
    victimTenancy: req.victimTenancy,
    signingKey: KEY,
  }
  if (isDbRowReadBracket(bracket)) return evaluateDbRowReadStage({ ...common, bracket })
  assert.equal(bracket.kind, 'db_row_diff')
  if (bracket.kind !== 'db_row_diff') throw new Error('unreachable')
  return evaluateDbRowDiffStage({ ...common, bracket })
}

const READ: BracketScenario = { mode: 'read' }
const WRITE: BracketScenario = { mode: 'write' }
const at =
  (phase: DbSnapshotPhase, omitted: unknown = ALIASES) =>
  (tag: DbSnapshotPhase, f: HostDbRowSnapshotFact) =>
    tag === phase ? omitting(f, omitted) : f

describe('pmr-d6581f3c532d: indexSnapshot fails a signed read naming an uncovered table closed', () => {
  const { snaps } = bracketScenario(READ)
  const sPre = snaps.get('sPre')
  assert.ok(sPre)

  it('a non-empty or malformed signed list is truncated; an empty or absent one indexes', () => {
    assert.equal(indexSnapshot(omitting(sPre, ALIASES), KEY), TRUNCATED)
    assert.equal(indexSnapshot(omitting(sPre, { table: 'record_aliases' }), KEY), TRUNCATED)
    assert.equal(typeof indexSnapshot(omitting(sPre, []), KEY), 'object')
    assert.equal(typeof indexSnapshot(sPre, KEY), 'object')
  })

  it('a list injected after signing still fails the host signature first (never a forged truncation claim)', () => {
    const injected = {
      ...sPre,
      capture: { ...sPre.capture, omittedTables: ALIASES },
    } as HostDbRowSnapshotFact
    assert.equal(indexSnapshot(injected, KEY), 'db_row_diff_snapshot_unsigned')
  })
})

describe('pmr-d6581f3c532d: the read stage (evaluateDbRowReadStage) rejects an omitting read', () => {
  it('positive control: the complete read bracket confirms (absent and empty lists alike)', () => {
    assert.deepEqual(stageUnderKey(READ).confirmed, true)
    assert.equal(settle(READ).confirmed, true)
    const empty = {
      ...READ,
      patch: (_: DbSnapshotPhase, f: HostDbRowSnapshotFact) => omitting(f, []),
    }
    assert.equal(stageUnderKey(empty).confirmed, true)
  })

  for (const phase of ['sPre', 'sPost'] as const)
    it(`clean twin: ${phase} naming an uncovered table rejects truncated (stage and kernel)`, () => {
      const twin = { ...READ, patch: at(phase) }
      assert.deepEqual(stageUnderKey(twin), { confirmed: false, reasonCode: TRUNCATED })
      assert.equal(reasonOf(settle(twin)), TRUNCATED)
    })

  it('clean twin: a malformed (non-array) signed list rejects truncated', () => {
    const twin = { ...READ, patch: at('sPost', { table: 'record_aliases' }) }
    assert.deepEqual(stageUnderKey(twin), { confirmed: false, reasonCode: TRUNCATED })
  })
})

describe('pmr-d6581f3c532d: the write stage (evaluateDbRowDiffStage) keeps rejecting via the shared core', () => {
  it('positive control: the complete write bracket confirms', () => {
    assert.equal(stageUnderKey(WRITE).confirmed, true)
  })

  for (const phase of ['s0', 's1', 's2', 's3'] as const)
    it(`clean twin: ${phase} naming an uncovered table rejects truncated`, () => {
      const twin = { ...WRITE, patch: at(phase) }
      assert.deepEqual(stageUnderKey(twin), { confirmed: false, reasonCode: TRUNCATED })
      assert.equal(reasonOf(settle(twin)), TRUNCATED)
    })
})

// ---- the owner-create binding, over the DB-BINDING corpus TP seed's sealed span ----

const SEED_ID = 'tests/parity/corpus/r305-dbob-create-binding-tp.json#tenancyPin'
const seedSubject = loadAllCorpusSeeds().dbCreate.find(f => f.fixture === SEED_ID)?.subject
const seedInput = (): TenancyCanaryInput => {
  assert.ok(seedSubject !== undefined && seedSubject.kind === 'oracle_input')
  return (seedSubject as { readonly input: TenancyCanaryInput }).input
}
const spanOf = (i: TenancyCanaryInput): DbOwnerCreateSpan => {
  const o = i.bindingLedger?.entries.find(e => e.observation.kind === 'db_create_span')
  assert.ok(o !== undefined && o.observation.kind === 'db_create_span')
  return o.observation.span
}
/** The seed with its span's `slot` read re-signed to name an uncovered table. */
function withOmittingSpanRead(
  i: TenancyCanaryInput,
  slot: 'sCreatePre' | 'sCreatePost' | 'sPreProbe',
  omitted: unknown = ALIASES,
): TenancyCanaryInput {
  const ledger = i.bindingLedger
  assert.ok(ledger !== undefined)
  const entries = ledger.entries.map(e => {
    if (e.observation.kind !== 'db_create_span') return e
    const span = { ...e.observation.span, [slot]: omitting(e.observation.span[slot], omitted) }
    return { ...e, observation: { ...e.observation, span } }
  })
  return { ...i, bindingLedger: { ...ledger, entries } }
}

/** `attestDbOwnerCreate` on ONE sealed projection of the input's round (the projection the tenancy DB credit seals). */
function attest(i: TenancyCanaryInput): string {
  const ex: TenancyCanaryExchange[] = [
    ...(i.victimSetupExchange ? [i.victimSetupExchange] : []),
    i.probeExchange,
    ...(i.anonExchanges ?? []),
    ...(i.controlExchanges ?? []),
    ...(i.transcript ?? []),
  ].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
  const graph = buildOracleFactGraph(ex)
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  assert.ok(p !== null)
  const round = graph.exchanges.map(f => p.arm(f)!)
  const arm = (id: string) => {
    const x = ex.find(e => e.exchangeId === id)
    assert.ok(x !== undefined, id)
    return round.find(a => a.fact.exchangeId === oracleFactId(x))!
  }
  const span = spanOf(i)
  const [create, probe] = [arm(span.createExchangeId), arm(span.probeExchangeId)]
  const v = attestDbOwnerCreate({
    p,
    span: {
      ...span,
      createExchangeId: create.fact.exchangeId,
      probeExchangeId: probe.fact.exchangeId,
    },
    create,
    probe,
    round,
    boundary: 'cross_tenant',
    mutationCanary: null,
    signingKey: null,
  })
  return v.kind === 'attested' ? 'attested' : v.reasonCode
}

describe('pmr-d6581f3c532d: the owner-create binding (attestDbOwnerCreate) rejects an omitting span read', () => {
  it('positive control: the TP seed span attests and the canary confirms; an empty signed list changes nothing', () => {
    assert.equal(attest(seedInput()), 'attested')
    assert.equal(createKernel().evaluateTenancyCanary(seedInput()).confirmed, true)
    assert.equal(attest(withOmittingSpanRead(seedInput(), 'sCreatePre', [])), 'attested')
  })

  for (const slot of ['sCreatePre', 'sCreatePost', 'sPreProbe'] as const)
    it(`clean twin: ${slot} naming an uncovered table rejects truncated; the canary never confirms`, () => {
      const twin = withOmittingSpanRead(seedInput(), slot)
      assert.equal(attest(twin), TRUNCATED)
      assert.equal(createKernel().evaluateTenancyCanary(twin).confirmed, false)
    })
})

describe('pmr-d6581f3c532d: the create-binding corpus pin replays to a rejection with a truncated span', () => {
  const PIN = 'r305-pmr-d6581f3c532d-create-binding-omitted-table-fp'
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${PIN}.json`), 'utf8'),
  ) as PinnedCorpusCase

  it('is a rejecting FP pin whose sealed span trips exactly the truncation guard', () => {
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    const input = corpusTenancyInput(c)
    assert.equal(attest(input), TRUNCATED)
    assert.equal(createKernel().evaluateTenancyCanary(input).confirmed, false)
  })
})

describe('pmr-d6581f3c532d: the read-stage corpus pin drives evaluateDbRowReadStage per omitting read', () => {
  const PIN = 'r305-pmr-d6581f3c532d-read-stage-omitted-table-fp'
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${PIN}.json`), 'utf8'),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly dbRowReadOmittedTablesPins: readonly {
      readonly id: string
      readonly phase: 'sPre' | 'sPost'
      readonly expected: { readonly confirmed: false; readonly reason: string }
    }[]
  }

  it('is a rejecting FP pin naming both bracket reads', () => {
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.deepEqual(c.dbRowReadOmittedTablesPins.map(p => p.phase).sort(), ['sPost', 'sPre'])
  })

  for (const pin of c.dbRowReadOmittedTablesPins)
    it(`${pin.id}: rejects ${pin.expected.reason}`, () => {
      const twin = { ...READ, patch: at(pin.phase) }
      assert.deepEqual(stageUnderKey(twin), { confirmed: false, reasonCode: pin.expected.reason })
    })
})
