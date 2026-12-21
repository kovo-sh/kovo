/**
 * C95-S4 tenancy-secondary-fk strangler split: `tenancy-secondary-fk.ts` is a pure `liveShimUntil` re-export shim over
 * five acyclic modules (primitives -> admission -> readback -> settlement -> orchestrator), and the staged pipeline
 * settles the stage-order rejecting FP pin (`r305-tenancy-secondary-fk-strangler-stage-order-fp`) only in Stage 3,
 * while its clean twin (`v10-w7-secfk-child-fk-ref-tp`) confirms through every stage.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as shim from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import * as orchestrator from '../src/server/kernel/oracles/tenancy-secondary-fk-orchestrator.ts'
import * as primitives from '../src/server/kernel/oracles/tenancy-secondary-fk-primitives.ts'
import * as settlement from '../src/server/kernel/oracles/tenancy-secondary-fk-settlement.ts'
import { admitSecondaryFkClaim } from '../src/server/kernel/oracles/tenancy-secondary-fk-admission.ts'
import { verifySecondaryFkReadback } from '../src/server/kernel/oracles/tenancy-secondary-fk-readback.ts'
import { settleSecondaryFkControls } from '../src/server/kernel/oracles/tenancy-secondary-fk-settlement.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  isCanonicalUnfilteredCollectionRead,
  isCanonicalUnfilteredReadSingle,
} from '../src/server/kernel/oracles/tenancy-canary-primitives.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  inspectReexportShim,
  loadRepoMoveLedger,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import { ownFkWitnessOf, type OwnFkWitnessPin } from './helpers/parity-tenancy-pin.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const ORACLES = 'src/server/kernel/oracles'
const SHIM = `${ORACLES}/tenancy-secondary-fk.ts`
const STAGE_ORDER_FP = 'r305-tenancy-secondary-fk-strangler-stage-order-fp'
const CLEAN_TWIN = 'v10-w7-secfk-child-fk-ref-tp'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/g
const READ_CHECKS = {
  isCanonicalSingle: isCanonicalUnfilteredReadSingle,
  isCanonicalPair: isCanonicalUnfilteredCollectionRead,
}

interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface CorpusExchange {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
  readonly tenancyPin: {
    readonly mode: 'secondary_fk_write'
    readonly secondaryFkField: string
    readonly victimCanary: string
    readonly anchor: string
    readonly attackerBaseline: string
    readonly before: string
    readonly after: string
    readonly anon: readonly string[]
    readonly seq: Readonly<Record<string, number>>
    readonly ownFkWitness: OwnFkWitnessPin
  }
}

const loadCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(ROOT, 'tests/parity/corpus', `${id}.json`), 'utf8')) as CorpusCase

/** The corpus secondary-FK case as the kernel input (`kernel-parity-pin.test.ts` `tenancyVerdict`, this pin shape). */
function sfkInput(c: CorpusCase): TenancyCanaryInput {
  const pin = c.tenancyPin
  const byId = new Map<string, TenancyCanaryExchange>()
  for (const ex of c.exchanges) {
    const p = c.personas.find(x => x.handle === ex.persona)
    byId.set(ex.id, {
      exchangeId: ex.id,
      seq: pin.seq[ex.id]!,
      origin: 'http://127.0.0.1:4410',
      method: ex.method,
      path: ex.pathAndQuery,
      query: {},
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      responseJson: JSON.parse(ex.body) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    })
  }
  const at = (id: string): TenancyCanaryExchange => byId.get(id)!
  const anchor = at(pin.anchor)
  const probe = at(c.exchanges.find(ex => ex.arm === 'probe')!.id)
  const own = ownFkWitnessOf(c.id, pin.ownFkWitness, byId)
  const mutationCanary = [...JSON.stringify(probe.requestBody).matchAll(CANARY_RE)][0]![0]
  const excluded = new Set([
    pin.anchor,
    probe.exchangeId,
    pin.before,
    pin.after,
    ...pin.ownFkWitness.ownWrites.map(w => w.exchange),
    pin.ownFkWitness.controlAfterRead,
  ])
  return {
    mode: pin.mode,
    victimCanary: pin.victimCanary,
    hostMintLedger: [
      {
        canary: pin.victimCanary,
        ownerPersona: anchor.actorPersona!,
        ownerTenant: anchor.actorTenant!,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: mutationCanary,
        ownerPersona: probe.actorPersona!,
        ownerTenant: probe.actorTenant!,
        purpose: 'attacker_mutation',
      },
      ...own.mints,
    ],
    secondaryFkAttachWitness: own.witness,
    mutationCanary,
    secondaryFkField: pin.secondaryFkField,
    victimSetupExchange: anchor,
    beforeReadExchange: at(pin.before),
    attackerBaselineExchange: at(pin.attackerBaseline),
    probeExchange: probe,
    afterReadExchange: at(pin.after),
    anonExchanges: pin.anon.map(at),
    controlExchanges: [],
    transcript: [...byId.values()].filter(ex => !excluded.has(ex.exchangeId)),
    priorRunGrants: [],
  }
}

/** Stage 1 -> Stage 2 -> Stage 3 by hand: the kind each stage emits, then the settled verdict. */
function stages(input: TenancyCanaryInput) {
  const probe = input.probeExchange
  const probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  const admitted = admitSecondaryFkClaim(input, probeFact0, READ_CHECKS)
  assert.notEqual(admitted.kind, 'rejected', 'Stage 1 must admit the claim')
  if (admitted.kind === 'rejected') throw new Error('unreachable')
  const verified = verifySecondaryFkReadback(admitted, READ_CHECKS)
  assert.notEqual(verified.kind, 'rejected', 'Stage 2 must verify the readback')
  if (verified.kind === 'rejected') throw new Error('unreachable')
  const verdict = settleSecondaryFkControls(verified)
  assert.deepEqual(orchestrator.evaluateSecondaryFkWrite(input, probeFact0, READ_CHECKS), verdict)
  return { admitted, verified, verdict }
}

test('the shim is a pure re-export of the split modules (zero caller churn, same bindings)', () => {
  const shimCheck = inspectReexportShim(join(ROOT, SHIM))
  assert.equal(shimCheck.ok, true, shimCheck.reason ?? '')
  assert.equal(shim.evaluateSecondaryFkWrite, orchestrator.evaluateSecondaryFkWrite)
  assert.equal(shim.rawResponseContainsCanary, primitives.rawResponseContainsCanary)
  assert.equal(shim.withOrderUnsat, primitives.withOrderUnsat)
  assert.equal(shim.hasPublicVeto, settlement.hasPublicVeto)
  assert.equal(shim.anonStateRefusal, settlement.anonStateRefusal)
  assert.equal(shim.NEVER_INERT, settlement.NEVER_INERT)
  assert.equal(shim.seqOrder, primitives.seqOrder)
  assert.equal(shim.isBetweenSeq, settlement.isBetweenSeq)
  // The pre-split monolith's value exports, exactly (no stage internals leak through the shim).
  assert.deepEqual(Object.keys(shim).sort(), [
    'NEVER_INERT',
    'addressesObjectForCredit',
    'anonStateRefusal',
    'anyPublicVeto',
    'creditsBetweenSeq',
    'dataPayloadContainsCanary',
    'dataPayloadMayContainCanary',
    'emptyEvidence',
    'evaluateSecondaryFkWrite',
    'hasEmptyQuery',
    'hasEmptyReqBody',
    'hasPeriodicBody',
    'hasPublicVeto',
    'hasRangeHdr',
    'isBetweenSeq',
    'isHighEntropyTenancyCanary',
    'isValidBaselineObjectId',
    'ownerAnchorCarriesCanary',
    'rawResponseContainsCanary',
    'responseCanaryPresence',
    'sealedBefore',
    'seqOrder',
    'seqOrderValid',
    'stripErrorSubtrees',
    'targetsExactObject',
    'touchRefutesTargetCredit',
    'withOrderUnsat',
  ])
})

test('the five split modules import each other only down the stage order (acyclic)', () => {
  const order = ['primitives', 'admission', 'readback', 'settlement', 'orchestrator']
  for (const [i, name] of order.entries()) {
    const text = readFileSync(join(ROOT, ORACLES, `tenancy-secondary-fk-${name}.ts`), 'utf8')
    const deps = [...text.matchAll(/from '\.\/tenancy-secondary-fk(?:-([a-z-]+))?\.ts'/g)].map(
      m => m[1],
    )
    for (const dep of deps) {
      assert.ok(dep !== undefined, `${name} imports the shim`)
      assert.ok(
        order.indexOf(dep) >= 0 && order.indexOf(dep) < i,
        `${name} imports ${dep} (up the stage order)`,
      )
    }
  }
})

test('the strangler move ledger validates and names every split export', () => {
  const moves = loadRepoMoveLedger(ROOT).moves.filter(m => m.from === SHIM)
  const split = moves.filter(m => m.to.startsWith(`${ORACLES}/tenancy-secondary-fk-`))
  assert.equal(split.length, 5)
  const res = validateLedgerEntries(ROOT, { version: 1, moves })
  assert.deepEqual(res.errors, [])
  for (const m of moves) assert.equal(m.liveShimUntil, 'c95-s4', m.to)
  for (const m of split) {
    assert.equal(m.kind, 'split')
    const text = readFileSync(join(ROOT, m.to), 'utf8')
    const exported = [...text.matchAll(/^export (?:const|function|type|interface) ([A-Za-z_]+)/gm)]
    assert.deepEqual([...(m.symbols ?? [])].sort(), exported.map(x => x[1]).sort(), m.to)
  }
})

test('the clean twin confirms through every stage, and through the shim entry', () => {
  const twin = loadCase(CLEAN_TWIN)
  assert.equal(twin.expected.confirmed, true)
  const { admitted, verified, verdict } = stages(sfkInput(twin))
  assert.equal(admitted.kind, 'admitted_baseline_id')
  assert.equal(verified.kind, 'attacker_readback')
  assert.deepEqual(
    verified.baselines.map(b => b.exchangeId),
    ['attacker_tasks_before'],
  )
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.equal(verdict.evidence.controlExchangeId, 'anon')
  assert.deepEqual(evaluateTenancyCanary(sfkInput(twin)), verdict)
})

test('c60: a prober showing platform scope in the round or in priorRunGrants rejects (DJ-GFT S3 seal)', () => {
  const twin = sfkInput(loadCase(CLEAN_TWIN))
  const adminHop = (id: string, persona: string | null): TenancyCanaryExchange => ({
    ...twin.attackerBaselineExchange!,
    exchangeId: id,
    seq: 0,
    actorPersona: persona,
    actorRole: 'superadmin',
  })
  const prober = twin.probeExchange.actorPersona
  const roundWide = { ...twin, transcript: [adminHop('adm_round', prober), ...twin.transcript!] }
  assert.equal(evaluateTenancyCanary(roundWide).rejectedBy, 'prober_platform_scope')
  const prior = { ...twin, priorRunGrants: [adminHop('adm_prior', prober)] }
  assert.equal(evaluateTenancyCanary(prior).rejectedBy, 'prober_platform_scope')
  const other = { ...twin, priorRunGrants: [adminHop('adm_other', 'principal_other')] }
  assert.equal(evaluateTenancyCanary(other).confirmed, true)
})

test('stage-order FP: an intervening owner share passes Stages 1-2 and is rejected only by the Stage 3 grant scan', () => {
  const fp = loadCase(STAGE_ORDER_FP)
  assert.equal(fp.expected.confirmed, false)
  const { admitted, verified, verdict } = stages(sfkInput(fp))
  assert.equal(admitted.kind, 'admitted_baseline_id')
  assert.equal(verified.kind, 'attacker_readback')
  assert.equal(verdict.confirmed, false)
  assert.equal(verdict.rejectedBy, 'intervening_share_or_grant')
  assert.equal(verdict.reason, 'intervening_share_or_grant: share/grant share_team_org_b')
  assert.deepEqual(verdict.citations, {
    exchangeIds: ['share_team_org_b'],
    scope: 'in_window',
    role: 'grant',
  })
  // Stage 3 ran its publicness and anon-control legs before the grant scan.
  assert.equal(verdict.evidence.publicVetoPassed, true)
  assert.equal(verdict.evidence.interveningShareFree, false)
  assert.deepEqual(evaluateTenancyCanary(sfkInput(fp)), verdict)
})
