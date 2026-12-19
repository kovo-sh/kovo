/**
 * C95-S4 tenancy-canary strangler split: `tenancy-canary.ts` is a pure `liveShimUntil` re-export shim over five
 * acyclic modules (primitives -> admission -> probe -> settlement -> orchestrator), and the staged pipeline settles
 * the stage-order rejecting FP pin (`r305-tenancy-canary-strangler-stage-order-fp`) only in Stage 3, while its clean
 * twin (`b1-tenancy-anon-exact-replay-400-denial-read-tp`) confirms through every stage.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as shim from '../src/server/kernel/oracles/tenancy-canary.ts'
import * as orchestrator from '../src/server/kernel/oracles/tenancy-canary-orchestrator.ts'
import * as primitives from '../src/server/kernel/oracles/tenancy-canary-primitives.ts'
import { admitTenancyClaim } from '../src/server/kernel/oracles/tenancy-canary-admission.ts'
import { verifyProbeAndBaseline } from '../src/server/kernel/oracles/tenancy-canary-probe.ts'
import { settleTenancyControls } from '../src/server/kernel/oracles/tenancy-canary-settlement.ts'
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

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const ORACLES = 'src/server/kernel/oracles'
const SHIM = `${ORACLES}/tenancy-canary.ts`
const STAGE_ORDER_FP = 'r305-tenancy-canary-strangler-stage-order-fp'
const CLEAN_TWIN = 'b1-tenancy-anon-exact-replay-400-denial-read-tp'

interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface CorpusExchange {
  readonly id: string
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
    readonly anchor: string
    readonly anon: readonly string[]
    readonly seq: Readonly<Record<string, number>>
  }
}

const loadCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(ROOT, 'tests/parity/corpus', `${id}.json`), 'utf8')) as CorpusCase

/** The corpus read case as the kernel input (`kernel-parity-pin.test.ts` `tenancyVerdict`, read mode only). */
function readInput(c: CorpusCase): TenancyCanaryInput {
  const byId = new Map<string, TenancyCanaryExchange>()
  for (const ex of c.exchanges) {
    const p = c.personas.find(x => x.handle === ex.persona)
    byId.set(ex.id, {
      exchangeId: ex.id,
      seq: c.tenancyPin.seq[ex.id]!,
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
  const anchor = byId.get(c.tenancyPin.anchor)!
  const probe = byId.get('prb')!
  const victimCanary = /kovo_tc_[0-9a-f]{32}/.exec(anchor.responseBody ?? '')![0]
  const anon = c.tenancyPin.anon.map(id => byId.get(id)!)
  return {
    mode: 'read',
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona!,
        ownerTenant: anchor.actorTenant!,
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: anon,
    controlExchanges: [],
    transcript: [...byId.values()].filter(ex => ex !== anchor && ex !== probe),
    priorRunGrants: [],
  }
}

/** Stage 1 -> Stage 2 -> Stage 3 by hand: the kind each stage emits, then the settled verdict. */
function stages(input: TenancyCanaryInput) {
  const probe = input.probeExchange
  const probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  const admitted = admitTenancyClaim(input, 'read', probeFact0)
  assert.notEqual(admitted.kind, 'rejected', 'Stage 1 must admit the claim')
  if (admitted.kind === 'rejected') throw new Error('unreachable')
  const probed = verifyProbeAndBaseline(admitted)
  assert.notEqual(probed.kind, 'rejected', 'Stage 2 must verify the probe')
  if (probed.kind === 'rejected') throw new Error('unreachable')
  return { admitted, probed, verdict: settleTenancyControls(probed) }
}

test('the shim is a pure re-export of the orchestrator / primitives (zero caller churn, same bindings)', () => {
  const shimCheck = inspectReexportShim(join(ROOT, SHIM))
  assert.equal(shimCheck.ok, true, shimCheck.reason ?? '')
  assert.equal(shim.evaluateTenancyCanary, orchestrator.evaluateTenancyCanary)
  assert.equal(shim.isCanonicalUnfilteredReadSingle, primitives.isCanonicalUnfilteredReadSingle)
  assert.equal(
    shim.isCanonicalUnfilteredCollectionRead,
    primitives.isCanonicalUnfilteredCollectionRead,
  )
  assert.deepEqual(Object.keys(shim).sort(), [
    'evaluateTenancyCanary',
    'isCanonicalUnfilteredCollectionRead',
    'isCanonicalUnfilteredReadSingle',
  ])
})

test('the five split modules import each other only down the stage order (acyclic)', () => {
  const order = ['primitives', 'admission', 'probe', 'settlement', 'orchestrator']
  for (const [i, name] of order.entries()) {
    const text = readFileSync(join(ROOT, ORACLES, `tenancy-canary-${name}.ts`), 'utf8')
    const deps = [...text.matchAll(/from '\.\/tenancy-canary(?:-([a-z]+))?\.ts'/g)].map(m => m[1])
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
  assert.equal(moves.length, 5)
  const res = validateLedgerEntries(ROOT, { version: 1, moves })
  assert.deepEqual(res.errors, [])
  for (const m of moves) {
    assert.equal(m.kind, 'split')
    assert.equal(m.liveShimUntil, 'c95-s4')
    const text = readFileSync(join(ROOT, m.to), 'utf8')
    const exported = [...text.matchAll(/^export (?:const|function|type|interface) ([A-Za-z_]+)/gm)]
    assert.deepEqual([...(m.symbols ?? [])].sort(), exported.map(x => x[1]).sort(), m.to)
  }
})

test('the clean twin confirms through every stage, and through the shim entry', () => {
  const twin = loadCase(CLEAN_TWIN)
  assert.equal(twin.expected.confirmed, true)
  const { admitted, probed, verdict } = stages(readInput(twin))
  assert.equal(admitted.kind, 'cross_tenant_seed')
  assert.equal(probed.victimId, 'item_a1')
  assert.deepEqual(probed.targetIds, ['item_a1'])
  assert.equal(verdict.confirmed, true, verdict.reason)
  assert.deepEqual(shim.evaluateTenancyCanary(readInput(twin)), verdict)
})

test('stage-order FP: an intervening owner share passes Stages 1-2 and is rejected only by the Stage 3 window veto', () => {
  const fp = loadCase(STAGE_ORDER_FP)
  assert.equal(fp.expected.confirmed, false)
  const { admitted, probed, verdict } = stages(readInput(fp))
  assert.equal(admitted.kind, 'cross_tenant_seed')
  assert.equal(probed.victimId, 'item_a1')
  assert.equal(verdict.confirmed, false)
  assert.equal(verdict.rejectedBy, 'intervening_share_or_grant')
  // The Stage 3 window grant veto (not the Stage 2 victim-issued handle veto, which shares the code).
  assert.equal(verdict.reason, 'intervening_share_or_grant: share/grant share')
  assert.equal(verdict.evidence.interveningShareFree, false)
  assert.equal(verdict.evidence.publicVetoPassed, true)
  assert.deepEqual(shim.evaluateTenancyCanary(readInput(fp)), verdict)
})
