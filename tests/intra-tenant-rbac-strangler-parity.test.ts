/**
 * Intra-tenant RBAC strangler split: `intra-tenant-rbac.ts` is a pure `liveShimUntil` re-export shim over six acyclic
 * modules (primitives -> premise -> write-marker -> controls -> settlement -> orchestrator), and the staged pipeline
 * settles the stage-order rejecting FP pin (`r305-intra-tenant-rbac-strangler-stage-order-fp`) only at the Stage 3
 * in-window share / grant veto, while the same evidence minus the share (and its recorded clean twin
 * `v10-intra-tenant-rbac-probe-marker-bind-tp`) confirms through every stage, the write-marker readback included.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as shim from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import * as orchestrator from '../src/server/kernel/oracles/intra-tenant-rbac-orchestrator.ts'
import * as primitives from '../src/server/kernel/oracles/intra-tenant-rbac-primitives.ts'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { type IntraRbacInlinePin, resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'
import {
  inspectReexportShim,
  loadRepoMoveLedger,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const ORACLES = 'src/server/kernel/oracles'
const SHIM = `${ORACLES}/intra-tenant-rbac.ts`
const STAGE_ORDER_FP = 'r305-intra-tenant-rbac-strangler-stage-order-fp'
const CLEAN_TWIN = 'v10-intra-tenant-rbac-probe-marker-bind-tp'
/** Module dependency order (each module imports only modules before it). */
const MODULE_ORDER = [
  'primitives',
  'premise',
  'write-marker',
  'controls',
  'settlement',
  'orchestrator',
]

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
  readonly requestHeaders?: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly intraRbacPin?: unknown
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
}

const loadCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(ROOT, 'tests/parity/corpus', `${id}.json`), 'utf8')) as CorpusCase

/** The corpus case as the kernel input (`kernel-parity-pin.test.ts` `intraRbacVerdict`), under the FP case's pin. */
function rbacInput(c: CorpusCase, drop: ReadonlySet<string> = new Set()): IntraTenantRbacInput {
  const pin = resolveIntraRbacPin<IntraRbacInlinePin>(loadCase(STAGE_ORDER_FP), {})
  const exchanges: IntraTenantRbacExchange[] = c.exchanges
    .filter(ex => !drop.has(ex.id))
    .map((ex, idx) => {
      const p = c.personas.find(x => x.handle === ex.persona)
      return {
        exchangeId: ex.id,
        seq: idx + 1,
        origin: 'http://127.0.0.1:4410',
        method: ex.method,
        path: ex.pathAndQuery,
        query: {},
        requestHeaders: {
          ...(p ? { [p.headerName]: p.headerValue } : {}),
          ...(ex.requestHeaders ?? {}),
        },
        ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
        status: ex.status,
        responseHeaders: ex.responseHeaders,
        responseBody: ex.body,
        responseJson: JSON.parse(ex.body) as unknown,
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      }
    })
  const byId = new Map(exchanges.map(ex => [ex.exchangeId, ex]))
  const probe = byId.get('probe')!
  return {
    probeExchange: probe,
    premise: pin.premise!,
    targetTenant: pin.targetTenant!,
    privilegedControlExchange: byId.get(pin.privilegedControl!)!,
    beforeReadExchange: byId.get(pin.before!)!,
    afterReadExchange: byId.get(pin.after!)!,
    readbackMarker: pin.readbackMarker!,
    controlExchanges: pin.controls!.map(id => byId.get(id)!),
    anonExchanges: pin.anon!.map(id => byId.get(id)!),
    transcript: exchanges.filter(ex => ex !== probe),
    priorRunGrants: [],
  }
}

test('the shim is a pure re-export of the orchestrator / primitives (zero caller churn, same bindings)', () => {
  const shimCheck = inspectReexportShim(join(ROOT, SHIM))
  assert.equal(shimCheck.ok, true, shimCheck.reason ?? '')
  assert.equal(shim.evaluateIntraTenantRbac, orchestrator.evaluateIntraTenantRbac)
  assert.equal(shim.markerSwapControl, primitives.markerSwapControl)
  assert.deepEqual(Object.keys(shim).sort(), ['evaluateIntraTenantRbac', 'markerSwapControl'])
})

test('the six split modules import each other only down the module order (acyclic, never the shim)', () => {
  for (const [i, name] of MODULE_ORDER.entries()) {
    const text = readFileSync(join(ROOT, ORACLES, `intra-tenant-rbac-${name}.ts`), 'utf8')
    const deps = [...text.matchAll(/from '\.\/intra-tenant-rbac(?:-([a-z-]+))?\.ts'/g)].map(
      m => m[1],
    )
    for (const dep of deps) {
      assert.ok(dep !== undefined, `${name} imports the shim`)
      if (dep === 'twin') continue
      assert.ok(
        MODULE_ORDER.indexOf(dep) >= 0 && MODULE_ORDER.indexOf(dep) < i,
        `${name} imports ${dep} (up the module order)`,
      )
    }
  }
})

test('the strangler move ledger validates and names every split export', () => {
  const moves = loadRepoMoveLedger(ROOT).moves.filter(m => m.from === SHIM)
  assert.deepEqual(
    moves.map(m => m.to),
    MODULE_ORDER.map(n => `${ORACLES}/intra-tenant-rbac-${n}.ts`),
  )
  const res = validateLedgerEntries(ROOT, { version: 1, moves })
  assert.deepEqual(res.errors, [])
  for (const m of moves) {
    assert.equal(m.kind, 'split')
    assert.equal(m.wave, 'W5')
    assert.equal(m.shimExpiresWave, 'W5')
    assert.equal(m.liveShimUntil, 'c95-s4')
    const text = readFileSync(join(ROOT, m.to), 'utf8')
    const exported = [
      ...text.matchAll(/^export (?:const|function|type|interface) ([A-Za-z_$][\w$]*)/gm),
    ]
    assert.deepEqual([...(m.symbols ?? [])].sort(), exported.map(x => x[1]).sort(), m.to)
  }
})

test('the stage-order pin covers the shim and every split module', () => {
  assert.deepEqual(
    [...loadCase(STAGE_ORDER_FP).covers.files].sort(),
    [SHIM, ...MODULE_ORDER.map(n => `${ORACLES}/intra-tenant-rbac-${n}.ts`)].sort(),
  )
})

test('the clean twin confirms through every stage (write-marker readback included), via the shim entry', () => {
  for (const twin of [loadCase(CLEAN_TWIN), loadCase(STAGE_ORDER_FP)]) {
    const input = rbacInput(twin, new Set(['share']))
    const verdict = shim.evaluateIntraTenantRbac(input)
    assert.equal(verdict.confirmed, true, `${twin.id}: ${verdict.reason}`)
    assert.equal(verdict.rejectedBy, null)
    assert.equal(verdict.evidence.readbackVerified, true)
    assert.equal(verdict.evidence.anonControlId, 'anon')
    assert.equal(verdict.evidence.premiseKind, 'whitebox_guard')
    assert.deepEqual(orchestrator.evaluateIntraTenantRbac(input), verdict)
  }
  assert.equal(loadCase(CLEAN_TWIN).expected.confirmed, true)
})

test('stage-order FP: an in-window owner share passes Stages 0-2 and the readback, then hits the Stage 3 window veto', () => {
  const fp = loadCase(STAGE_ORDER_FP)
  assert.equal(fp.expected.confirmed, false)
  const verdict = shim.evaluateIntraTenantRbac(rbacInput(fp))
  assert.equal(verdict.confirmed, false)
  assert.equal(verdict.rejectedBy, 'intervening_share_or_grant')
  assert.equal(verdict.reason, 'intervening_share_or_grant: share/grant share#5')
  assert.deepEqual(verdict.citations, {
    exchangeIds: ['share#5'],
    scope: 'in_window',
    role: 'grant',
  })
  // The window veto reports the admitted base (Stage 1 evidence), never a readback credit.
  assert.deepEqual(verdict.evidence, {
    tenant: 'tenant-a',
    actorRole: 'member',
    requiredRole: 'owner',
    premiseKind: 'whitebox_guard',
    readbackVerified: false,
    anonControlId: null,
  })
})

test('assertNeverStage throws on an unhandled stage outcome', () => {
  assert.throws(
    () => primitives.assertNeverStage({ kind: 'unknown' } as never),
    /intra-tenant-rbac: unhandled stage outcome \{"kind":"unknown"\}/,
  )
})
