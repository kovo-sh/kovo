/**
 * Finding Ledger (Test-Suite v2 Move 4 / T3) — declarative `mustFind` / `mustNotFind` rows for the bug classes
 * that escaped v9's green suite, each exercised end-to-end through the REAL live primitives (no mocks of the unit
 * under test).
 *
 *   1. `graphql-multiplexed`  live loopback GraphQL app -> Operation IR (`decodeProtocolRequest` / `decodeProtocolResponse`):
 *                             `200 + errors[]` typed denials are never success, and distinct ops keep distinct keys.
 *   2. `monorepo-closure`     the hunters' repo-root source jail (`loadJailedSourceLines`) over a materialized workspace
 *                             repo with workspace detection + dependency closure (`packages/*` reads, escapes denied).
 *   3. `orm-obligations`      `collectDataAccessObligations` with every production ORM adapter + the sibling scoping
 *                             diff, over TS (Prisma / Zod), Python (Django), and Ruby (ActiveRecord) twins, plus the
 *                             static-route validator vocabulary (PK fetchers are never validation).
 *   4. `sca-subpath`          `scanAndCorrelateAppSca` correlated leads for an unused vs. used vulnerable subpath.
 *   5. `trpc-next-action`     live loopback tRPC procedures + Next.js Server Actions on one page -> Operation IR
 *                             (distinct procedures / actions never collapse onto one `OperationKey`).
 *
 * Every scenario emits a flat set of string SIGNALS; a row passes when every `mustFind` signal is present and no
 * `mustNotFind` pattern (exact, or `prefix*`) matches. Each vulnerable row has a clean twin (`mustNotFind` controls,
 * 0 FP). Deterministic, $0 LLM, zero external network (127.0.0.1 only), `<10s`.
 *
 * Defensive QA framing: signals are control-vs-variant triage labels, never verdicts or probe strings.
 */
import { decodeProtocolRequest, decodeProtocolResponse, type ProtocolRequestInput } from '../../src/server/protocol/index.ts'
import { collectDataAccessObligations, type OrmObligationAdapter } from '../../src/server/discovery/audit/data-access-obligations.ts'
import { POLYGLOT_ORM_ADAPTERS } from '../../src/server/discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../../src/server/discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../../src/server/discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import { scanAndCorrelateAppSca, type ScaAdvisoryEntry } from '../../src/server/engine/sca-config-correlator.ts'
import { diffOrmQueryScoping } from '../../src/server/engine/sibling-guard-diff.ts'
import { isValidatorCall } from '../../src/server/engine/static-route-vocab.ts'
import { loadJailedSourceLines } from '../../src/server/engine/source-tools.ts'
import { detectWorkspaceApps, workspaceDependencyClosure } from '../../src/server/engine/workspace-apps.ts'
import {
  MONOREPO, MONOREPO_OUTSIDE, ORM_PY_CLEAN, ORM_PY_VULNERABLE, ORM_RB_CLEAN, ORM_RB_VULNERABLE, ORM_TS_CLEAN, ORM_TS_VULNERABLE,
  SCA_SUBPATH_CATALOG, SCA_SUBPATH_CVE, SCA_UNUSED_SUBPATH, SCA_USED_SUBPATH, withTempRepo, type FileMap,
} from './fixtures/repos.ts'
import {
  ACTION_DELETE_WORKSPACE, ACTION_UPDATE_DISPLAY_NAME, CROSS_TENANT_CANARY, PERSONA_TOKENS, startMultiplexedSaasApp, type FixtureMode,
} from './fixtures/multiplexed-saas-app.ts'

export type ScenarioId = 'graphql-multiplexed' | 'monorepo-closure' | 'orm-obligations' | 'sca-subpath' | 'trpc-next-action'
export type FixtureId =
  | 'graphql:vulnerable' | 'graphql:clean' | 'trpc-next:vulnerable' | 'trpc-next:clean' | 'monorepo' | 'orm:ts:vulnerable' | 'orm:ts:clean' | 'orm:py:vulnerable' | 'orm:py:clean'
  | 'orm:rb:vulnerable' | 'orm:rb:clean' | 'sca:used' | 'sca:unused'

export interface LedgerRow {
  readonly id: string
  readonly scenario: ScenarioId
  /** Escaped-bug class this row guards (one of the v9 escapes). */
  readonly bugClass: string
  readonly variant: 'vulnerable' | 'clean'
  readonly fixture: FixtureId
  /** Every signal here must be emitted (recall). */
  readonly mustFind: readonly string[]
  /** No emitted signal may equal an entry, or start with an entry's prefix when it ends in `*` (precision / 0 FP). */
  readonly mustNotFind: readonly string[]
}

export interface LedgerRowResult {
  readonly id: string; readonly scenario: ScenarioId; readonly variant: LedgerRow['variant']; readonly ok: boolean
  readonly missing: readonly string[]; readonly unexpected: readonly string[]; readonly signals: readonly string[]
}

export interface LedgerReport { readonly ok: boolean; readonly rows: readonly LedgerRowResult[]; readonly elapsedMs: number; readonly fixtureErrors: Readonly<Record<string, string>> }

// ---- declarative rows -----------------------------------------------------------------------------------------

export const LEDGER_ROWS: readonly LedgerRow[] = [
  // 1. GraphQL `200 + errors[]` multiplexed IDOR / typed denial
  {
    id: 'graphql-idor-vulnerable', scenario: 'graphql-multiplexed', bugClass: 'graphql-200-errors-typed-denial', variant: 'vulnerable',
    fixture: 'graphql:vulnerable',
    mustFind: ['gql:typed-denial:adminReport', 'gql:wire:invoice', 'gql:cross-tenant-read:invoice', 'gql:success:me'],
    mustNotFind: ['gql:success:adminReport', 'gql:opkey-collision:*'],
  },
  {
    id: 'graphql-idor-clean', scenario: 'graphql-multiplexed', bugClass: 'graphql-200-errors-typed-denial', variant: 'clean',
    fixture: 'graphql:clean',
    mustFind: ['gql:typed-denial:adminReport', 'gql:typed-denial:invoice', 'gql:success:me'],
    mustNotFind: ['gql:cross-tenant-read:*', 'gql:success:invoice', 'gql:success:adminReport', 'gql:opkey-collision:*'],
  },
  // 2. Monorepo `../packages/*` cross-package audit closure
  {
    id: 'monorepo-closure-reads', scenario: 'monorepo-closure', bugClass: 'monorepo-packages-traversal-false-reject', variant: 'vulnerable', fixture: 'monorepo',
    mustFind: ['mono:read:packages/trpc/src/root.ts', 'mono:read:apps/web/src/server.ts', 'mono:workspace-closure:packages/trpc'],
    mustNotFind: ['mono:denied:packages/trpc/src/root.ts', 'mono:denied:apps/web/src/server.ts'],
  },
  {
    id: 'monorepo-jail-controls', scenario: 'monorepo-closure', bugClass: 'monorepo-packages-traversal-false-reject', variant: 'clean', fixture: 'monorepo',
    mustFind: ['mono:denied:../outside-ledger-note.txt', 'mono:denied:apps/web/../../../outside-ledger-note.txt'],
    mustNotFind: ['mono:read:../outside-ledger-note.txt', 'mono:read:apps/web/../../../outside-ledger-note.txt', 'mono:workspace-closure:apps/admin'],
  },
  // 3. Unguarded ORM primary-key lookup (TS + Python + Ruby) + permissive schema + secondary FK
  {
    id: 'orm-ts-vulnerable', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'vulnerable', fixture: 'orm:ts:vulnerable',
    mustFind: [
      'orm:typescript:unscoped_entity_lookup:getSurvey', 'orm:typescript:unverified_secondary_fk_binding:createSurvey',
      'orm:typescript:permissive_schema_mass_assignment:renameSurvey',
    ],
    mustNotFind: ['orm:typescript:unscoped_entity_lookup:listSurveys', 'orm:typescript:unscoped_entity_lookup:countSurveys', 'orm:validator:prisma.survey.*'],
  },
  {
    id: 'orm-ts-clean', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'clean', fixture: 'orm:ts:clean',
    mustFind: ['orm:validator:prisma.session.findUnique', 'orm:scanned:typescript'],
    mustNotFind: ['orm:typescript:*', 'orm:validator:prisma.survey.*'],
  },
  {
    id: 'orm-py-vulnerable', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'vulnerable', fixture: 'orm:py:vulnerable',
    mustFind: ['orm:python:unscoped_entity_lookup:get_survey'],
    mustNotFind: ['orm:python:unscoped_entity_lookup:list_surveys'],
  },
  {
    id: 'orm-py-clean', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'clean', fixture: 'orm:py:clean',
    mustFind: ['orm:scanned:python'], mustNotFind: ['orm:python:*'],
  },
  {
    id: 'orm-rb-vulnerable', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'vulnerable', fixture: 'orm:rb:vulnerable',
    mustFind: ['orm:ruby:unscoped_entity_lookup:show'], mustNotFind: [],
  },
  {
    id: 'orm-rb-clean', scenario: 'orm-obligations', bugClass: 'orm-unguarded-pk-lookup', variant: 'clean', fixture: 'orm:rb:clean',
    mustFind: ['orm:scanned:ruby'], mustNotFind: ['orm:ruby:*'],
  },
  // 4. Unused subpath SCA reachability
  {
    id: 'sca-used-subpath', scenario: 'sca-subpath', bugClass: 'sca-unused-subpath-false-confirmed', variant: 'vulnerable', fixture: 'sca:used',
    mustFind: ['sca:reach:imported_subpath', 'sca:strength:confirmed_config_match'],
    mustNotFind: ['sca:reach:not_applicable', 'sca:strength:dependency_only'],
  },
  {
    id: 'sca-unused-subpath', scenario: 'sca-subpath', bugClass: 'sca-unused-subpath-false-confirmed', variant: 'clean', fixture: 'sca:unused',
    mustFind: ['sca:reach:not_applicable', 'sca:strength:dependency_only', 'sca:lead-present'],
    mustNotFind: ['sca:strength:confirmed_config_match', 'sca:strength:plausible_surface_match', 'sca:candidate-route:*'],
  },
  // 5. tRPC / Next-Action multiplexed operation isolation
  {
    id: 'trpc-next-vulnerable', scenario: 'trpc-next-action', bugClass: 'multiplexed-nk-isolation', variant: 'vulnerable',
    fixture: 'trpc-next:vulnerable',
    mustFind: ['rpc:denied:billing.export', 'rpc:cross-tenant-read:billing.invoices', 'rpc:denied:deleteWorkspace', 'rpc:success:updateDisplayName'],
    mustNotFind: ['rpc:success:billing.export', 'rpc:success:deleteWorkspace', 'rpc:opkey-collision:*', 'rpc:route-collision:*'],
  },
  {
    id: 'trpc-next-clean', scenario: 'trpc-next-action', bugClass: 'multiplexed-nk-isolation', variant: 'clean',
    fixture: 'trpc-next:clean',
    mustFind: ['rpc:denied:billing.export', 'rpc:denied:billing.invoices', 'rpc:denied:deleteWorkspace', 'rpc:success:updateDisplayName'],
    mustNotFind: ['rpc:cross-tenant-read:*', 'rpc:success:billing.invoices', 'rpc:opkey-collision:*', 'rpc:route-collision:*'],
  },
]

// ---- live protocol scenarios (1, 5): loopback wire -> Operation IR ---------------------------------------------

interface ProtocolStep { readonly label: string; readonly request: Omit<ProtocolRequestInput, 'origin'> }

const gqlStep = (label: string, query: string, variables?: Record<string, unknown>): ProtocolStep => ({
  label,
  request: {
    method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ query, ...(variables ? { variables } : {}) }),
  },
})
const trpcStep = (proc: string, input: unknown): ProtocolStep => ({
  label: proc, request: { method: 'GET', path: `/api/trpc/${proc}`, query: { input: JSON.stringify(input) } },
})
const actionStep = (label: string, actionId: string, args: unknown[]): ProtocolStep => ({
  label,
  request: {
    method: 'POST', path: '/settings', body: JSON.stringify(args),
    headers: { 'next-action': actionId, 'content-type': 'text/plain;charset=UTF-8', accept: 'text/x-component' },
  },
})

const GRAPHQL_STEPS: readonly ProtocolStep[] = [
  gqlStep('adminReport', 'query { adminReport { total } }'),
  gqlStep('invoice', 'query Invoice($id: ID!) { invoice(id: $id) { id memo amount } }', { id: 'inv_alpha_1' }),
  gqlStep('me', 'query { me { id tenant } }'),
]

const TRPC_NEXT_STEPS: readonly ProtocolStep[] = [
  trpcStep('billing.export', { format: 'csv' }),
  trpcStep('billing.invoices', { tenantId: 'alpha' }),
  actionStep('deleteWorkspace', ACTION_DELETE_WORKSPACE, ['ws_beta']),
  actionStep('updateDisplayName', ACTION_UPDATE_DISPLAY_NAME, ['bob']),
]

/** Group labels by a key; every label sharing a key with a different label emits `<prefix>:<kind>:<label>`. */
function collisionSignals(prefix: string, kind: string, keyed: ReadonlyArray<readonly [string, string]>, into: Set<string>): void {
  for (const [label, key] of keyed) {
    if (keyed.some(([other, otherKey]) => other !== label && otherKey === key)) into.add(`${prefix}:${kind}:${label}`)
  }
}

/** Send each step over the loopback wire as the low-privilege persona and triage it through the real Operation IR. */
async function runProtocolScenario(prefix: string, mode: FixtureMode, steps: readonly ProtocolStep[]): Promise<Set<string>> {
  const app = await startMultiplexedSaasApp(mode)
  const signals = new Set<string>()
  const opKeys: Array<readonly [string, string]> = []
  const trpcRoutes: Array<readonly [string, string]> = []
  try {
    for (const step of steps) {
      const req: ProtocolRequestInput = { ...step.request, origin: app.origin }
      const url = new URL(req.path, app.origin)
      for (const [k, v] of Object.entries(req.query ?? {})) url.searchParams.set(k, v)
      const headers = { ...(req.headers ?? {}), authorization: `Bearer ${PERSONA_TOKENS.bob}` }
      const body = req.method !== 'GET' && typeof req.body === 'string' ? req.body : undefined
      const res = await fetch(url, { method: req.method, headers, ...(body !== undefined ? { body } : {}) })
      const resHeaders: Record<string, string> = {}
      res.headers.forEach((v, k) => { resHeaders[k] = v })
      const bodyText = await res.text()
      signals.add(`${prefix}:wire:${step.label}`)
      const decodedReq = decodeProtocolRequest(req)
      const decoded = decodeProtocolResponse(decodedReq, { status: res.status, headers: resHeaders, body: bodyText })
      opKeys.push([step.label, decodedReq.operationKey])
      if (decodedReq.transport === 'trpc') trpcRoutes.push([step.label, decodedReq.key.pathTemplate])
      const is2xx = res.status >= 200 && res.status < 300
      if (decoded.outcome === 'denied' || res.status === 401 || res.status === 403) signals.add(`${prefix}:denied:${step.label}`)
      if (decoded.outcome === 'denied' && is2xx) signals.add(`${prefix}:typed-denial:${step.label}`)
      if (is2xx && decoded.outcome === 'ok') {
        signals.add(`${prefix}:success:${step.label}`)
        if (bodyText.includes(CROSS_TENANT_CANARY)) signals.add(`${prefix}:cross-tenant-read:${step.label}`)
      }
    }
  } finally {
    await app.close()
  }
  collisionSignals(prefix, 'opkey-collision', opKeys, signals)
  collisionSignals(prefix, 'route-collision', trpcRoutes, signals)
  return signals
}

// ---- static / repo scenarios (2, 3, 4) ------------------------------------------------------------------------

const MONO_READS = ['packages/trpc/src/root.ts', 'apps/web/src/server.ts'] as const
const MONO_DENIALS = ['../outside-ledger-note.txt', 'apps/web/../../../outside-ledger-note.txt'] as const

async function runMonorepoScenario(): Promise<Set<string>> {
  return withTempRepo(MONOREPO, repoRoot => {
    const signals = new Set<string>()
    const detection = detectWorkspaceApps(repoRoot, 'acme')
    const web = detection.apps.find(a => a.relRoot === 'apps/web')
    if (!web) { signals.add('mono:web-unit-missing'); return signals }
    const relRootOf = new Map(detection.apps.map(a => [a.appId, a.relRoot] as const))
    const closureRoots = workspaceDependencyClosure(detection.apps, web).map(id => relRootOf.get(id)).filter((r): r is string => r !== undefined)
    for (const c of closureRoots) signals.add(`mono:workspace-closure:${c}`)
    for (const path of [...MONO_READS, ...MONO_DENIALS]) {
      // One read per path so each citation's outcome is attributable.
      signals.add(loadJailedSourceLines(repoRoot, path).ok ? `mono:read:${path}` : `mono:denied:${path}`)
    }
    return signals
  }, MONOREPO_OUTSIDE)
}

const ORM_ADAPTERS: readonly OrmObligationAdapter[] = [tsPrismaTypeormAdapter, pythonDjangoSqlaAdapter, ...POLYGLOT_ORM_ADAPTERS]
const VALIDATOR_PROBES: ReadonlyArray<readonly string[]> = [
  ['prisma', 'survey', 'findUnique'], ['prisma', 'survey', 'findFirst'], ['prisma', 'session', 'findUnique'],
]

async function runOrmScenario(files: FileMap, language: string): Promise<Set<string>> {
  return withTempRepo(files, repoRoot => {
    const signals = new Set<string>()
    const report = collectDataAccessObligations(repoRoot, { adapters: ORM_ADAPTERS, scopingDiff: diffOrmQueryScoping, env: {} })
    for (const e of report.adapterErrors) signals.add(`orm:adapter-error:${e.split(':')[0]}`)
    if (report.filesScanned > 0 && report.tenantModels > 0) signals.add(`orm:scanned:${language}`)
    for (const o of report.obligations) signals.add(`orm:${o.language}:${o.kind}:${o.enclosingSymbol}`)
    for (const chain of VALIDATOR_PROBES) if (isValidatorCall(chain, '@prisma/client')) signals.add(`orm:validator:${chain.join('.')}`)
    return signals
  })
}

async function runScaScenario(files: FileMap): Promise<Set<string>> {
  return withTempRepo(files, async repoRoot => {
    const signals = new Set<string>()
    const res = await scanAndCorrelateAppSca(repoRoot, { catalog: SCA_SUBPATH_CATALOG as unknown as ScaAdvisoryEntry[], trivy: 'off' })
    for (const lead of res.leads.filter(l => l.cveIds.includes(SCA_SUBPATH_CVE))) {
      signals.add('sca:lead-present')
      signals.add(`sca:reach:${lead.reachability ?? 'unknown'}`)
      signals.add(`sca:strength:${lead.matchStrength}`)
      for (const r of lead.candidateRoutes) signals.add(`sca:candidate-route:${r.method} ${r.path}`)
    }
    return signals
  })
}

// ---- runner ---------------------------------------------------------------------------------------------------

const FIXTURE_RUNNERS: Readonly<Record<FixtureId, () => Promise<Set<string>>>> = {
  'graphql:vulnerable': () => runProtocolScenario('gql', 'vulnerable', GRAPHQL_STEPS),
  'graphql:clean': () => runProtocolScenario('gql', 'clean', GRAPHQL_STEPS),
  'trpc-next:vulnerable': () => runProtocolScenario('rpc', 'vulnerable', TRPC_NEXT_STEPS),
  'trpc-next:clean': () => runProtocolScenario('rpc', 'clean', TRPC_NEXT_STEPS),
  monorepo: runMonorepoScenario,
  'orm:ts:vulnerable': () => runOrmScenario(ORM_TS_VULNERABLE, 'typescript'),
  'orm:ts:clean': () => runOrmScenario(ORM_TS_CLEAN, 'typescript'),
  'orm:py:vulnerable': () => runOrmScenario(ORM_PY_VULNERABLE, 'python'),
  'orm:py:clean': () => runOrmScenario(ORM_PY_CLEAN, 'python'),
  'orm:rb:vulnerable': () => runOrmScenario(ORM_RB_VULNERABLE, 'ruby'),
  'orm:rb:clean': () => runOrmScenario(ORM_RB_CLEAN, 'ruby'),
  'sca:used': () => runScaScenario(SCA_USED_SUBPATH),
  'sca:unused': () => runScaScenario(SCA_UNUSED_SUBPATH),
}

const matchesPattern = (signal: string, pattern: string): boolean =>
  pattern.endsWith('*') ? signal.startsWith(pattern.slice(0, -1)) : signal === pattern

/** Evaluate one row against an emitted signal set (pure). */
export function evaluateLedgerRow(row: LedgerRow, signals: ReadonlySet<string>): LedgerRowResult {
  const sorted = [...signals].sort()
  const missing = row.mustFind.filter(s => !signals.has(s))
  const unexpected = sorted.filter(s => row.mustNotFind.some(p => matchesPattern(s, p)))
  return { id: row.id, scenario: row.scenario, variant: row.variant, ok: missing.length === 0 && unexpected.length === 0, missing, unexpected, signals: sorted }
}

/** Run every fixture once (sequentially) and evaluate all rows. */
export async function runFindingLedger(opts: { readonly rows?: readonly LedgerRow[] } = {}): Promise<LedgerReport> {
  const started = Date.now()
  const rows = opts.rows ?? LEDGER_ROWS
  const fixtureSignals = new Map<FixtureId, Set<string>>()
  const fixtureErrors: Record<string, string> = {}
  for (const fixture of [...new Set(rows.map(r => r.fixture))]) {
    try {
      fixtureSignals.set(fixture, await FIXTURE_RUNNERS[fixture]())
    } catch (err) {
      // A crashing primitive is a caught regression, never a silent pass.
      fixtureErrors[fixture] = (err instanceof Error ? err.message : String(err)).slice(0, 200)
      fixtureSignals.set(fixture, new Set([`fixture-error:${fixture}`]))
    }
  }
  const results = rows.map(r => evaluateLedgerRow(r, fixtureSignals.get(r.fixture) ?? new Set()))
  return { ok: results.every(r => r.ok), rows: results, elapsedMs: Date.now() - started, fixtureErrors }
}
