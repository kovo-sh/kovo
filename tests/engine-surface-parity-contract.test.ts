/**
 * Engine surface-parity contract (`SHIFT-LEFT-VERTICAL-LADDER: a`, AGENTS.md *One shared runtime spine*).
 *
 * The three coding-swarm engines (`minimal`, `high-coord`, `accelerated`) may differ only in coordination topology:
 * static-asset filtering, operation-protocol classification, route-family identity, and the 1-call model route
 * triage all come from the shared spine (`core/discovery/harvest-route-class.ts`, `core/coverage/obligation-priority.ts`,
 * `core/coverage/llm-route-triage.ts`). This file feeds one realistic multi-protocol template set plus one
 * deterministic triage reply through every engine's real ordering entry point and asserts identical surface
 * decisions; it also walks the experiment engines' TypeScript AST to reject hand-rolled static-asset / protocol
 * classifiers that would let the engines drift apart. Hermetic, `$0`, well under 5s.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

import { hasStaticAssetExtension } from '../src/server/core/discovery/harvest-route-class.ts'
import {
  detectOperationProtocol,
  extractRouteFamily,
  orderObligationsByDiversity,
  wireTemplateIdentity,
  type FamilyPriorityRanks,
} from '../src/server/core/coverage/obligation-priority.ts'
import { buildAdvisorySurfaceMap } from '../src/server/engine/coding-swarm/advisory-surface-map.ts'
import {
  applyLlmRouteTriage,
  buildCompactRouteCatalog,
} from '../src/server/core/coverage/llm-route-triage.ts'
import type {
  CoverageObligation,
  RuntimeWireTemplate,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { prioritizeSurface } from '../src/server/experiments/coding-swarm-high-coord/surface-priority.ts'
import { stratifyOps } from '../src/server/experiments/coding-swarm-accelerated/surface-priority.ts'
import {
  seedSurface,
  triageSeededSurface,
  type SeederRuntime,
} from '../src/server/experiments/coding-swarm-accelerated/surface-seeder.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

// ---- shared fixture ------------------------------------------------------------------------------------------

const STATIC_CHUNK = '/_next/static/chunks/main.js'
const ACTION_A = 'next-action:aaa'
const ACTION_B = 'next-action:bbb'

/** One realistic multi-protocol surface: a build chunk, a REST collection, 2 same-page Server Actions, 1 GraphQL op. */
const TEMPLATES: readonly RuntimeWireTemplate[] = [
  { method: 'GET', pathTemplate: STATIC_CHUNK },
  { method: 'GET', pathTemplate: '/api/v1/items' },
  { method: 'POST', pathTemplate: `/environments/env1/surveys#${ACTION_A}`, opId: ACTION_A },
  { method: 'POST', pathTemplate: `/environments/env1/surveys#${ACTION_B}`, opId: ACTION_B },
  { method: 'POST', pathTemplate: '/graphql#gql:query:items', opId: 'gql:query:items' },
]

const REST_FAMILY = '/api/v1/items'
const ACTION_FAMILY = '/environments/env1/surveys#next-action'
const GQL_FAMILY = '/graphql#graphql'
/**
 * Deterministic triage reply. The top-ranked family is the unparameterized REST collection read, which no engine's
 * structural (`--no-llm`) order places first (mutating RPC ops lead) — so the rank map, not structure, must move it.
 */
const RANKED_FAMILIES = [REST_FAMILY, ACTION_FAMILY, GQL_FAMILY]
const TRIAGE_REPLY = JSON.stringify({ rankedFamilies: RANKED_FAMILIES })

/**
 * opId-only variant (vault / seed rows: `{ pathTemplate: '/graphql', opId: 'gql:...' }`): the multiplexed operations
 * carry their protocol opId ONLY in `opId`, never as a `#<opId>` path suffix. The triage ranks the GraphQL family
 * first, so an engine that keys a family without its opId (collapsing it into `/graphql` / the page family) misses
 * the rank and leads with the REST row instead.
 */
const OPID_ONLY_TEMPLATES: readonly RuntimeWireTemplate[] = [
  { method: 'GET', pathTemplate: STATIC_CHUNK },
  { method: 'GET', pathTemplate: '/api/v1/items' },
  { method: 'POST', pathTemplate: '/environments/env1/surveys', opId: ACTION_A },
  { method: 'POST', pathTemplate: '/environments/env1/surveys', opId: ACTION_B },
  { method: 'POST', pathTemplate: '/graphql', opId: 'gql:query:items' },
]
const OPID_ONLY_RANKED = [GQL_FAMILY, ACTION_FAMILY, REST_FAMILY]
const OPID_ONLY_REPLY = JSON.stringify({ rankedFamilies: OPID_ONLY_RANKED })

interface Fixture {
  readonly templates: readonly RuntimeWireTemplate[]
  readonly reply: string
}
const PATH_SUFFIX_FIXTURE: Fixture = { templates: TEMPLATES, reply: TRIAGE_REPLY }
const OPID_ONLY_FIXTURE: Fixture = { templates: OPID_ONLY_TEMPLATES, reply: OPID_ONLY_REPLY }

const familyOf = (t: { readonly pathTemplate: string; readonly opId?: string }): string =>
  extractRouteFamily(t.pathTemplate, t.opId)
const protocolOpIds = (
  xs: readonly { readonly pathTemplate: string; readonly opId?: string }[],
): string[] =>
  xs
    .flatMap(t =>
      detectOperationProtocol(t.pathTemplate, t.opId) === 'next-action' ? [t.opId ?? ''] : [],
    )
    .sort()

// ---- engine drivers (each through its real ordering entry point) ---------------------------------------------

/** `minimal`: shared catalog + `applyLlmRouteTriage` on a rank-accepting coverage port, then the shared ledger order. */
async function minimalOrder(useRanks: boolean, fx: Fixture = PATH_SUFFIX_FIXTURE) {
  const pending: CoverageObligation[] = fx.templates
    .filter(t => !hasStaticAssetExtension(t.pathTemplate))
    .map((t, i) => ({
      origin: 'http://app.test',
      method: t.method,
      // The coverage ledger keys rows by wire identity (`METHOD path#<protocol opId>`).
      pathTemplate: wireTemplateIdentity(t).slice(t.method.length + 1),
      actorRole: 'member',
      oracleFamily: 'tenancy',
      paramOrBodyShapeHash: `h${i}`,
      key: `${t.method} ${t.pathTemplate}`,
      tier: 1,
      outcome: 'open',
      attempts: 0,
      lastReasonCode: null,
      receiptId: null,
    }))
  let ranks: FamilyPriorityRanks = new Map()
  const counters: string[] = []
  // Rank-accepting coverage port (the hosted completion gate's `FamilyRankSink` + frontier shape).
  const coverage = {
    frontier: () => ({ pending, blocked: [] }),
    setFamilyPriorityRanks: (r: FamilyPriorityRanks) => void (ranks = r),
  }
  if (useRanks) {
    await applyLlmRouteTriage({
      coverage,
      llm: { complete: async () => ({ text: fx.reply }) },
      counter: name => void counters.push(name),
    })
    assert.ok(
      counters.includes('route_triage.applied'),
      `minimal triage applied (${counters.join(',')})`,
    )
  }
  return { ordered: orderObligationsByDiversity(pending, pending, ranks), ranks }
}

/** `high-coord`: `prioritizeSurface` over the raw host templates with the shared triage ranking. */
async function highCoordOrder(useRanks: boolean, fx: Fixture = PATH_SUFFIX_FIXTURE) {
  const ranks = useRanks ? (await minimalOrder(true, fx)).ranks : new Map<string, number>()
  return prioritizeSurface(fx.templates, ranks)
}

function acceleratedRuntime(fx: Fixture): SeederRuntime {
  const runtime = {
    vault: { listTemplates: () => fx.templates, roleDenialCount: () => 0 },
    surface: { read: () => null },
    kernel: { listOracles: () => ['tenancy_canary', 'sqli_boolean'] },
    telemetry: { recordCounter: () => undefined, spendUsd: () => 0, elapsedSec: () => 0 },
    repo: null,
    personas: [],
  }
  return runtime as unknown as SeederRuntime
}

/** `accelerated`: `seedSurface` -> `triageSeededSurface` (shared 1-call triage) -> `stratifyOps` over every packet. */
async function acceleratedOrder(useRanks: boolean, fx: Fixture = PATH_SUFFIX_FIXTURE) {
  const rt = acceleratedRuntime(fx)
  const seeded = seedSurface(rt)
  const triaged = useRanks ? await triageSeededSurface(rt, async () => fx.reply, seeded) : seeded
  const ops = triaged.packets.flatMap(p => p.ops)
  return { triaged, ops, ordered: stratifyOps(ops, new Set(), triaged.familyPriorityRanks) }
}

// ---- behavioral parity ---------------------------------------------------------------------------------------

describe('engine surface parity: one shared spine, identical surface decisions in every engine', () => {
  test('shared catalog drops the build chunk and keeps both same-page Server Actions in one next-action family', () => {
    const catalog = buildCompactRouteCatalog(TEMPLATES)
    assert.deepEqual(
      catalog.map(e => [e.family, e.protocol]),
      [
        [REST_FAMILY, 'rest'],
        [ACTION_FAMILY, 'next-action'],
        [GQL_FAMILY, 'graphql'],
      ],
    )
    assert.deepEqual(catalog.find(e => e.family === ACTION_FAMILY)?.operationIds, [
      ACTION_A,
      ACTION_B,
    ])
  })

  test('minimal: static chunk dropped, both Server Actions kept, top-ranked family first', async () => {
    const { ordered, ranks } = await minimalOrder(true)
    assert.deepEqual([...ranks.keys()], RANKED_FAMILIES)
    assert.equal(
      ordered.some(o => o.pathTemplate === STATIC_CHUNK),
      false,
    )
    assert.deepEqual(
      ordered
        .filter(o => detectOperationProtocol(o.pathTemplate) === 'next-action')
        .map(o => o.pathTemplate)
        .sort(),
      [`/environments/env1/surveys#${ACTION_A}`, `/environments/env1/surveys#${ACTION_B}`],
    )
    assert.equal(familyOf(ordered[0]!), REST_FAMILY)
  })

  test('high-coord: static chunk dropped, both Server Actions kept as next-action, top-ranked family first', async () => {
    const ordered = await highCoordOrder(true)
    assert.equal(
      ordered.some(t => t.pathTemplate === STATIC_CHUNK),
      false,
    )
    assert.deepEqual(protocolOpIds(ordered), [ACTION_A, ACTION_B])
    assert.equal(familyOf(ordered[0]!), REST_FAMILY)
  })

  test('accelerated: static chunk dropped, both Server Actions seeded as next_action, top-ranked family first', async () => {
    const { triaged, ops, ordered } = await acceleratedOrder(true)
    assert.deepEqual([...triaged.familyPriorityRanks.keys()], RANKED_FAMILIES)
    assert.equal(
      ops.some(o => hasStaticAssetExtension(o.pathTemplate)),
      false,
    )
    assert.deepEqual(
      ops
        .filter(o => o.protocol === 'next_action')
        .map(o => o.opId)
        .sort(),
      [ACTION_A, ACTION_B],
    )
    assert.deepEqual(
      protocolOpIds(ops),
      [ACTION_A, ACTION_B],
      'shared detector agrees with the seeder enum',
    )
    assert.equal(familyOf(ordered[0]!), REST_FAMILY)
    for (const p of triaged.packets) {
      if (p.ops.some(o => familyOf(o) === REST_FAMILY))
        assert.equal(familyOf(p.ops[0]!), REST_FAMILY, p.area)
    }
  })

  test('all engines agree on the kept family set, and the rank map (not structure) leads with the REST family', async () => {
    const minimal = await minimalOrder(true)
    const high = await highCoordOrder(true)
    const accel = await acceleratedOrder(true)
    const families = (xs: readonly { readonly pathTemplate: string; readonly opId?: string }[]) =>
      [...new Set(xs.map(familyOf))].sort()
    const expected = [...RANKED_FAMILIES].sort()
    assert.deepEqual(families(minimal.ordered), expected)
    assert.deepEqual(families(high), expected)
    assert.deepEqual(families(accel.ops), expected)
    // Structural (`--no-llm`) tie-breaks are per-engine topology, but none leads with the unparameterized REST read:
    // the shared ranking, not structure, is what moves it first.
    assert.notEqual(familyOf((await minimalOrder(false)).ordered[0]!), REST_FAMILY)
    assert.notEqual(familyOf((await highCoordOrder(false))[0]!), REST_FAMILY)
    assert.notEqual(familyOf((await acceleratedOrder(false)).ordered[0]!), REST_FAMILY)
  })
})

describe('engine surface parity: opId-only multiplexed rows keep their triage rank in every engine', () => {
  const families = (xs: readonly { readonly pathTemplate: string; readonly opId?: string }[]) =>
    [...new Set(xs.map(familyOf))].sort()

  test('the fixture is opId-only: no multiplexed row carries a #<opId> path suffix', () => {
    for (const t of OPID_ONLY_TEMPLATES)
      assert.equal(t.pathTemplate.includes('#'), false, t.pathTemplate)
    assert.equal(extractRouteFamily('/graphql', 'gql:query:items'), GQL_FAMILY)
    assert.equal(extractRouteFamily('/environments/env1/surveys', ACTION_A), ACTION_FAMILY)
  })

  test('family keys re-key idempotently (focus families / board areas keep their #<protocol> marker)', () => {
    for (const family of [REST_FAMILY, ACTION_FAMILY, GQL_FAMILY]) {
      assert.equal(extractRouteFamily(family, undefined), family)
    }
  })

  test('minimal, high-coord, and accelerated agree on familyOf and lead with the top-ranked RPC family', async () => {
    const minimal = await minimalOrder(true, OPID_ONLY_FIXTURE)
    const high = await highCoordOrder(true, OPID_ONLY_FIXTURE)
    const accel = await acceleratedOrder(true, OPID_ONLY_FIXTURE)
    assert.deepEqual([...minimal.ranks.keys()], OPID_ONLY_RANKED)
    assert.deepEqual([...accel.triaged.familyPriorityRanks.keys()], OPID_ONLY_RANKED)
    const expected = [...OPID_ONLY_RANKED].sort()
    assert.deepEqual(families(minimal.ordered), expected)
    assert.deepEqual(families(high), expected)
    assert.deepEqual(families(accel.ops), expected)
    const tops = [minimal.ordered[0]!, high[0]!, accel.ordered[0]!].map(familyOf)
    assert.deepEqual(
      tops,
      [GQL_FAMILY, GQL_FAMILY, GQL_FAMILY],
      'top-ranked family in every engine',
    )
  })

  test('minimal advisory map ranks opId-only rows under their triage family and resolves RPC focus families', async () => {
    const { ranks } = await minimalOrder(true, OPID_ONLY_FIXTURE)
    const map = buildAdvisorySurfaceMap({
      wireTemplates: OPID_ONLY_TEMPLATES,
      familyPriorityRanks: ranks,
      suggestedFocusFamily: ACTION_FAMILY,
    })
    assert.deepEqual(
      map.families.map(f => [f.family, f.rank]),
      [
        [GQL_FAMILY, 0],
        [ACTION_FAMILY, 1],
        [REST_FAMILY, 2],
      ],
    )
    assert.equal(map.suggestedFocus?.family, ACTION_FAMILY)
    assert.deepEqual(map.suggestedFocus?.opIds, [ACTION_A, ACTION_B])
  })
})

// ---- static no-duplicate-classifier scan (TypeScript AST, comments ignored) ----------------------------------

/** Path tokens only the shared spine may classify: build-asset extensions / dirs and RPC protocol markers. */
const ASSET_DIR_RE = /_next|\/static\//i
const ASSET_EXTENSION_RE =
  /(?:^|[^a-z])(?:m?js|cjs|css|woff2?|ttf|otf|eot|png|jpe?g|gif|svg|ico|webp|avif)(?![a-z])/i
const PROTOCOL_TOKEN_RE = /next-action|next_action|graphql|\bgql:|trpc|jsonrpc/i
const PROBE_METHODS = new Set([
  'startsWith',
  'endsWith',
  'includes',
  'indexOf',
  'lastIndexOf',
  'match',
  'search',
  'test',
  'split',
])

interface ClassifierHit {
  readonly file: string
  readonly line: number
  readonly kind: 'regex' | 'string-probe'
}

/** Hand-rolled static-asset / protocol classifiers in one source file (regex literals, `new RegExp`, string probes). */
function findDuplicatedClassifiers(file: string, text: string): ClassifierHit[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const hits: ClassifierHit[] = []
  const hit = (node: ts.Node, kind: ClassifierHit['kind']) =>
    hits.push({ file, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1, kind })
  const classifies = (s: string) =>
    ASSET_DIR_RE.test(s) ||
    (s.includes('.') && ASSET_EXTENSION_RE.test(s)) ||
    PROTOCOL_TOKEN_RE.test(s)
  const visit = (node: ts.Node): void => {
    if (ts.isRegularExpressionLiteral(node) && classifies(node.text)) hit(node, 'regex')
    if (
      ts.isNewExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'RegExp'
    ) {
      const arg = node.arguments?.[0]
      if (arg && ts.isStringLiteralLike(arg) && classifies(arg.text)) hit(node, 'regex')
    }
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const arg = node.arguments[0]
      if (
        PROBE_METHODS.has(node.expression.name.text) &&
        arg &&
        ts.isStringLiteralLike(arg) &&
        classifies(arg.text)
      ) {
        hit(node, 'string-probe')
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return hits
}

/** Named imports from each shared-spine module, across one engine's files. */
function sharedImports(
  files: readonly { readonly file: string; readonly text: string }[],
): Set<string> {
  const names = new Set<string>()
  for (const { file, text } of files) {
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
    for (const stmt of sf.statements) {
      if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
      const spec = stmt.moduleSpecifier.text
      const shared =
        spec.endsWith('/core/discovery/harvest-route-class.ts') ||
        spec.endsWith('/core/coverage/obligation-priority.ts')
      const bindings = stmt.importClause?.namedBindings
      if (!shared || !bindings || !ts.isNamedImports(bindings)) continue
      for (const el of bindings.elements) names.add(el.name.text)
    }
  }
  return names
}

function engineSources(engineDir: string): { file: string; text: string }[] {
  const root = join(REPO_ROOT, 'src', 'server', 'experiments', engineDir)
  return readdirSync(root, { recursive: true, encoding: 'utf8' })
    .filter(f => f.endsWith('.ts'))
    .sort()
    .map(f => {
      const abs = join(root, f)
      return { file: relative(REPO_ROOT, abs), text: readFileSync(abs, 'utf8') }
    })
}

const ENGINE_DIRS = readdirSync(join(REPO_ROOT, 'src', 'server', 'experiments')).filter(d =>
  d.startsWith('coding-swarm-'),
)

describe('engine surface parity: experiment engines never duplicate shared classifiers', () => {
  test('the AST scan flags hand-rolled static-asset and protocol classifiers (detector is not vacuous)', () => {
    const dirty = [
      `const ASSET = /\\.(?:js|css|map)$/i`,
      `const BUNDLE = /\\.(js|mjs)$/`,
      `const isChunk = (p: string) => p.startsWith('/_next/static/')`,
      `const isAction = (id: string) => id.startsWith('next-action:')`,
      `const gql = new RegExp('/graphql$')`,
      `const trpc = (p: string) => p.includes('/trpc/')`,
    ].join('\n')
    assert.equal(findDuplicatedClassifiers('dirty.ts', dirty).length, 6)
    const clean = [
      `// comment mentioning _next/static and next-action: is ignored`,
      `const kind = op.protocol === 'next_action' ? 2 : 0`,
      `const MAP = { 'next-action': 'next_action' }`,
    ].join('\n')
    assert.deepEqual(findDuplicatedClassifiers('clean.ts', clean), [])
  })

  test('every experiment engine is discovered', () => {
    assert.deepEqual(ENGINE_DIRS.sort(), [
      'coding-swarm-accelerated',
      'coding-swarm-coord-v2',
      'coding-swarm-high-coord',
    ])
  })

  // coord-v2 orders no host surface (its LLM coordinator chooses areas from source): it must import no host
  // route-bucketing module at all, rather than the shared surface-ordering spine.
  test('coding-swarm-coord-v2: imports no host route-bucketing / obligation-claim module', () => {
    const bucketing = ['obligation-priority.ts', 'llm-route-triage.ts', 'host-coverage-ledger.ts']
    for (const { file, text } of engineSources('coding-swarm-coord-v2')) {
      const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
      for (const stmt of sf.statements) {
        if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
        const spec = stmt.moduleSpecifier.text
        assert.ok(!bucketing.some(m => spec.endsWith(`/${m}`)), `${file} imports ${spec}`)
      }
    }
  })

  for (const dir of ENGINE_DIRS) {
    test(`${dir}: zero hand-rolled static-asset / next-action / RPC protocol classifiers`, () => {
      const files = engineSources(dir)
      assert.ok(files.length > 0, `${dir} has TypeScript sources`)
      assert.deepEqual(
        files.flatMap(f => findDuplicatedClassifiers(f.file, f.text)),
        [],
      )
    })

    if (dir === 'coding-swarm-coord-v2') continue
    test(`${dir}: imports the shared static-asset classifier and route-family identity`, () => {
      const imported = sharedImports(engineSources(dir))
      for (const name of ['hasStaticAssetExtension', 'extractRouteFamily']) {
        assert.ok(imported.has(name), `${dir} imports ${name} from the shared spine`)
      }
    })
  }
})
