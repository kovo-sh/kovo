/**
 * Zero-contention per-oracle module foundation (`scripts/gen-oracle-module-index.mts`, `oracle-module-dispatch.ts`):
 * the committed index is fresh, a brand-new `oracles/<id>/{spec,settle}.ts` module auto-registers with zero hand edits
 * and settles through the dispatch table, every ambiguous module layout fails closed, the zero-contention registry check
 * gates index drift, and the merge train regenerates both outputs. A built-in route row `oracles/<canonical>.route.ts`
 * is listed in `GENERATED_ROUTE_SPECS` at its `menuRank` (duplicate / non-literal ranks fail closed). A flat route
 * settlement `oracles/<name>.settle.ts` (beside a flat `*.variant.ts` and a companion helper directory) is listed in
 * `GENERATED_ROUTE_SETTLEMENTS` under its snake_case arm and settles that arm ahead of the built-in handler; invalid
 * route settlements, key collisions and stray files fail closed. Real-process, hermetic, < 5s.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { GENERATED_JSON_REGISTRY } from '../scripts/lib/merge-train-regen-registry.mts'
import { ZERO_CONTENTION_KINDS } from '../scripts/lib/zero-contention-kinds.mts'
import type { ArmedSettlementTable } from '../src/server/verify/coding-prove/auto-armer/engine.ts'
import type {
  ResolvedAutoArmerPlan,
  SettlementArm,
} from '../src/server/verify/coding-prove/auto-armer/types.ts'
import type {
  OracleModuleSettle,
  OracleModuleSpec,
  RouteSettle,
  RouteSettlementIndex,
} from '../src/server/verify/coding-prove/oracle-module-contract.ts'
import {
  compileOracleModuleTable,
  resolveOracleModule,
} from '../src/server/verify/coding-prove/oracle-module-dispatch.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { armRouteSettlements } from '../src/server/verify/coding-prove/route-settlement-dispatch.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const GEN = join(REPO, 'scripts', 'gen-oracle-module-index.mts')
const ZC_CHECK = join(REPO, 'scripts', 'check-zero-contention-registries.ts')
const ORACLES_REL = 'src/server/verify/coding-prove/oracles'
const SPECS_REL = `${ORACLES_REL}/generated-oracle-specs.ts`
const SETTLEMENTS_REL = `${ORACLES_REL}/generated-oracle-settlements.ts`
/** The runtime import closure of the committed route rows (so a temp root can load the generated index). */
const ROUTE_ROW_DEPS = [
  // The settlement-kind vocabulary the zero-contention route-branch ratchet reads (`SETTLEMENT_KINDS`).
  'oracle-spec-compile.ts',
  'oracle-spec-row-helpers.ts',
  'oracle-spec-authz-rows.ts',
  'oracle-spec-session-lifecycle-rows.ts',
  'oracle-spec-recipe-copy.ts',
].map(f => `src/server/verify/coding-prove/${f}`)

type Run = { status: number | null; stdout: string; stderr: string }

function run(script: string, args: readonly string[]): Run {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_GATE_BASE_REF
  const r = spawnSync(process.execPath, [script, ...args], {
    encoding: 'utf8',
    env,
    timeout: 30_000,
  })
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}

/** A temp repo root holding a copy of the committed oracles directory (plus `extra` repo files). */
function tempRoot(t: TestContext, extra: readonly string[] = []): string {
  const root = mkdtempSync(join(tmpdir(), 'oracle-modules-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  cpSync(join(REPO, ORACLES_REL), join(root, ORACLES_REL), { recursive: true })
  for (const rel of [...ROUTE_ROW_DEPS, ...extra]) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    cpSync(join(REPO, rel), join(root, rel))
  }
  return root
}

/**
 * Drop the committed flat route settlements (`<name>.settle.ts` / `<name>.variant.ts` and their companion helper
 * directories) from a temp root, so a fixture that loads the regenerated settlement index imports only its own
 * modules (a real route settlement's runtime closure lives outside the copied oracles tree).
 */
function stripRouteSettlements(root: string): void {
  const dir = join(root, ORACLES_REL)
  const flat = (name: string) => name.endsWith('.settle.ts') || name.endsWith('.variant.ts')
  const companions = new Set(
    readdirSync(dir)
      .filter(flat)
      .map(name => name.replace(/\.(?:settle|variant)\.ts$/, '')),
  )
  for (const name of readdirSync(dir)) {
    const companionDir = companions.has(name) && !existsSync(join(dir, name, 'spec.ts'))
    if (flat(name) || companionDir) rmSync(join(dir, name), { recursive: true, force: true })
  }
}

function writeModule(root: string, id: string, files: { spec?: string; settle?: string }): void {
  const dir = join(root, ORACLES_REL, id)
  mkdirSync(dir, { recursive: true })
  if (files.spec !== undefined) writeFileSync(join(dir, 'spec.ts'), files.spec)
  if (files.settle !== undefined) writeFileSync(join(dir, 'settle.ts'), files.settle)
}

const specFile = (canonical: string, aliases: string): string =>
  [
    "import type { OracleModuleSpec } from '../../oracle-module-contract.ts'",
    '',
    `export const spec: OracleModuleSpec = { canonicalName: '${canonical}', aliases: ${aliases} }`,
    '',
  ].join('\n')

const settleFile = (marker: string): string =>
  [
    "import type { OracleModuleSettle } from '../../oracle-module-contract.ts'",
    '',
    `export const settle = (async () => ({ marker: '${marker}' })) as unknown as OracleModuleSettle`,
    '',
  ].join('\n')

const routeSpecFile = (canonical: string, rank: string): string =>
  [
    "import type { RouteRow } from '../oracle-spec-row-helpers.ts'",
    '',
    'export const spec: RouteRow = {',
    `  menuRank: ${rank},`,
    `  route: ['${canonical}', 'terminal', 'fixture_class'],`,
    "  personas: 'any',",
    "  summary: 'Fixture route.',",
    "  modes: [{ spec: 'fixture_dialect probe | | probe', ex: 'await kovo.http(a.id, \\'/fixture-a\\')' }],",
    '}',
    '',
  ].join('\n')

const routeSettleFile = (marker: string): string =>
  [
    "import type { RouteSettle } from '../oracle-module-contract.ts'",
    '',
    `export const settle = (async () => ({ marker: '${marker}' })) as unknown as RouteSettle`,
    '',
  ].join('\n')

const read = (root: string, rel: string): string => readFileSync(join(root, rel), 'utf8')

/** Write `files` (oracles-relative path -> text) under a temp root's oracles directory. */
function writeOracleFiles(root: string, files: Readonly<Record<string, string>>): void {
  for (const [rel, text] of Object.entries(files)) {
    const path = join(root, ORACLES_REL, rel)
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, text)
  }
}

describe('per-oracle module index', () => {
  it('--check passes on the committed tree', () => {
    const r = run(GEN, ['--check'])
    assert.equal(r.status, 0, r.stderr)
    assert.ok(r.stdout.includes('oracle-module-index: PASS'), r.stdout)
  })

  it('auto-registers a new module with zero hand edits and settles it through the dispatch table', async t => {
    const root = tempRoot(t)
    stripRouteSettlements(root)
    writeModule(root, 'fixture_alpha', {
      spec: specFile('fixture_alpha', "['fixture_alpha_alt']"),
      settle: settleFile('alpha'),
    })
    const stale = run(GEN, ['--root', root, '--check'])
    assert.equal(stale.status, 1)
    for (const rel of [SPECS_REL, SETTLEMENTS_REL])
      assert.ok(stale.stderr.includes(`${rel} is stale`), stale.stderr)
    const moduleSpec = read(root, `${ORACLES_REL}/fixture_alpha/spec.ts`)
    assert.equal(run(GEN, ['--root', root, '--write']).status, 0)
    assert.equal(read(root, `${ORACLES_REL}/fixture_alpha/spec.ts`), moduleSpec)
    assert.equal(run(GEN, ['--root', root, '--check']).status, 0)

    const specs = (await import(pathToFileURL(join(root, SPECS_REL)).href)) as {
      GENERATED_ORACLE_SPECS: Record<string, OracleModuleSpec>
    }
    const settlements = (await import(pathToFileURL(join(root, SETTLEMENTS_REL)).href)) as {
      GENERATED_ORACLE_SETTLEMENTS: Record<string, OracleModuleSettle>
    }
    assert.deepEqual(Object.keys(specs.GENERATED_ORACLE_SPECS), ['fixture_alpha'])
    assert.deepEqual(Object.keys(settlements.GENERATED_ORACLE_SETTLEMENTS), ['fixture_alpha'])
    const table = compileOracleModuleTable(
      specs.GENERATED_ORACLE_SPECS,
      settlements.GENERATED_ORACLE_SETTLEMENTS,
      () => false,
    )
    assert.deepEqual([...table.keys()], ['fixture_alpha', 'fixture_alpha_alt'])
    const viaAlias = table.get('fixture_alpha_alt')!
    assert.equal(viaAlias.id, 'fixture_alpha')
    assert.deepEqual(await viaAlias.settle(...([] as unknown as Parameters<OracleModuleSettle>)), {
      marker: 'alpha',
    })
  })

  it('lists a new route spec at its menuRank with zero hand edits', async t => {
    const root = tempRoot(t)
    const committed = (await import(pathToFileURL(join(REPO, SPECS_REL)).href)) as {
      GENERATED_ROUTE_SPECS: Record<string, { readonly menuRank: number }>
    }
    const before = Object.keys(committed.GENERATED_ROUTE_SPECS)
    const ranks = before.map(id => committed.GENERATED_ROUTE_SPECS[id]!.menuRank)
    assert.deepEqual(
      ranks,
      [...ranks].sort((a, b) => a - b),
      'committed route specs are in menuRank order',
    )
    writeFileSync(
      join(root, ORACLES_REL, 'fixture_route.route.ts'),
      routeSpecFile('fixture_route', String(ranks[0]! + 1)),
    )
    assert.equal(run(GEN, ['--root', root, '--check']).status, 1)
    assert.equal(run(GEN, ['--root', root, '--write']).status, 0)
    assert.equal(run(GEN, ['--root', root, '--check']).status, 0)
    assert.equal(read(root, SETTLEMENTS_REL), read(REPO, SETTLEMENTS_REL))
    const specs = (await import(pathToFileURL(join(root, SPECS_REL)).href)) as {
      GENERATED_ROUTE_SPECS: Record<string, { readonly route: readonly string[] }>
    }
    assert.deepEqual(Object.keys(specs.GENERATED_ROUTE_SPECS), [
      before[0],
      'fixture_route',
      ...before.slice(1),
    ])
    assert.equal(specs.GENERATED_ROUTE_SPECS.fixture_route!.route[0], 'fixture_route')
  })

  it('auto-registers a flat route settlement under its snake_case arm and leaves the spec index untouched', async t => {
    const root = tempRoot(t)
    stripRouteSettlements(root)
    const committedSpecs = read(root, SPECS_REL)
    writeOracleFiles(root, {
      'header-contract.settle.ts': routeSettleFile('flat'),
      'header-contract.variant.ts': 'export const variant = 1\n',
      'header-contract/claims.obligation.ts': 'export const obligation = 1\n',
      'header-contract/strict.variant.ts': 'export const variant = 2\n',
      'header-contract/owner-binding.ts': 'export const binding = 1\n',
      'header-contract/reject-notes.ts': 'export const notes = 1\n',
    })
    const stale = run(GEN, ['--root', root, '--check'])
    assert.equal(stale.status, 1, stale.stderr)
    assert.ok(stale.stderr.includes(`${SETTLEMENTS_REL} is stale`), stale.stderr)
    const wrote = run(GEN, ['--root', root, '--write'])
    assert.equal(wrote.status, 0, wrote.stderr)
    assert.ok(wrote.stdout.includes('route settlements: header_contract'), wrote.stdout)
    assert.equal(run(GEN, ['--root', root, '--check']).status, 0)
    assert.equal(read(root, SPECS_REL), committedSpecs, 'GENERATED_ORACLE_SPECS stays untouched')

    const settlements = (await import(pathToFileURL(join(root, SETTLEMENTS_REL)).href)) as {
      GENERATED_ORACLE_SETTLEMENTS: Record<string, OracleModuleSettle>
      GENERATED_ROUTE_SETTLEMENTS: RouteSettlementIndex
    }
    assert.deepEqual(Object.keys(settlements.GENERATED_ORACLE_SETTLEMENTS), [])
    const index = settlements.GENERATED_ROUTE_SETTLEMENTS
    assert.deepEqual(Object.keys(index), ['header_contract'])

    // The flat module settles its arm (counted per arm); the table holds exactly the indexed arms + `unrouted`.
    const counted: string[] = []
    const table: ArmedSettlementTable<Promise<unknown>> = armRouteSettlements(
      index,
      async () => ({ unrouted: true }),
      (settle: RouteSettle, plan) =>
        settle({ plan } as unknown as Parameters<RouteSettle>[0]) as Promise<unknown>,
      name => counted.push(name),
    )
    const plan = (arm: SettlementArm) =>
      ({ route: { settlement: arm } }) as unknown as ResolvedAutoArmerPlan
    assert.deepEqual(Object.keys(table).sort(), ['header_contract', 'unrouted'])
    assert.deepEqual(await table.header_contract(plan('header_contract')), { marker: 'flat' })
    assert.deepEqual(counted, ['coding_prove.route_settlement.dispatched.header_contract'])
  })

  it('fails closed on every ambiguous module layout and never writes the index', t => {
    const root = tempRoot(t)
    const committed = [read(root, SPECS_REL), read(root, SETTLEMENTS_REL)]
    writeModule(root, 'no_settle', { spec: specFile('no_settle', '[]') })
    writeModule(root, 'renamed', { spec: specFile('other_name', '[]'), settle: settleFile('r') })
    writeModule(root, 'dup_a', {
      spec: specFile('dup_a', "['shared_name']"),
      settle: settleFile('a'),
    })
    writeModule(root, 'dup_b', {
      spec: specFile('dup_b', "['shared_name']"),
      settle: settleFile('b'),
    })
    writeModule(root, 'Upper', { spec: specFile('Upper', '[]'), settle: settleFile('u') })
    writeModule(root, 'computed', {
      spec: specFile('computed', 'ALIASES'),
      settle: settleFile('c'),
    })
    writeModule(root, 'bad_settle', {
      spec: specFile('bad_settle', '[]'),
      settle: 'export function settle() {}\n',
    })
    writeFileSync(join(root, ORACLES_REL, 'stray-helper.ts'), 'export const x = 1\n')
    const oracles = join(root, ORACLES_REL)
    writeFileSync(join(oracles, 'rank_twin_a.route.ts'), routeSpecFile('rank_twin_a', '100001'))
    writeFileSync(join(oracles, 'rank_twin_b.route.ts'), routeSpecFile('rank_twin_b', '100001'))
    writeFileSync(join(oracles, 'rank_computed.route.ts'), routeSpecFile('rank_computed', 'RANK'))
    writeFileSync(join(oracles, 'Upper_route.route.ts'), routeSpecFile('Upper_route', '100002'))
    writeFileSync(join(oracles, 'dup_a.route.ts'), routeSpecFile('dup_a', '100003'))
    writeOracleFiles(root, {
      'no-const.settle.ts': 'export function settle() {}\n',
      'dup-a.settle.ts': routeSettleFile('dup'),
      'twin-key.settle.ts': routeSettleFile('t1'),
      'twin_key.settle.ts': routeSettleFile('t2'),
      'Bad-Name.settle.ts': routeSettleFile('b'),
      '-lead.variant.ts': 'export const v = 1\n',
      'helped.settle.ts': routeSettleFile('h'),
      'helped/stray.ts': 'export const x = 1\n',
      'orphan_helpers/claims.obligation.ts': 'export const o = 1\n',
    })
    for (const mode of ['--check', '--write']) {
      const r = run(GEN, ['--root', root, mode])
      assert.equal(r.status, 1, mode)
      for (const want of [
        `${ORACLES_REL}/no_settle: missing settle.ts`,
        `${ORACLES_REL}/renamed/spec.ts: \`canonicalName\` must be the string literal 'renamed'`,
        "oracle name 'shared_name' is claimed by both module dup_a and module dup_b",
        `${ORACLES_REL}/Upper: module directory is not a lowercase`,
        `${ORACLES_REL}/computed/spec.ts: \`aliases\` must be an array literal`,
        `${ORACLES_REL}/bad_settle/settle.ts: expected exactly one top-level \`export const settle\``,
        `${ORACLES_REL}/stray-helper.ts: not a module directory`,
        'menuRank 100001 is claimed by both route spec rank_twin_a and rank_twin_b',
        `${ORACLES_REL}/rank_computed.route.ts: \`menuRank\` must be a non-negative integer literal`,
        `${ORACLES_REL}/Upper_route.route.ts: route spec is not a file named`,
        "oracle name 'dup_a' is both a route spec and a module name",
        `${ORACLES_REL}/no-const.settle.ts: expected exactly one top-level \`export const settle\`, found 0`,
        "route settlement key 'dup_a' (dup-a.settle.ts) duplicates oracle name 'dup_a' of module dup_a",
        "route settlement key 'twin_key' is claimed by both twin-key.settle.ts and twin_key.settle.ts",
        `${ORACLES_REL}/Bad-Name.settle.ts: not a file named <lowercase [a-z][a-z0-9_-]* name>.settle.ts`,
        `${ORACLES_REL}/-lead.variant.ts: not a file named <lowercase [a-z][a-z0-9_-]* name>.variant.ts`,
        `${ORACLES_REL}/helped/stray.ts: not a helper file`,
        `${ORACLES_REL}/orphan_helpers: missing spec.ts`,
      ])
        assert.ok(r.stderr.includes(want), `${mode} missing "${want}":\n${r.stderr}`)
    }
    assert.deepEqual([read(root, SPECS_REL), read(root, SETTLEMENTS_REL)], committed)
    assert.equal(run(GEN, ['--root', root, '--bogus']).status, 2)
  })
})

describe('per-oracle module dispatch', () => {
  const settle = (async () => {
    throw new Error('never settled')
  }) as unknown as OracleModuleSettle

  it('leaves an unclaimed unrouted name to the terminal fallback without counting it', () => {
    const counted: string[] = []
    const r = resolveOracleModule('no_such_oracle_module', name => counted.push(name))
    assert.deepEqual(r, { kind: 'unclaimed' })
    assert.deepEqual(counted, [])
  })

  it('throws at load when a module name is already a built-in route or misses its settlement', () => {
    const builtIn = (name: string): boolean => resolveOracleRoute(name) !== null
    const shadow = { canonicalName: 'shadow', aliases: ['cross_tenant_read'] }
    assert.throws(
      () => compileOracleModuleTable({ shadow }, { shadow: settle }, builtIn),
      /claims cross_tenant_read, already a built-in route/,
    )
    const lone = { canonicalName: 'lone', aliases: [] }
    assert.throws(
      () => compileOracleModuleTable({ lone }, {}, builtIn),
      /lone has no generated settlement/,
    )
    assert.throws(
      () => compileOracleModuleTable({}, { lone: settle }, builtIn),
      /lone has no generated spec/,
    )
  })
})

describe('zero-contention wiring', () => {
  it('the registry check fails closed on a stale per-oracle index and names the generator', t => {
    const root = tempRoot(t, [
      'tests/kernel-parity-pin.test.ts',
      'src/server/verify/coding-prove/prove-host-settlement.ts',
      'scripts/legacy-oracle-freeze.json',
      'scripts/gen-oracle-module-index.mts',
      'scripts/static-invariants/no-script-bloat.mts',
      'scripts/lib/static-check-spawn-meter.mts',
    ])
    assert.equal(run(ZC_CHECK, ['--root', root]).status, 0)
    writeModule(root, 'fixture_beta', {
      spec: specFile('fixture_beta', '[]'),
      settle: settleFile('b'),
    })
    const r = run(ZC_CHECK, ['--root', root, '--json'])
    assert.equal(r.status, 1, r.stdout)
    const report = JSON.parse(r.stderr) as {
      generatedIndexes: { id: string; status: string; check: { kind: string } }[]
    }
    assert.deepEqual(
      report.generatedIndexes.map(g => [g.id, g.status, g.check.kind]),
      [['oracle-modules', 'checked', 'drift']],
    )
    const text = run(ZC_CHECK, ['--root', root]).stderr
    assert.ok(text.includes(`FAIL oracle-modules ${SPECS_REL} is stale`), text)
    assert.ok(text.includes('node scripts/gen-oracle-module-index.mts --write'), text)
  })

  it('the retired prove-host arm table stays absent: re-declaring its anchor fails closed', t => {
    const hub = 'src/server/verify/coding-prove/prove-host-settlement.ts'
    const root = tempRoot(t, [
      'tests/kernel-parity-pin.test.ts',
      hub,
      'scripts/legacy-oracle-freeze.json',
      'scripts/gen-oracle-module-index.mts',
      'scripts/static-invariants/no-script-bloat.mts',
      'scripts/lib/static-check-spawn-meter.mts',
    ])
    const clean = run(ZC_CHECK, ['--root', root, '--json'])
    assert.equal(clean.status, 0, clean.stderr)
    const ok = (JSON.parse(clean.stdout) as { reports: { id: string; status: string }[] }).reports
    assert.deepEqual(
      ok.filter(r => r.id === 'prove-host-settlement-arms').map(r => r.status),
      ['ok'],
    )
    writeFileSync(join(root, hub), `${read(root, hub)}\nconst settlementArms = { terminal: 1 }\n`)
    const r = run(ZC_CHECK, ['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(r.stderr.includes('FAIL prove-host-settlement-arms 1/0'), r.stderr)
    assert.ok(r.stderr.includes('the retired hub `settlementArms` is declared again'), r.stderr)
  })

  it('the merge train regenerates every per-oracle index output from the discovery root', () => {
    const [kind] = ZERO_CONTENTION_KINDS
    assert.ok(kind)
    assert.deepEqual(kind.outputs, [SPECS_REL, SETTLEMENTS_REL])
    for (const path of kind.outputs) {
      const row = GENERATED_JSON_REGISTRY.find(r => r.path === path)
      assert.ok(row, `${path} has a merge-train regen row`)
      const res = row.resolution
      assert.equal(res.kind, 'regen')
      if (res.kind !== 'regen') continue
      assert.deepEqual(res.regen.argv.slice(-2), ['scripts/gen-oracle-module-index.mts', '--write'])
      assert.deepEqual(res.regen.host.writes, kind.outputs)
      assert.deepEqual(res.inputs, [ORACLES_REL])
      assert.equal(res.baseReset, 'none')
      assert.deepEqual(row.check.argv.slice(-2), ['scripts/gen-oracle-module-index.mts', '--check'])
    }
  })
})
