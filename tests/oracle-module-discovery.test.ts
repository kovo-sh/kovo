/**
 * Zero-contention per-oracle module foundation (`scripts/gen-oracle-module-index.mts`, `oracle-module-dispatch.ts`):
 * the committed index is fresh, a brand-new `oracles/<id>/{spec,settle}.ts` module auto-registers with zero hand edits
 * and settles through the dispatch table, every ambiguous module layout fails closed, the zero-contention registry check
 * gates index drift, and the merge train regenerates both outputs. Real-process, hermetic, < 5s.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { GENERATED_JSON_REGISTRY } from '../scripts/lib/merge-train-regen-registry.mts'
import { ZERO_CONTENTION_KINDS } from '../scripts/lib/zero-contention-kinds.mts'
import type {
  OracleModuleSettle,
  OracleModuleSpec,
} from '../src/server/verify/coding-prove/oracle-module-contract.ts'
import {
  compileOracleModuleTable,
  resolveOracleModule,
} from '../src/server/verify/coding-prove/oracle-module-dispatch.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const GEN = join(REPO, 'scripts', 'gen-oracle-module-index.mts')
const ZC_CHECK = join(REPO, 'scripts', 'check-zero-contention-registries.ts')
const ORACLES_REL = 'src/server/verify/coding-prove/oracles'
const SPECS_REL = `${ORACLES_REL}/generated-oracle-specs.ts`
const SETTLEMENTS_REL = `${ORACLES_REL}/generated-oracle-settlements.ts`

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
  for (const rel of extra) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    cpSync(join(REPO, rel), join(root, rel))
  }
  return root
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

const read = (root: string, rel: string): string => readFileSync(join(root, rel), 'utf8')

describe('per-oracle module index', () => {
  it('--check passes on the committed tree', () => {
    const r = run(GEN, ['--check'])
    assert.equal(r.status, 0, r.stderr)
    assert.ok(r.stdout.includes('oracle-module-index: PASS'), r.stdout)
  })

  it('auto-registers a new module with zero hand edits and settles it through the dispatch table', async t => {
    const root = tempRoot(t)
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
