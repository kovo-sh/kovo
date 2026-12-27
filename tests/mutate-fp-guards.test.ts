/**
 * Mutation operators of `scripts/mutate-fp-guards.mts`: every operator yields parseable mutants, and the real runner
 * (spawned against a synthetic fixture repo) reports an untested fail-open guard as a survivor with its location,
 * operator and diff, kills every mutant of the same guard once its suite covers it, and expands directory and default
 * targets. Runner mechanics (red baseline, `--dry-run`, scratch cleanup): `fp-guard-mutation-runner.test.ts`.
 */
import { after, before, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'mutate-fp-guards.mts',
)

const OPERATORS = [
  'equality-invert',
  'if-negate',
  'drop-guard-return',
  'negation-flip',
  'connector-flip',
  'relational-boundary',
  'status-boundary',
  'predicate-quantifier',
  'null-guard-drop',
]

const ALL_OPERATORS = `export function gate(s: number, xs: ({ ok: boolean } | null)[], open: boolean): boolean {
  if (s === 401) return false
  if (!open) return false
  const success = s >= 200 && s < 300
  const mirrored = 400 <= s || 500 > s
  const refused = !success || mirrored
  return refused ? open : xs.some(x => x !== null && !x.ok) || xs.every(x => x === null || x.ok)
}
`

/** The `alg_none` baseline shape: an unreadable (null) reading is skipped, so the guard fails open on it. */
const FAIL_OPEN = `export interface Reading { readonly signed: boolean }
export const baselineGap = (readings: readonly (Reading | null)[]): string | null =>
  readings.some(r => r !== null && !r.signed) ? 'baseline_unsigned' : null
`
const suite = (cases: string): string => `import { test } from 'node:test'
import assert from 'node:assert/strict'
import { baselineGap } from '../src/fail-open.ts'

test('baseline readings', () => {
${cases}})
`
const WEAK_CASES = `  assert.equal(baselineGap([{ signed: true }]), null)
  assert.equal(baselineGap([{ signed: false }]), 'baseline_unsigned')
`
const FULL_CASES = `${WEAK_CASES}  assert.equal(baselineGap([{ signed: true }, { signed: false }]), 'baseline_unsigned')
  assert.equal(baselineGap([null]), null)
`

interface Mutant {
  readonly id: string
  readonly file: string
  readonly line: number
  readonly column: number
  readonly operator: string
  readonly original: string
  readonly replacement: string
}
interface Report {
  readonly summary: Readonly<Record<'selected' | 'killed' | 'survived' | 'uncovered', number>>
  readonly mutants: readonly (Mutant & {
    readonly outcome: { readonly kind: string }
    readonly diff: string
  })[]
}
interface Plan {
  readonly selected: number
  readonly plans: readonly {
    readonly file: string
    readonly tests: readonly string[]
    readonly mutants: readonly Mutant[]
  }[]
}

let base = ''
let repo = ''

before(() => {
  base = mkdtempSync(join(tmpdir(), 'mutate-fp-guards-test-'))
  repo = join(base, 'repo')
  for (const d of ['src', 'suites']) mkdirSync(join(repo, d), { recursive: true })
  writeFileSync(join(repo, 'package.json'), '{ "type": "module" }\n')
  writeFileSync(join(repo, 'src', 'fail-open.ts'), FAIL_OPEN)
  writeFileSync(join(repo, 'src', 'all.ts'), ALL_OPERATORS)
  writeFileSync(join(repo, 'src', 'types.d.ts'), 'export declare const x: number\n')
  writeFileSync(join(repo, 'suites', 'weak.test.ts'), suite(WEAK_CASES))
  writeFileSync(join(repo, 'suites', 'full.test.ts'), suite(FULL_CASES))
  execFileSync('git', ['init', '--quiet', repo])
})

after(() => rmSync(base, { recursive: true, force: true }))

function run(t: TestContext, root: string, ...args: string[]) {
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_TMPDIR: mkdtempSync(join(base, 'tmp-')) }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_FAST_TEST_JOBS
  return spawnAsync(t, process.execPath, [SCRIPT, '--root', root, ...args], {
    cwd: base,
    env,
    signal: t.signal,
  })
}

/** Splices a reported mutant into `text` at its reported 1-based line and column. */
function splice(text: string, m: Mutant): string {
  const lines = text.split('\n')
  const start = lines.slice(0, m.line - 1).reduce((n, l) => n + l.length + 1, m.column - 1)
  assert.ok(text.startsWith(m.original, start), `${m.id} points at its original text`)
  return text.slice(0, start) + m.replacement + text.slice(start + m.original.length)
}

describe('fp-guard mutation operators (real process)', () => {
  async function dryRun(t: TestContext): Promise<readonly Mutant[]> {
    const args = ['--target', 'src/all.ts', '--test', 'suites/full.test.ts', '--dry-run', '--json']
    const r = await run(t, repo, ...args)
    assert.equal(r.status, 0, r.stderr)
    return (JSON.parse(r.stdout) as Plan).plans.flatMap(p => p.mutants)
  }

  it('every operator has a site, and every mutant parses, differs and has a unique id', async t => {
    const mutants = await dryRun(t)
    assert.deepEqual(new Set(mutants.map(m => m.operator)), new Set(OPERATORS))
    assert.equal(new Set(mutants.map(m => m.id)).size, mutants.length)
    for (const m of mutants) {
      const mutated = splice(ALL_OPERATORS, m)
      assert.notEqual(mutated, ALL_OPERATORS, m.id)
      assert.doesNotThrow(() => stripTypeScriptTypes(mutated), m.id)
    }
  })

  it('rewrites each site as documented', async t => {
    const mutants = await dryRun(t)
    const edits = (operator: string): string[] =>
      mutants.filter(m => m.operator === operator).map(m => `${m.original} -> ${m.replacement}`)
    assert.deepEqual(edits('connector-flip'), [
      '&& -> ||',
      '|| -> &&',
      '|| -> &&',
      '&& -> ||',
      '|| -> &&',
      '|| -> &&',
    ])
    assert.deepEqual(edits('relational-boundary'), ['>= -> >', '< -> <=', '<= -> <', '> -> >='])
    assert.deepEqual(edits('status-boundary'), [
      '401 -> 402',
      '200 -> 199',
      '300 -> 299',
      '400 -> 399',
      '500 -> 499',
    ])
    assert.deepEqual(edits('predicate-quantifier'), ['some -> every', 'every -> some'])
    assert.deepEqual(edits('null-guard-drop'), ['x !== null -> true', 'x === null -> false'])
    const negations = edits('negation-flip')
    for (const e of [
      '!success -> !!success',
      'mirrored -> !(mirrored)',
      '!x.ok -> !!x.ok',
      'x.ok -> !(x.ok)',
    ])
      assert.ok(negations.includes(e), `${e} in ${negations.join(', ')}`)
    assert.ok(!negations.includes('!open -> !!open'), '`if (!open)` belongs to if-negate alone')
  })
})

describe('mutate-fp-guards operators (real process)', { concurrency: true }, () => {
  const target = ['--target', 'src/fail-open.ts']

  it('reports an untested fail-open guard with its location, operator and diff', async t => {
    const args = [...target, '--test', 'suites/weak.test.ts']
    const [json, text] = await Promise.all([run(t, repo, ...args, '--json'), run(t, repo, ...args)])
    assert.equal(json.status, 1, json.stderr)
    const report = JSON.parse(json.stdout) as Report
    const survivors = report.mutants.filter(m => m.outcome.kind === 'survived')
    assert.deepEqual(
      survivors.map(m => `${m.file}:${m.line} ${m.operator}`),
      ['src/fail-open.ts:3 predicate-quantifier', 'src/fail-open.ts:3 null-guard-drop'],
    )
    const diff = [
      '@@ -3,1 +3,1 @@',
      "-  readings.some(r => r !== null && !r.signed) ? 'baseline_unsigned' : null",
      "+  readings.some(r => true && !r.signed) ? 'baseline_unsigned' : null",
    ].join('\n')
    assert.equal(survivors[1]?.diff, diff)
    assert.equal(text.status, 1, text.stderr)
    assert.ok(
      text.stdout.includes(`survived src/fail-open.ts:3:22 [null-guard-drop]\n${diff}\n`),
      text.stdout,
    )
    assert.equal(readFileSync(join(repo, 'src', 'fail-open.ts'), 'utf8'), FAIL_OPEN)
  })

  it('kills every mutant of the same guard once its suite covers it', async t => {
    const r = await run(t, repo, ...target, '--test', 'suites/full.test.ts', '--json')
    assert.equal(r.status, 0, r.stdout + r.stderr)
    const { summary } = JSON.parse(r.stdout) as Report
    assert.ok(summary.selected > 0)
    assert.equal(summary.killed, summary.selected)
  })

  it('expands a directory target, and fails closed when a default target is missing', async t => {
    const [dir, none] = await Promise.all([
      run(t, repo, '--target', 'src', '--dry-run', '--json'),
      run(t, repo, '--dry-run'),
    ])
    assert.equal(dir.status, 0, dir.stderr)
    const plan = JSON.parse(dir.stdout) as Plan
    assert.deepEqual(
      plan.plans.map(p => p.file),
      ['src/all.ts', 'src/fail-open.ts'],
    )
    assert.equal(none.status, 2)
    assert.match(none.stderr, /default target \S+ matches nothing/)
  })

  it('maps a module split behind a re-export facade to the tests of the facade', async t => {
    const root = join(base, 'facade')
    const files = {
      'src/impl.ts': FAIL_OPEN,
      'src/fail-open.ts': "export { baselineGap } from './impl.ts'\n",
      // Code of its own makes an importer a hop: its tests are not direct tests of the module.
      'src/caller.ts':
        "import { baselineGap } from './impl.ts'\nexport const gap = baselineGap([])\n",
      // A facade in another directory is a hub, so it is a hop too.
      'hub/index.ts': "export { baselineGap } from '../src/impl.ts'\n",
      'tests/hub.test.ts': "import { baselineGap } from '../hub/index.ts'\nvoid baselineGap\n",
      'tests/facade.test.ts': suite(FULL_CASES),
      'tests/caller.test.ts': "import { gap } from '../src/caller.ts'\nvoid gap\n",
    }
    for (const [f, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, f)), { recursive: true })
      writeFileSync(join(root, f), text)
    }
    execFileSync('git', ['init', '--quiet', root])
    const [one, two] = await Promise.all([
      run(t, root, '--target', 'src/impl.ts', '--dry-run', '--json'),
      run(t, root, '--target', 'src/impl.ts', '--hops', '2', '--dry-run', '--json'),
    ])
    const testsOf = (r: { stdout: string }) => (JSON.parse(r.stdout) as Plan).plans[0]?.tests
    assert.equal(one.status, 0, one.stderr)
    assert.deepEqual(testsOf(one), ['tests/facade.test.ts'])
    assert.equal(two.status, 0, two.stderr)
    assert.deepEqual(testsOf(two), [
      'tests/caller.test.ts',
      'tests/facade.test.ts',
      'tests/hub.test.ts',
    ])
  })

  it('sweeps the kernel, proof kernel, broker admission and HMAC custody by default', async t => {
    const guards = [
      'src/server/verify/policy-corroboration/guard.ts',
      'src/server/kernel/causal/adapters/gate.ts',
      'src/server/proof-kernel/binding.ts',
      'src/server/boundary/transport/broker-admission-helpers.ts',
      'src/server/boundary/transport/broker-admission.ts',
      'src/server/host-fact-hmac.ts',
    ]
    const root = join(base, 'default-targets')
    for (const f of [...guards, 'src/server/boundary/transport/unrelated.ts']) {
      mkdirSync(dirname(join(root, f)), { recursive: true })
      writeFileSync(join(root, f), FAIL_OPEN)
    }
    execFileSync('git', ['init', '--quiet', root])
    const r = await run(t, root, '--dry-run', '--json', '--test', 'src/server/host-fact-hmac.ts')
    assert.equal(r.status, 0, r.stderr)
    const plan = JSON.parse(r.stdout) as Plan
    assert.deepEqual(
      plan.plans.map(p => p.file),
      guards,
    )
  })
})
