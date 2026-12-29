/**
 * Run spend-cap presets: one domain table (quick $10 / standard $25 / deep $50), the default derived
 * from `standard`, the zero-dependency CLI mirror pinned equal, and `kovo scan --budget` parsing.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { budgetPresets, defaultBudgetUsd } from '../src/domain/primitives.ts'
import { newRun } from '../src/domain/project-inputs.ts'

const ROOT = resolve(import.meta.dirname, '..')
const load = (rel: string): Promise<any> =>
  import(pathToFileURL(join(ROOT, 'packages', 'cli', rel)).href)
const runs = await load('src/runs.mjs')
const { runCli } = await load('src/cli.mjs')

async function cli(argv: string[]) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: {},
    homedir: join(tmpdir(), 'kovo-budget-test-nonexistent-home'),
    readTextFile: (path: string) => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
    sleep: async () => {},
    stdout: (s: string) => (stdout += s),
    stderr: (s: string) => (stderr += s),
  })
  return { code, stdout, stderr }
}

test('the preset table is quick $10, standard $25, deep $50 and the run default is standard', () => {
  assert.deepEqual({ ...budgetPresets }, { quick: 10, standard: 25, deep: 50 })
  assert.equal(defaultBudgetUsd, budgetPresets.standard)
  const parsed = newRun.parse({
    requestId: crypto.randomUUID(),
    projectId: crypto.randomUUID(),
    goal: 'g',
  })
  assert.equal(parsed.budgetUsd, budgetPresets.standard)
})

test('the CLI mirror of the preset table equals the domain table', () => {
  assert.deepEqual({ ...runs.BUDGET_PRESETS }, { ...budgetPresets })
  assert.deepEqual(Object.keys(runs.BUDGET_PRESETS), Object.keys(budgetPresets), 'same order')
})

test('resolveScanBudget: presets, custom USD, and the standard default', () => {
  assert.deepEqual(runs.resolveScanBudget({}), { kind: 'preset', preset: 'standard', usd: 25 })
  assert.deepEqual(runs.resolveScanBudget({ budget: 'quick' }), {
    kind: 'preset',
    preset: 'quick',
    usd: 10,
  })
  assert.deepEqual(runs.resolveScanBudget({ budget: 'deep' }), {
    kind: 'preset',
    preset: 'deep',
    usd: 50,
  })
  assert.deepEqual(runs.resolveScanBudget({ 'budget-usd': '7.5' }), {
    kind: 'custom',
    preset: null,
    usd: 7.5,
  })
  assert.throws(
    () => runs.resolveScanBudget({ budget: 'toString' }),
    (e: any) => e.exitCode === 8,
  )
})

test('kovo scan: --budget with --budget-usd, or an unknown preset, is a usage error (exit 8)', async () => {
  const both = await cli([
    'scan',
    '--origin',
    'http://t.test',
    '--budget',
    'quick',
    '--budget-usd',
    '5',
    '--token',
    'a'.repeat(64),
  ])
  assert.equal(both.code, 8)
  assert.match(both.stderr, /either --budget <preset> or --budget-usd <n>, not both/)
  const unknown = await cli([
    'scan',
    '--origin',
    'http://t.test',
    '--budget',
    'huge',
    '--token',
    'a'.repeat(64),
  ])
  assert.equal(unknown.code, 8)
  assert.match(unknown.stderr, /--budget must be one of quick\|standard\|deep/)
  assert.match(
    (await cli(['scan', '--help'])).stdout,
    /--budget <preset> +Spend cap: quick \(\$10\), standard \(\$25, default\) or deep \(\$50\)/,
  )
})

test('the install guide tells the user the cap before the first scan and how to change it', () => {
  const guide = readFileSync(join(ROOT, 'docs', 'llms-install', 'guide.md'), 'utf8')
  assert.ok(
    guide.includes(
      '"Kovo will spend at most $25 on OpenRouter for this scan; say quick ($10) or deep ($50) to change it."',
    ),
  )
  assert.ok(guide.includes('`--budget quick|standard|deep`'))
  // The dashboard chips are labelled by dollar amount only (BUDGET_CHIPS in ProjectNewRunSheet.tsx).
  assert.ok(guide.includes('pick the matching `$10`, `$25` or `$50` budget chip'))
})
