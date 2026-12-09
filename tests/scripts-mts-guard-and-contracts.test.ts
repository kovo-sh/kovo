/**
 * EXEC-WORKFLOW-TYPING-V2: the no-new-`.mjs` ratchet, the `tsconfig.scripts.json` checkJs ratchet (both spawned as
 * real processes), and the fail-closed `.mts` harness contracts (`scripts/lib/harness-contracts.mts`), including
 * the real `job-done` writer -> dispatcher reader round trip.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  isKovoRunProve,
  JOB_DONE_RESULT_SCHEMA,
  parseCellResultV1,
  parseJobDoneResultV1,
  PROVE_TOOL_NAMES,
} from '../scripts/lib/harness-contracts.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Fn = (...args: any[]) => any
const importMjs = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Record<string, any>
const { PROVE_TOOL_NAMES: COLLECT_PROVE_TOOL_NAMES } = await importMjs(
  'scripts/lib/recall-canary-collect.mjs',
)
const runJobDone = (await importMjs('scripts/lib/kovo-dispatch-results.mjs')).runJobDone as Fn
const NO_NEW_MJS = join(REPO_ROOT, 'scripts', 'check-no-new-mjs.mts')
const STRICT_SCOPE = join(REPO_ROOT, 'scripts', 'check-strict-scope.ts')
const tmps: string[] = []
after(() => {
  for (const d of tmps) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-mts-guard-'))
  tmps.push(d)
  return d
}
const run = (args: string[]) =>
  spawnSync(process.execPath, args, { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20_000 })

describe('check-no-new-mjs.mts (real process)', () => {
  it('passes on the repo: every scripts/**/*.mjs is in the legacy baseline', () => {
    const r = run([NO_NEW_MJS, '--json'])
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout)
    assert.equal(report.ok, true)
    assert.deepEqual(report.unexpected, [])
    const baseline = JSON.parse(
      readFileSync(join(REPO_ROOT, 'scripts', 'mjs-legacy-baseline.json'), 'utf8'),
    )
    assert.deepEqual(baseline.files, [...baseline.files].sort())
  })

  it('fails on an unexpected .mjs in a fixture root and --update-baseline refuses to admit it', () => {
    const root = tmp()
    mkdirSync(join(root, 'scripts', 'lib'), { recursive: true })
    mkdirSync(join(root, 'scripts', 'node_modules', 'dep'), { recursive: true })
    writeFileSync(join(root, 'scripts', 'old.mjs'), '')
    writeFileSync(join(root, 'scripts', 'lib', 'new-helper.mjs'), '')
    writeFileSync(join(root, 'scripts', 'lib', 'typed.mts'), '')
    writeFileSync(join(root, 'scripts', 'node_modules', 'dep', 'index.mjs'), '')
    const baselinePath = join(root, 'scripts', 'mjs-legacy-baseline.json')
    const baseline = {
      version: 1,
      generator: 'test',
      description: 'test',
      files: ['scripts/gone.mjs', 'scripts/old.mjs'],
    }
    writeFileSync(baselinePath, JSON.stringify(baseline))

    const bad = run([NO_NEW_MJS, '--root', root])
    assert.equal(bad.status, 1)
    assert.match(bad.stderr, /scripts\/lib\/new-helper\.mjs: new \.mjs file/)
    assert.doesNotMatch(bad.stderr, /index\.mjs|typed\.mts/)

    const refused = run([NO_NEW_MJS, '--root', root, '--update-baseline'])
    assert.equal(refused.status, 1)
    assert.match(refused.stderr, /--update-baseline refused/)
    assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).files, baseline.files)

    // Down-only: once the new file is gone, --update-baseline only drops the vanished entry.
    rmSync(join(root, 'scripts', 'lib', 'new-helper.mjs'))
    const shrunk = run([NO_NEW_MJS, '--root', root, '--update-baseline'])
    assert.equal(shrunk.status, 0, shrunk.stderr)
    assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).files, ['scripts/old.mjs'])
  })
})

describe('tsconfig.scripts.json checkJs ratchet (real process)', () => {
  it('check-strict-scope passes over the scripts lane against its baseline', () => {
    const r = run([
      STRICT_SCOPE,
      '--json',
      '--config',
      'tsconfig.scripts.json',
      '--baseline',
      'scripts/scripts-scope-baseline.json',
    ])
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout)
    assert.equal(report.ok, true)
    assert.deepEqual(report.regressions, [])
    assert.equal(
      report.counts['scripts/lib/harness-contracts.mts'] ?? 0,
      0,
      'the typed contracts stay diagnostic-free',
    )
  })
})

describe('parseJobDoneResultV1', () => {
  const good = {
    schema: JOB_DONE_RESULT_SCHEMA,
    stream: 's',
    node: 'local',
    exit: 0,
    detail: null,
    out: null,
    merge: { exit: 0, line: 'MERGED' },
    worktree: null,
    handoffPath: null,
    mergePending: true,
  }
  it('accepts a valid record from text or object', () => {
    assert.deepEqual(parseJobDoneResultV1(JSON.stringify(good)).value, good)
    assert.equal(parseJobDoneResultV1(good).ok, true)
  })
  it('fails closed on empty, torn, legacy, and off-contract files', () => {
    const cases: Array<[unknown, string]> = [
      ['', 'empty'],
      ['{"stream":"s","exi', 'invalid_json'],
      ['null', 'not_object'],
      [{ ...good, schema: undefined }, 'schema'],
      [{ ...good, exit: null }, 'exit'],
      [{ ...good, exit: 1.5 }, 'exit'],
      [{ ...good, detail: 3 }, 'detail'],
      [{ ...good, merge: { line: 'x' } }, 'merge'],
      [{ ...good, mergePending: 'yes' }, 'mergePending'],
    ]
    for (const [raw, reason] of cases) {
      const r = parseJobDoneResultV1(raw)
      assert.equal(r.ok, false, reason)
      assert.equal(r.value, null)
      if (!r.ok) assert.equal(r.reason, reason)
    }
  })
  it('round-trips the real job-done writer; a missing JOB_EXIT is exit 1, never null', async () => {
    const dir = tmp()
    const ctxFile = join(dir, 'ctx.json')
    writeFileSync(
      ctxFile,
      JSON.stringify({
        repoRoot: dir,
        resultsDir: dir,
        jobs: { j: { stream: 'j', mode: 'research' } },
      }),
    )
    const stderr = { write: () => true }
    await runJobDone(['--ctx', ctxFile], { env: { JOB_NAME: 'j', JOB_EXIT: '0' }, stderr })
    const ok = parseJobDoneResultV1(readFileSync(join(dir, 'j.json'), 'utf8'))
    assert.equal(ok.ok, true)
    assert.equal(ok.value?.exit, 0)
    await runJobDone(['--ctx', ctxFile], { env: { JOB_NAME: 'j' }, stderr })
    const missing = parseJobDoneResultV1(readFileSync(join(dir, 'j.json'), 'utf8'))
    assert.equal(missing.value?.exit, 1)
  })
})

describe('parseCellResultV1 (never coerces a missing count to 0)', () => {
  const cell = (role: string, result: unknown, extra: object = {}) => ({ role, result, ...extra })
  it('accepts well-formed app and twin cells and derives cleanTwinFp from the role', () => {
    assert.deepEqual(parseCellResultV1(cell('twin', { confirmedCount: 2, spendUsd: 0.5 })).value, {
      role: 'twin',
      confirmedCount: 2,
      cleanTwinFp: 2,
      spendUsd: 0.5,
    })
    assert.equal(
      parseCellResultV1(cell('app', { confirmedCount: 3, spendUsd: 0, cleanTwinFp: 0 })).value
        ?.cleanTwinFp,
      0,
    )
  })
  it('rejects missing / corrupt confirmedCount, cleanTwinFp, spendUsd and failed cells', () => {
    const cases: Array<[unknown, string]> = [
      [cell('twin', { spendUsd: 0 }), 'confirmedCount'],
      [cell('twin', { confirmedCount: 'NaN', spendUsd: 0 }), 'confirmedCount'],
      [cell('twin', { confirmedCount: Number.NaN, spendUsd: 0 }), 'confirmedCount'],
      [cell('twin', { confirmedCount: -1, spendUsd: 0 }), 'confirmedCount'],
      [cell('twin', { confirmedCount: 1, spendUsd: 0, cleanTwinFp: null }), 'cleanTwinFp'],
      [cell('twin', { confirmedCount: 1, spendUsd: 0, cleanTwinFp: 'x' }), 'cleanTwinFp'],
      [cell('twin', { confirmedCount: 1, spendUsd: 0, cleanTwinFp: 0 }), 'cleanTwinFp'],
      [cell('twin', { confirmedCount: 0 }), 'spendUsd'],
      [cell('twin', null), 'missing_result'],
      [cell('twin', { confirmedCount: 0, spendUsd: 0 }, { failed: true }), 'cell_failed'],
      [cell('vuln', { confirmedCount: 0, spendUsd: 0 }), 'role'],
    ]
    for (const [raw, reason] of cases) {
      const r = parseCellResultV1(raw)
      assert.equal(r.ok, false, reason)
      if (!r.ok) assert.equal(r.reason, reason)
    }
  })
})

describe('isKovoRunProve + PROVE_TOOL_NAMES', () => {
  it('shares the one prove-tool table with the recall-canary collector', () => {
    assert.equal(PROVE_TOOL_NAMES, COLLECT_PROVE_TOOL_NAMES)
  })
  it('matches only a kovo-run builtin with an exact --prove token', () => {
    for (const yes of [
      'kovo-run --prove authz',
      '  kovo-run --mode x --prove=authz',
      '/usr/bin/kovo-run --prove',
    ])
      assert.equal(isKovoRunProve(yes), true, yes)
    assert.equal(isKovoRunProve(['kovo-run', '--from', 'r1', '--prove']), true)
    for (const no of [
      'kovo-run --prover',
      'kovo-runner --prove',
      'echo kovo-run --prove',
      'kovo-run',
      '',
      '--prove',
    ])
      assert.equal(isKovoRunProve(no), false, no)
    assert.equal(isKovoRunProve(undefined), false)
    assert.equal(isKovoRunProve({ command: 'kovo-run --prove' }), false)
  })
})
