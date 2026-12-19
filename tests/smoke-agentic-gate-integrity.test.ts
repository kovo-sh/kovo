/**
 * Smoke battery gate integrity (`scripts/smoke-agentic.ts` + `scripts/lib/smoke-agentic-sqlite.ts`): a stale
 * scorecard, an unreadable / schema-drifted `kovo.sqlite`, a bare crash exit, or a leftover calibration worktree
 * must never turn into a passing cell. The end-to-end case runs the real CLI (`--calibrate` over a stub variant
 * checkout) against the loopback zero-vuln trap with PATH / checkout stubs; no Docker, model or network.
 */
import { describe, it, after, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import {
  addCalibrationWorktree,
  isTrapBudgetStop,
  realisticCellError,
  removeCalibrationWorktree,
  trapCellError,
  type TrapCellOutcome,
} from '../scripts/smoke-agentic.ts'
import { confirmedVulnerabilityCounts, spentUsd } from '../scripts/lib/smoke-agentic-sqlite.ts'
import { Store } from '../src/server/store.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/smoke-agentic.ts')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-smoke-gate-'))
  roots.push(d)
  return d
}

const zeroCounts = { confirmed: 0, advisory: 0, completedAssignments: 0 }
const trap = (over: Partial<TrapCellOutcome>): TrapCellOutcome => ({
  code: 0,
  timedOut: false,
  dbPresent: true,
  counts: zeroCounts,
  spentUsd: 0.1,
  state: { status: 'complete', phase: 'report' },
  ...over,
})

describe('smoke Tier 0 worker gate (real process)', () => {
  it('reports worker-gate infra exits as inconclusive and a real failure as red', () => {
    const repo = tmp()
    const scripts = join(repo, 'scripts')
    mkdirSync(scripts)
    const entry = join(scripts, 'smoke-agentic.ts')
    symlinkSync(SCRIPT, entry)
    for (const path of ['scripts/lib', 'src', 'tests']) {
      symlinkSync(join(REPO_ROOT, path), join(repo, path), 'dir')
    }
    for (const [body, expected, code] of [
      ['exit 75', 'inconclusive', 75],
      ['timeout 1s sleep 30', 'inconclusive', 75],
      ['kill -TERM $$', 'inconclusive', 75],
      ['exit 1', 'fail', 1],
      [null, 'inconclusive', 75],
    ] as const) {
      const gate = join(scripts, 'worker-gate.sh')
      if (body !== null) writeFileSync(gate, `${body}\n`)
      const outDir = join(repo, 'out')
      const r = spawnSync(
        process.execPath,
        ['--preserve-symlinks-main', entry, '--tier', '0', '--json', '--out-dir', outDir],
        {
          encoding: 'utf8',
          timeout: 4500,
          env: body === null ? { ...process.env, PATH: join(repo, 'missing-bin') } : process.env,
        },
      )
      assert.equal(r.status, code, r.stderr || r.stdout)
      const report = JSON.parse(readFileSync(join(outDir, 'smoke-report.json'), 'utf8'))
      assert.equal(report.tier0.workerGate, expected)
      assert.equal(report.tier0.pass, expected === 'fail' ? false : null)
      if (body === null) assert.match(report.notes[0], /spawn failed.*ENOENT/)
    }
  })
})

describe('smoke cell error classification (pure)', () => {
  it('realistic cell: any non-zero exit or hard stop is an error, even with a scorecard on disk', () => {
    assert.equal(realisticCellError({ code: 0, timedOut: false }), undefined)
    assert.equal(realisticCellError({ code: 1, timedOut: false }), 'harness exit 1')
    assert.match(realisticCellError({ code: 0, timedOut: true })!, /hard stop/)
    assert.match(realisticCellError({ code: null, timedOut: true })!, /hard stop/)
  })

  it('trap cell: exit 1 is a budget stop only with a persisted stop status', () => {
    const investigating = { status: 'running', phase: 'investigate' }
    const crash = trap({
      code: 1,
      state: investigating,
      counts: { ...zeroCounts, completedAssignments: 3 },
    })
    assert.equal(isTrapBudgetStop(crash), false)
    assert.equal(trapCellError(crash), 'cli exit 1 (run running)')
    assert.equal(trapCellError(trap({ code: 1, state: null })), 'cli exit 1 (run unknown)')
    const paused = trap({ code: 1, state: { status: 'budget_paused', phase: 'investigate' } })
    assert.equal(isTrapBudgetStop(paused), true)
    assert.equal(trapCellError(paused), undefined)
    const early = trap({ code: 1, state: { status: 'stopped', phase: 'threat_model' } })
    assert.equal(trapCellError(early), 'trap never reached investigation (exit 1)')
    assert.equal(trapCellError(trap({ code: 143, state: investigating })), undefined)
    assert.equal(trapCellError(trap({ code: 2 })), undefined)
  })

  it('trap cell: a missing or unreadable DB fails closed before any gate reads 0 confirmed / $0', () => {
    assert.equal(trapCellError(trap({ dbPresent: false })), 'trap run persisted no findings DB')
    assert.match(
      trapCellError(trap({ counts: { error: 'findings DB unreadable: x' } }))!,
      /unreadable/,
    )
    assert.match(trapCellError(trap({ spentUsd: null }))!, /cost not measurable/)
  })
})

describe('smoke sqlite readers', () => {
  it('schema drift throws for trap counts and nulls the spend; an absent DB still reads as zero', () => {
    const dir = tmp()
    const path = join(dir, 'drift.sqlite')
    const db = new DatabaseSync(path)
    db.exec(
      'create table findings (id text, verification_class text, superseded_by_finding_id text);' +
        "insert into findings values ('f1', 'runtime_confirmed', null);" +
        'create table assignments (status text);',
    )
    db.close()
    assert.throws(
      () => confirmedVulnerabilityCounts(path),
      /findings DB unreadable: .*finding_kind/,
    )
    assert.equal(spentUsd(path), null)
    assert.deepEqual(confirmedVulnerabilityCounts(join(dir, 'absent.sqlite')), zeroCounts)
    assert.equal(spentUsd(join(dir, 'absent.sqlite')), 0)
  })
})

describe('calibration worktree lifecycle', () => {
  it('re-adding the same label replaces a leftover worktree; remove deregisters it', () => {
    const repo = tmp()
    const git = (...args: string[]) => {
      const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
      return r.stdout
    }
    git('init', '-q')
    git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '--allow-empty', '-m', 'c0')
    const path = join(repo, 'cal', 'worktree-v1')
    assert.equal(addCalibrationWorktree(repo, path, 'HEAD'), null)
    // A crashed calibration left it behind: the same label must still be re-checkable.
    assert.equal(addCalibrationWorktree(repo, path, 'HEAD'), null)
    assert.equal(removeCalibrationWorktree(repo, path), null)
    assert.equal(existsSync(path), false)
    assert.doesNotMatch(git('worktree', 'list'), /worktree-v1/)
    // A plain leftover directory (never registered) is also cleared before the add.
    mkdirSync(path, { recursive: true })
    writeFileSync(join(path, 'junk'), 'x')
    assert.equal(addCalibrationWorktree(repo, path, 'HEAD'), null)
    assert.equal(removeCalibrationWorktree(repo, path), null)
  })
})

function makeSourceDataDir(): string {
  const dir = tmp()
  const storage = new Store(dir)
  const credentialId = randomUUID()
  mkdirSync(join(dir, 'credentials'), { recursive: true, mode: 0o700 })
  writeFileSync(join(dir, 'credentials', credentialId), 'sk-test-not-a-key', { mode: 0o600 })
  storage.client
    .prepare(
      'insert into model_profiles (id, workspace_id, name, endpoint, model, protocol, credential_id, priority, ' +
        'enabled, context_window, max_tokens, thinking_level, role_affinity, input_cost_per_mtok, ' +
        'cached_input_cost_per_mtok, output_cost_per_mtok, health_state, cooldown_until, last_error, updated_at) ' +
        'values (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, null, null, ?)',
    )
    .run(
      randomUUID(),
      storage.workspace.id,
      'Smoke Test Profile',
      'http://127.0.0.1:9/v1',
      'test/model',
      'responses',
      credentialId,
      100,
      128_000,
      4_096,
      'off',
      'any',
      0,
      0,
      0,
      'closed',
      Date.now(),
    )
  storage.close()
  return dir
}

/** Stub variant checkout: the realistic harness crashes (exit 1, no card); the trap CLI drifts the schema, exits 0. */
function makeVariant(): string {
  const dir = tmp()
  mkdirSync(join(dir, 'scripts'))
  writeFileSync(
    join(dir, 'scripts/benchmark-realistic.ts'),
    "console.error('boom'); process.exit(1)\n",
  )
  writeFileSync(
    join(dir, 'scripts/cli.ts'),
    `import { DatabaseSync } from 'node:sqlite'
const out = process.argv[process.argv.indexOf('--output-dir') + 1]
const db = new DatabaseSync(out + '/data/kovo.sqlite')
db.exec('alter table findings rename column finding_kind to finding_kind_v2')
db.close()
`,
  )
  return dir
}

function runCalibration(t: TestContext, args: string[], env: NodeJS.ProcessEnv) {
  return new Promise<{ code: number | null; err: string }>(res => {
    const { child } = spawnDisposable(t, process.execPath, [SCRIPT, ...args], {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let err = ''
    child.stdout!.resume()
    child.stderr!.on('data', c => (err += c))
    child.on('close', code => res({ code, err }))
  })
}

describe('smoke-agentic --calibrate (real process, stub variant checkout)', () => {
  it('stale card + crashed harness and a schema-drifted trap DB both surface as cell errors', async t => {
    const out = tmp()
    const bin = join(out, 'bin')
    mkdirSync(bin)
    writeFileSync(join(bin, 'docker'), '#!/bin/sh\nexit 0\n') // `docker info` probe only; nothing runs in Docker
    chmodSync(join(bin, 'docker'), 0o755)
    const variant = makeVariant()
    const variants = join(out, 'variants.json')
    writeFileSync(variants, JSON.stringify([{ label: 'v1', dir: variant }]))
    // A previous run's lift card in the fixed cell out dir: it must not be scored for this crashed run.
    const liftDir = join(out, 'calibration', 'v1', 'cells', 'lift')
    mkdirSync(liftDir, { recursive: true })
    const staleCard = join(liftDir, 'acme-saas-seed1-grey-box.json')
    writeFileSync(
      staleCard,
      JSON.stringify({ targets: 4, confirmed: 4, precision: 1, totalCostUsd: 0.1 }),
    )

    const r = await runCalibration(
      t,
      ['--calibrate', '--variants', variants, '--out-dir', out, '--data-dir', makeSourceDataDir()],
      { ...process.env, PATH: `${bin}:${process.env.PATH}` },
    )
    assert.equal(r.code, 0, r.err)
    assert.equal(existsSync(staleCard), false, 'stale scorecard cleared before the cell ran')
    const [header, ...rows] = readFileSync(join(out, 'calibration.csv'), 'utf8').trim().split('\n')
    const cols = header!.split(',')
    const byCell = new Map(
      rows.map(line => {
        const cells = line.split(',')
        return [cells[cols.indexOf('cell')], cells[cols.indexOf('error')]] as const
      }),
    )
    assert.equal(byCell.get('lift'), 'harness exit 1')
    assert.equal(byCell.get('rotation'), 'harness exit 1')
    assert.match(byCell.get('trap') ?? '', /trap findings DB unreadable/)
  })
})
