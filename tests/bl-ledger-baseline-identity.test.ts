/**
 * Bitter-Lesson factory acceptance: `--record-wave` fails closed unless the `$0` replay evaluated >= 1 clean-twin
 * snapshot, every wave records its baseline identity (digest, committing sha, prior wave) so overlapping waves on
 * one baseline are not double-counted on the live board, and `--rank --json` keeps the veto provenance maps.
 * Real-process CLI runs against temp fixture trees; nothing touches ~/.config or ~/runs.
 */
import { after, describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RATCHET = join(ROOT, 'scripts', 'check-bl-heuristic-ratchet.mts')
const FACTORY = join(ROOT, 'scripts', 'bitter-lesson-factory.mts')
const NOW = '2026-12-13T12:00:00.000Z'
const { KOVO_GATE_BASE_REF: _base, ...ENV } = process.env
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}
function write(base: string, rel: string, text: string): void {
  mkdirSync(dirname(join(base, rel)), { recursive: true })
  writeFileSync(join(base, rel), text)
}
async function run(t: TestContext, script: string, cwd: string, args: string[]) {
  const { child } = spawnDisposable(t, process.execPath, [script, ...args], {
    ...{ cwd, env: ENV, stdio: ['ignore', 'pipe', 'pipe'] },
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (d: Buffer) => (stdout += d.toString()))
  child.stderr?.on('data', (d: Buffer) => (stderr += d.toString()))
  const status = await new Promise<number | null>(done => child.once('close', code => done(code)))
  return { status, stdout, stderr }
}
const regexLines = (n: number, tag: string) =>
  Array.from({ length: n }, (_, i) => `export const ${tag}${i}_RE = /${tag}${i}/`).join('\n')

/** `hot` (12 regex), `pain` (8 regex + 1 wordlist, declares a live code), root (2 regex): baseline 22 / 1. */
async function fixture(t: TestContext) {
  const dir = tmp('bl-ledger-id-')
  write(dir, 'src/server/hot/deep/a.ts', regexLines(12, 'H'))
  write(
    dir,
    'src/server/pain/core/b.ts',
    `${regexLines(8, 'P')}\nexport const code = 'probe_vetoed_here'\n`,
  )
  write(dir, 'src/server/pain/core/c.ts', "export const words = new Set(['w1', 'w2'])\n")
  write(dir, 'src/server/top.ts', regexLines(2, 'T'))
  const init = await run(t, RATCHET, dir, ['--write-baseline'])
  assert.equal(init.status, 0, init.stderr)
  const ledger = join(dir, 'state', 'bl-factory-ledger.json')
  const replay = (name: string, totals: Record<string, number | undefined>) => {
    const p = join(dir, `replay-${name}.json`)
    const full = { replayed: 4, regressions: 0, cleanTwinFPs: 0, cleanTwinSnapshotsEvaluated: 2 }
    writeFileSync(p, JSON.stringify({ totals: { ...full, ...totals }, incomplete: false }))
    return p
  }
  const record = (id: string, cluster: string, replayJson = replay('clean', {})) =>
    run(t, FACTORY, dir, [
      ...['--record-wave', '--id', id, '--cluster', cluster, '--sha', 'abc1234def'],
      ...['--replay-json', replayJson, '--ledger', ledger, '--now', NOW],
    ])
  const readLedger = () => JSON.parse(readFileSync(ledger, 'utf8'))
  return { dir, ledger, replay, record, readLedger }
}

describe('bl factory ledger acceptance + baseline identity', { concurrency: true }, () => {
  it('rejects a wave whose $0 replay evaluated no clean-twin snapshot (missing or 0)', async t => {
    const fx = await fixture(t)
    write(fx.dir, 'src/server/hot/deep/a.ts', regexLines(2, 'H'))
    const [missing, zero] = await Promise.all([
      fx.record('w1', 'hot', fx.replay('missing', { cleanTwinSnapshotsEvaluated: undefined })),
      fx.record('w1', 'hot', fx.replay('zero', { cleanTwinSnapshotsEvaluated: 0 })),
    ])
    assert.equal(missing.status, 1, missing.stderr)
    assert.match(missing.stderr, /cleanTwinSnapshotsEvaluated missing/)
    assert.equal(zero.status, 1, zero.stderr)
    assert.match(zero.stderr, /cleanTwinSnapshotsEvaluated=0/)
    assert.equal(existsSync(fx.ledger), false, 'a rejected wave writes nothing')
    const ok = await fx.record('w1', 'hot')
    assert.equal(ok.status, 0, ok.stderr)
    assert.equal(fx.readLedger().waves[0].replay.cleanTwinSnapshotsEvaluated, 2)
  })

  it('--rank --json keeps the codes / paths provenance maps and labels literal-associated pressure', async t => {
    const fx = await fixture(t)
    const runs = tmp('bl-ledger-runs-')
    write(
      runs,
      'shard/cell-1/summary.json',
      JSON.stringify({
        findings: [{ rejectedBy: 'probe_vetoed_here' }],
        note: 'see src/server/pain/core/b.ts',
      }),
    )
    const r = await run(t, FACTORY, fx.dir, ['--rank', '--json', '--runs-dir', runs, '--now', NOW])
    assert.equal(r.status, 0, r.stderr)
    const { veto } = JSON.parse(r.stdout)
    assert.equal(veto.attribution, 'literal_associated_pressure')
    assert.deepEqual(veto.codes, { probe_vetoed_here: 1 })
    assert.deepEqual(veto.paths, { 'pain/core/b.ts': 1 })
  })

  it('overlapping waves on one baseline count the deepest drop once; a tightened baseline starts a new identity', async t => {
    const fx = await fixture(t)
    const git = (...args: string[]) =>
      spawnSync('git', ['-c', 'core.hooksPath=/dev/null', ...args], {
        ...{ cwd: fx.dir, encoding: 'utf8', env: ENV },
      })
    assert.equal(git('init', '-q').status, 0)
    git('add', 'scripts/bl-heuristic-baseline.json')
    const commit = git(
      ...['-c', 'user.email=qa@example.invalid', '-c', 'user.name=qa'],
      ...['commit', '-q', '--no-gpg-sign', '-m', 'baseline'],
    )
    assert.equal(commit.status, 0, commit.stderr)
    const baselineSha = git('rev-parse', 'HEAD').stdout.trim()

    // 22 -> 12 then 22 -> 10 against the same baseline: net deleted 12, not 22.
    write(fx.dir, 'src/server/hot/deep/a.ts', regexLines(2, 'H'))
    assert.equal((await fx.record('w1', 'hot')).status, 0)
    write(fx.dir, 'src/server/hot/deep/a.ts', 'export const none = 0\n')
    const w2 = await fx.record('w2', 'hot')
    assert.equal(w2.status, 0, w2.stderr)
    const [b1, b2] = fx.readLedger().waves.map((w: { baseline: unknown }) => w.baseline)
    assert.match(b1.digest, /^sha256:[0-9a-f]{64}$/)
    assert.deepEqual(b1, { digest: b1.digest, commit: baselineSha, priorWaveId: null })
    assert.deepEqual(b2, { digest: b1.digest, commit: baselineSha, priorWaveId: 'w1' })

    // Tighten to 10 / 1, then delete pain heuristics against the new baseline (-7 regex, -1 wordlist).
    const tighten = await run(t, RATCHET, fx.dir, ['--write-baseline'])
    assert.equal(tighten.status, 0, tighten.stderr)
    write(fx.dir, 'src/server/pain/core/b.ts', "export const P_RE = /p/\nexport const code = 'x'\n")
    write(fx.dir, 'src/server/pain/core/c.ts', 'export const words = 1\n')
    assert.equal((await fx.record('w3', 'pain')).status, 0)
    const b3 = fx.readLedger().waves[2].baseline
    assert.notEqual(b3.digest, b1.digest)
    assert.equal(b3.priorWaveId, 'w2')

    const board = join(fx.dir, 'out', 'board.md')
    const r = await run(t, FACTORY, fx.dir, [
      ...['--render-live', board, '--ledger', fx.ledger, '--now', NOW],
      ...['--runs-dir', join(fx.dir, 'no-runs')],
    ])
    assert.equal(r.status, 0, r.stderr)
    const md = readFileSync(board, 'utf8')
    assert.match(md, /\| regexHits \| 10 \| 3 \| -7 \| 19 \|/)
    assert.match(md, /\| wordlistSets \| 1 \| 0 \| -1 \| 1 \|/)
    assert.match(md, /Literal-associated vetoes/)
  })
})
