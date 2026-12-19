/**
 * Bitter-Lesson ranker scan provenance (`--rank --json` carries commit / scannedAt / summaryCount / parseErrors /
 * aggregationMethod), the hoisted transport-SPI protocol tuples (no per-stage inline lists counted as wordlists),
 * and the registered broker secret-scan windows. The factory CLI runs as a real process against temp fixtures.
 */
import { after, describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { BL_VETO_AGGREGATION_METHOD, scanBlHeuristicFiles } from '../scripts/lib/bl-audit-debt.mts'
import {
  BROKER_SECRET_BODY_KV_SCAN_MAX_CHARS,
  BROKER_SECRET_HEADER_VALUE_SCAN_MAX_CHARS,
} from '../src/server/run-safety-budgets.ts'
import {
  EXCHANGE_PIPELINE,
  HOP_PIPELINE,
  PROJECTORS,
  PROTOCOLS,
} from '../src/server/boundary/transport/spi.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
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
async function run(t: TestContext, cwd: string, args: string[]) {
  const { child } = spawnDisposable(t, process.execPath, [FACTORY, ...args], {
    ...{ cwd, env: ENV, stdio: ['ignore', 'pipe', 'pipe'] },
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (d: Buffer) => (stdout += d.toString()))
  child.stderr?.on('data', (d: Buffer) => (stderr += d.toString()))
  const status = await new Promise<number | null>(done => child.once('close', code => done(code)))
  return { status, stdout, stderr }
}

describe('bitter-lesson factory --rank --json scan provenance', () => {
  it('reports summary/parse-error counts, scannedAt, aggregation method and a null commit off-git', async t => {
    const dir = tmp('bl-prov-')
    write(dir, 'src/server/hot/deep/a.ts', 'export const A_RE = /a+/\nexport const B_RE = /b+/\n')
    const runs = tmp('bl-prov-runs-')
    write(runs, 'shard/cell-1/summary.json', JSON.stringify({ findings: [{ rejectedBy: 'B_RE' }] }))
    write(runs, 'shard/cell-2/summary.json', '{ not json')
    const r = await run(t, dir, ['--rank', '--json', '--runs-dir', runs, '--now', NOW])
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.deepEqual(out.provenance, {
      commit: null,
      scannedAt: NOW,
      summaryCount: 1,
      parseErrors: 1,
      aggregationMethod: 'literal-associated-pressure',
    })
    assert.equal(BL_VETO_AGGREGATION_METHOD, 'literal-associated-pressure')
    const [cluster] = out.clusters
    for (const k of ['regexHits', 'regexDefinitions', 'regexReferences', 'wordlistSets'])
      assert.equal(typeof cluster[k], 'number', k)
    assert.equal(out.veto.errors.length, 1)
  })

  it('pins the scan-root HEAD commit when the root is a git checkout', async t => {
    const dir = tmp('bl-prov-git-')
    write(dir, 'src/server/hot/deep/a.ts', 'export const A_RE = /a+/\n')
    const git = (...args: string[]) =>
      spawnDisposable(t, 'git', ['-c', 'core.hooksPath=/dev/null', ...args], {
        ...{ cwd: dir, env: ENV, stdio: ['ignore', 'pipe', 'pipe'] },
      })
    const wait = async (...args: string[]) => {
      const { child } = git(...args)
      let out = ''
      child.stdout?.on('data', (d: Buffer) => (out += d.toString()))
      const code = await new Promise<number | null>(done => child.once('close', c => done(c)))
      assert.equal(code, 0, `git ${args.join(' ')}`)
      return out.trim()
    }
    await wait('init', '-q')
    await wait('add', '.')
    await wait(
      ...['-c', 'user.email=qa@example.invalid', '-c', 'user.name=qa'],
      ...['commit', '-q', '--no-gpg-sign', '-m', 'fixture'],
    )
    const head = await wait('rev-parse', 'HEAD')
    const r = await run(t, dir, [
      '--rank',
      '--json',
      '--runs-dir',
      tmp('bl-prov-empty-'),
      '--now',
      NOW,
    ])
    assert.equal(r.status, 0, r.stderr)
    const { provenance } = JSON.parse(r.stdout)
    assert.equal(provenance.commit, head)
    assert.equal(provenance.summaryCount, 0)
    assert.equal(provenance.parseErrors, 0)
  })
})

describe('transport SPI protocol tuples + broker secret-scan windows', () => {
  it('stage tables share hoisted protocol tuples instead of per-stage inline lists', () => {
    const spi = 'spi.ts'
    const transportRoot = join(ROOT, 'src', 'server', 'boundary', 'transport')
    const scan = scanBlHeuristicFiles(transportRoot).find(f => f.file === spi)
    assert.ok(scan, spi)
    assert.ok(scan.wordlistSets <= 4, `spi.ts wordlistSets=${scan.wordlistSets}`)
    const stages = [...EXCHANGE_PIPELINE, ...HOP_PIPELINE, ...PROJECTORS]
    const distinct = new Set(stages.map(s => s.appliesTo))
    assert.equal(distinct.size, 4)
    assert.ok(distinct.has(PROTOCOLS))
    for (const s of stages) assert.ok(Object.isFrozen(s.appliesTo), s.name)
  })

  it('broker secret-scan windows are registered budgets with unchanged values', () => {
    assert.equal(BROKER_SECRET_BODY_KV_SCAN_MAX_CHARS, 262_144)
    assert.equal(BROKER_SECRET_HEADER_VALUE_SCAN_MAX_CHARS, 8_192)
  })
})
