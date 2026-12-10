/**
 * G6 permanent C47-MWPI legacy-path bans (`scripts/lib/architecture-legacy-bans.ts`, reported by
 * `scripts/check-architecture-ratchets.ts`): the real repo carries zero hits, every rule fails closed on a synthetic
 * regression (file, import, symbol, env lane pin), comments and env reads stay legal, and the real CLI process exits 1
 * on a hit and refuses `--update-baseline`. Hermetic temp repos, well under 5s.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  BASELINE_REL,
  renderBaseline,
  scanArchitecture,
} from '../scripts/check-architecture-ratchets.ts'
import { scanLegacyBans } from '../scripts/lib/architecture-legacy-bans.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts/check-architecture-ratchets.ts')
const TEMP_ROOTS: string[] = []
after(() => {
  for (const d of TEMP_ROOTS) rmSync(d, { recursive: true, force: true })
})

function put(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content)
}

/** A minimal repo that passes G2-G5 (tracked DI-bag interfaces present, baseline at current counts). */
function cleanRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-legacy-bans-'))
  TEMP_ROOTS.push(root)
  put(
    root,
    'src/server/engine/index.ts',
    'export interface V9Option7ExecutionSeam {\n  run(): void\n}\n',
  )
  put(
    root,
    'src/server/core/ports/run-graph.ts',
    'export interface RunGraph {\n  runId: string\n}\n',
  )
  put(
    root,
    'scripts/lib/arms.ts',
    'export const solo = { concurrencyTopology: { explicitOverride: 1 } }\n',
  )
  put(root, BASELINE_REL, renderBaseline(scanArchitecture(root).counts))
  return root
}

function runCli(
  root: string,
  ...args: string[]
): { code: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [SCRIPT, '--root', root, ...args], {
    encoding: 'utf8',
    timeout: 30_000,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

describe('G6 legacy-path bans', () => {
  test('the real repo carries zero legacy hits', () => {
    assert.deepEqual(scanLegacyBans(REPO_ROOT), [])
  })

  test('every rule fails closed; comments and env reads stay legal', () => {
    const root = cleanRepo()
    put(root, 'src/server/boundary/custody/tenant-custody-lease.ts', 'export {}\n')
    put(root, 'worker/solo-lead.mts', 'export {}\n')
    put(
      root,
      'src/server/app/wire.ts',
      [
        "import { x } from '../verify/coding-prove/route-family-lock.ts'",
        '// HostTimeoutBreaker was folded into OriginBudgetBreaker (history note: legal)',
        'export const pool = createAdaptiveWorkerConcurrency({})',
        'export const lease = { tenantCustodyLease: null }',
        "export const pinned = process.env.KOVO_WORKER_CONCURRENCY === '1'",
        '',
      ].join('\n'),
    )
    put(
      root,
      'scripts/lib/arms.ts',
      "process.env[WORKER_CONCURRENCY_ENV] = '1'\ndelete process.env.KOVO_WORKER_CONCURRENCY\n",
    )
    put(root, 'scripts/lib/arms.test.ts', 'withSingleLane()\n')
    const hits = scanLegacyBans(root).map(h => `${h.rule} ${h.file}:${h.line} ${h.match}`)
    assert.deepEqual(
      hits.sort(),
      [
        "legacy-module-import src/server/app/wire.ts:1 '../verify/coding-prove/route-family-lock.ts'",
        'legacy-module-file src/server/boundary/custody/tenant-custody-lease.ts:0 tenant-custody-lease.ts',
        'legacy-module-file worker/solo-lead.mts:0 solo-lead.mts',
        'legacy-symbol src/server/app/wire.ts:3 createAdaptiveWorkerConcurrency',
        'legacy-symbol src/server/app/wire.ts:4 tenantCustodyLease',
        'worker-concurrency-env-write scripts/lib/arms.ts:1 process.env[WORKER_CONCURRENCY_ENV] =',
        'worker-concurrency-env-write scripts/lib/arms.ts:2 delete process.env.KOVO_WORKER_CONCURRENCY',
      ].sort(),
    )
  })

  test('real CLI process: clean repo passes; one banned symbol exits 1 and refuses --update-baseline', () => {
    const root = cleanRepo()
    const clean = runCli(root)
    assert.equal(clean.code, 0, clean.stderr)
    put(root, 'scripts/lib/arms.ts', 'export async function withSingleLane(): Promise<void> {}\n')
    const dirty = runCli(root)
    assert.equal(dirty.code, 1)
    assert.match(dirty.stderr, /scripts\/lib\/arms\.ts:1 \[G6 legacy-symbol\] 'withSingleLane'/)
    const json = runCli(root, '--json')
    assert.equal(json.code, 1)
    const report = JSON.parse(json.stdout) as { ok: boolean; legacyBans: { rule: string }[] }
    assert.deepEqual([report.ok, report.legacyBans.map(b => b.rule)], [false, ['legacy-symbol']])
    const update = runCli(root, '--update-baseline')
    assert.equal(update.code, 1)
    assert.match(update.stderr, /REFUSED/)
  })
})
