/**
 * ENCODE-ASYNC-R305-DEFAULT: `--sync-kernel-review` / `"syncKernelReview": true` needs an explicit
 * `--sync-kernel-review-reason` / `"syncKernelReviewReason"`, else the real dispatcher fails closed at preflight
 * (exit 2, SYNC_KERNEL_REVIEW_REQUIRES_REASON). `--kernel-review` alone (the async post-merge default) stays
 * friction-free. Real `kovo-dispatch.mjs` processes (`--validate` / `--dry-run`: nothing is planned or spawned).
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const CLI = join(import.meta.dirname, '..', 'scripts', 'kovo-dispatch.mjs')
const REASON = 'human-approved release blocker'
const dir = mkdtempSync(join(tmpdir(), 'kovo-sync-review-guard-'))
after(() => rmSync(dir, { recursive: true, force: true }))
writeFileSync(join(dir, 'p.md'), 'Rename one helper in scripts/lib and update its unit test.\n')
const SINGLE = [
  '--pool',
  'local',
  '--stream',
  'sync-guard',
  '--prompt-file',
  'p.md',
  '--kernel-review',
]

type Run = ReturnType<typeof dispatch>
function dispatch(argv: readonly string[]) {
  return spawnSync(process.execPath, [CLI, ...argv], {
    cwd: dir,
    encoding: 'utf8',
    timeout: 30_000,
  })
}
function dagFile(name: string, extra: object): string {
  const file = join(dir, name)
  const job = { stream: 'sync-guard', promptFile: 'p.md', kernelReview: true, ...extra }
  writeFileSync(file, JSON.stringify([job]))
  return file
}
function assertRejected(r: Run, field: RegExp) {
  assert.equal(r.status, 2, r.stderr)
  assert.match(r.stderr, /PREFLIGHT_FAIL code=SYNC_KERNEL_REVIEW_REQUIRES_REASON/)
  assert.match(r.stderr, field)
  assert.match(r.stderr, /async post-merge review \(--kernel-review alone\)/)
  assert.match(r.stderr, /--sync-kernel-review-reason/)
}
function validated(r: Run) {
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as { ok: boolean; errors?: Array<{ code: string }> }
}

describe('--sync-kernel-review opt-in guard', () => {
  test('CLI --sync-kernel-review without a reason fails --validate (exit 2, structured code)', () => {
    const r = dispatch([...SINGLE, '--sync-kernel-review', '--validate'])
    assertRejected(r, /field=argv/)
    const out = JSON.parse(r.stdout) as { ok: boolean; errors: Array<{ code: string }> }
    assert.equal(out.ok, false)
    assert.deepEqual(
      out.errors.map(e => e.code),
      ['SYNC_KERNEL_REVIEW_REQUIRES_REASON'],
    )
  })

  test('a too-short reason is no reason; live dispatch (not only --validate) rejects it too', () => {
    const live = dispatch([
      ...SINGLE,
      '--sync-kernel-review',
      '--sync-kernel-review-reason',
      ' ok ',
      '--dry-run',
    ])
    assertRejected(live, /field=argv/)
  })

  test('DAG "syncKernelReview": true without "syncKernelReviewReason" fails --validate (exit 2)', () => {
    const r = dispatch([
      '--pool',
      'local',
      '--dag',
      dagFile('no-reason.json', { syncKernelReview: true }),
      '--validate',
    ])
    assertRejected(
      r,
      /field=--dag .*job sync-guard sets "syncKernelReview": true without "syncKernelReviewReason"/,
    )
  })

  test('an explicit reason passes --validate (CLI and DAG)', () => {
    const cli = validated(
      dispatch([
        ...SINGLE,
        '--sync-kernel-review',
        '--sync-kernel-review-reason',
        REASON,
        '--validate',
      ]),
    )
    assert.equal(cli.ok, true)
    const file = dagFile('reason.json', { syncKernelReview: true, syncKernelReviewReason: REASON })
    assert.equal(validated(dispatch(['--pool', 'local', '--dag', file, '--validate'])).ok, true)
  })

  test('--kernel-review alone (async post-merge default) passes with zero extra flags', () => {
    assert.equal(validated(dispatch([...SINGLE, '--validate'])).ok, true)
  })
})
