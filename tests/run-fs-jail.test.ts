/**
 * Jailed, scrubbed run-file inspection (`src/server/app/rpc/run-fs-jail.ts`) + its RPC ownership gate and the
 * orphan-sweep retention of run-keyed scratch dirs (<5s, loopback filesystem only).
 *
 * - `..` traversal, absolute paths, in-root symlinks, symlinked run roots, and non-custody run ids fail closed;
 * - one run's root can never reach another run's files, and the RPC refuses a run from another project;
 * - persona secret needles + credential heuristics are scrubbed (also across a slice boundary and in file names);
 * - slices are bounded (registered ceiling), paginate to EOF without splitting UTF-8, and count served slices;
 * - a retained-but-inactive run's `scratch/<runId>` survives the orphan sweep; a purged run's is swept.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, test } from 'node:test'
import { RUN_FS_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-run-fs.ts'
import type { ActionContext } from '../src/server/app/action-context.ts'
import {
  listRunFiles,
  readRunFileSlice,
  resolveRunFsDir,
  RunFsError,
} from '../src/server/app/rpc/run-fs-jail.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import type { GcLivenessSnapshot } from '../src/server/storage/repos/evidence-pins.ts'
import { sweepOrphansWithSnapshot } from '../src/server/storage/storage-maintenance-orphans.ts'

const RUN_A = 'run_alpha_0001'
const RUN_B = 'run_bravo_0002'
const NEEDLE = 'persona-canary-needle-7f3a9c'
const SECRETS = [{ value: NEEDLE, placeholder: '[REDACTED:persona]' }]
const SCRUB = { secrets: SECRETS, zdr: false }

let dataDir = ''
beforeEach(() => {
  dataDir = mkdtempSync(join(tmpdir(), 'kovo-run-fs-'))
  for (const run of [RUN_A, RUN_B])
    mkdirSync(join(dataDir, 'scratch', run, 'outputs'), { recursive: true })
  writeFileSync(
    join(dataDir, 'scratch', RUN_A, 'outputs', 'turn-1.txt'),
    `seen ${NEEDLE} here\nok\n`,
  )
  writeFileSync(join(dataDir, 'scratch', RUN_B, 'private.txt'), 'run b only\n')
})
afterEach(() => rmSync(dataDir, { recursive: true, force: true }))

const code = (fn: () => unknown): string => {
  try {
    fn()
  } catch (error) {
    assert.ok(error instanceof RunFsError, String(error))
    return error.code
  }
  return 'NO_ERROR'
}

describe('run-fs jail', () => {
  test('rejects ../ traversal, absolute paths and cross-run escapes', () => {
    const dir = resolveRunFsDir(dataDir, 'scratch', RUN_A)
    for (const bad of [
      '..',
      `../${RUN_B}/private.txt`,
      'outputs/../../x',
      `${dataDir}/scratch/${RUN_B}/private.txt`,
    ]) {
      assert.equal(
        code(() => readRunFileSlice(dir, bad, SCRUB)),
        'RUN_FS_PATH_REJECTED',
        bad,
      )
      assert.equal(
        code(() => listRunFiles(dir, bad, SCRUB)),
        'RUN_FS_PATH_REJECTED',
        bad,
      )
    }
    assert.equal(
      code(() => resolveRunFsDir(dataDir, 'scratch', '../' + RUN_B)),
      'RUN_FS_PATH_REJECTED',
    )
    assert.equal(
      code(() => readRunFileSlice(dir, 'private.txt', SCRUB)),
      'RUN_FS_NOT_FOUND',
    )
  })

  test('rejects symlink escapes (in-root link and symlinked run root)', () => {
    const dir = resolveRunFsDir(dataDir, 'scratch', RUN_A)
    symlinkSync(
      join(dataDir, 'scratch', RUN_B, 'private.txt'),
      join(dataDir, 'scratch', RUN_A, 'leak.txt'),
    )
    symlinkSync(join(dataDir, 'scratch', RUN_B), join(dataDir, 'scratch', RUN_A, 'other'))
    assert.equal(
      code(() => readRunFileSlice(dir, 'leak.txt', SCRUB)),
      'RUN_FS_PATH_REJECTED',
    )
    assert.equal(
      code(() => readRunFileSlice(dir, 'other/private.txt', SCRUB)),
      'RUN_FS_PATH_REJECTED',
    )
    assert.equal(
      code(() => listRunFiles(dir, 'other', SCRUB)),
      'RUN_FS_PATH_REJECTED',
    )
    const listed = listRunFiles(dir, '', SCRUB)
    assert.equal(listed.entries.find(e => e.name === 'leak.txt')?.kind, 'symlink')

    const linkedRun = 'run_linked_0003'
    symlinkSync(join(dataDir, 'scratch', RUN_B), join(dataDir, 'scratch', linkedRun))
    const linkedDir = resolveRunFsDir(dataDir, 'scratch', linkedRun)
    assert.equal(
      code(() => listRunFiles(linkedDir, '', SCRUB)),
      'RUN_FS_PATH_REJECTED',
    )
    assert.equal(
      code(() => readRunFileSlice(linkedDir, 'private.txt', SCRUB)),
      'RUN_FS_PATH_REJECTED',
    )
  })

  test('scrubs persona needles + credential headers in text and file names', () => {
    const dir = resolveRunFsDir(dataDir, 'scratch', RUN_A)
    writeFileSync(
      join(dataDir, 'scratch', RUN_A, 'req.txt'),
      `Authorization: Bearer ${NEEDLE}-bearer-tail\n`,
    )
    writeFileSync(join(dataDir, 'scratch', RUN_A, `dump-${NEEDLE}.txt`), 'x')
    const slice = readRunFileSlice(dir, 'outputs/turn-1.txt', SCRUB)
    assert.ok(!slice.text.includes(NEEDLE))
    assert.ok(slice.text.includes('[REDACTED:persona]'))
    assert.ok(!readRunFileSlice(dir, 'req.txt', SCRUB).text.includes(NEEDLE))
    // A secret straddling a page boundary never leaks a fragment: every page is cut from the scrubbed view.
    const pages: string[] = []
    for (let offset: number | null = 0; offset !== null;) {
      const page = readRunFileSlice(dir, 'outputs/turn-1.txt', { ...SCRUB, offset, limitBytes: 7 })
      pages.push(page.text)
      offset = page.nextOffset
    }
    assert.ok(!pages.some(p => NEEDLE.slice(0, 7).includes(p) && p.length >= 6))
    assert.equal(pages.join(''), slice.text)
    const named = listRunFiles(dir, '', SCRUB).entries.filter(
      e => e.kind === 'file' && e.path === null,
    )
    assert.equal(named.length, 1)
    assert.ok(!named[0]!.name.includes(NEEDLE))
  })

  test('bounded slice pagination: clamped window, UTF-8 safe, EOF, binary + counters', () => {
    const dir = resolveRunFsDir(dataDir, 'scratch', RUN_A)
    const body = 'é'.repeat(50_000) + 'tail'
    writeFileSync(join(dataDir, 'scratch', RUN_A, 'big.txt'), body)
    const before = readRunFileSlice(dir, 'outputs/turn-1.txt', SCRUB).counters[
      'rpc.run_fs.slices_served'
    ]
    const huge = readRunFileSlice(dir, 'big.txt', {
      ...SCRUB,
      limitBytes: 10 * RUN_FS_BUDGETS.maxSliceBytes,
    })
    assert.ok(huge.endOffset - huge.offset <= RUN_FS_BUDGETS.maxSliceBytes)
    let text = ''
    let pages = 0
    for (let offset: number | null = 0; offset !== null; pages += 1) {
      const page = readRunFileSlice(dir, 'big.txt', { ...SCRUB, offset, limitBytes: 33_333 })
      assert.ok(page.endOffset - page.offset <= 33_333)
      assert.ok(!page.text.includes('�'))
      text += page.text
      offset = page.nextOffset
    }
    assert.equal(text, body)
    assert.ok(pages >= 3)
    const odd = readRunFileSlice(dir, 'big.txt', { ...SCRUB, offset: 1, limitBytes: 1 })
    assert.equal(odd.text, 'é')
    writeFileSync(join(dataDir, 'scratch', RUN_A, 'blob.bin'), Buffer.from([1, 0, 2]))
    const bin = readRunFileSlice(dir, 'blob.bin', SCRUB)
    assert.equal(bin.binary, true)
    assert.equal(bin.text, '')
    assert.ok(bin.counters['rpc.run_fs.slices_served'] >= before + pages + 2)
    assert.equal(
      code(() => readRunFileSlice(dir, 'outputs', SCRUB)),
      'RUN_FS_NOT_A_FILE',
    )
    assert.equal(
      listRunFiles(resolveRunFsDir(dataDir, 'artifacts', RUN_A), '', SCRUB).rootExists,
      false,
    )
  })
})

describe('run-fs RPC ownership', () => {
  const ctx = (projectId: string): ActionContext =>
    ({
      store: () => ({
        directory: dataDir,
        run: (runId: string) => ({ id: runId, projectId, approvedPersonaIds: [] }),
      }),
    }) as unknown as ActionContext

  test('serves the owning project and refuses another project or another run id', () => {
    const req = {
      projectId: 'p1',
      runId: RUN_A,
      root: 'scratch' as const,
      path: 'outputs/turn-1.txt',
    }
    const slice = runsRpc.readRunFileSlice(ctx('p1'), req)
    assert.ok(slice.text.endsWith('ok\n'))
    assert.throws(() => runsRpc.readRunFileSlice(ctx('p2'), req), /RUN_FS_FORBIDDEN/)
    assert.throws(() => runsRpc.listRunFiles(ctx('p2'), { ...req, path: '' }), /RUN_FS_FORBIDDEN/)
    const cross = { ...req, path: `../${RUN_B}/private.txt` }
    assert.throws(() => runsRpc.readRunFileSlice(ctx('p1'), cross), /RUN_FS_PATH_REJECTED/)
  })
})

describe('orphan sweep retains run-keyed scratch while the run row is retained', () => {
  test('inactive retained run kept; purged run swept', () => {
    const stale = (Date.now() - 3 * 60 * 60_000) / 1000
    for (const file of [
      join(dataDir, 'scratch', RUN_A, 'outputs', 'turn-1.txt'),
      join(dataDir, 'scratch', RUN_B, 'private.txt'),
    ]) {
      utimesSync(file, stale, stale)
    }
    const snapshot: GcLivenessSnapshot = {
      activeRunIds: new Set(),
      protectedRunIds: new Set(),
      liveRunIds: new Set([RUN_A]),
      liveTenantSegments: new Set(),
      liveSessionIds: new Set(),
      activeSessionIds: new Set(),
      referencedArtifacts: new Set(),
      referencedBlobs: new Set(),
      pinnedEvidenceIds: new Set(),
      pinnedRunIds: new Set(),
      pins: { pinned: 0, released: 0, expired: 0 },
    }
    const host = {
      dataDir,
      scratchDirs: [],
      orphanGraceMs: 60 * 60_000,
      liveScratchDirs: new Set<string>(),
      safeUnlinkFile: () => ({ deleted: false, bytes: 0, skippedSymlink: false }),
    }
    sweepOrphansWithSnapshot(host, snapshot, Date.now())
    const dirA = resolveRunFsDir(dataDir, 'scratch', RUN_A)
    assert.ok(readRunFileSlice(dirA, 'outputs/turn-1.txt', SCRUB).text.endsWith('ok\n'))
    const dirB = resolveRunFsDir(dataDir, 'scratch', RUN_B)
    assert.equal(
      code(() => readRunFileSlice(dirB, 'private.txt', SCRUB)),
      'RUN_FS_NOT_FOUND',
    )
  })
})
