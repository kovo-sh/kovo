/**
 * The typed `grep_source` scan-root refusal on the `host-compute` worker lane.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { scanGrepSourceTree } from '../src/server/discovery/providers/phase0/untrusted-task-worker-entry.ts'

const roots: string[] = []
after(async () => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
  const { closeSharedUntrustedComputePool } =
    await import('../src/server/runtime/sandbox/untrusted-compute-pool.ts')
  await closeSharedUntrustedComputePool()
})

function repo(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-callchain-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

describe('grep_source off the event loop (host-compute lane)', () => {
  const grepRepo = (): string =>
    repo(
      Object.fromEntries(
        Array.from({ length: 400 }, (_, i) => [
          `pkg${i % 8}/routes/r${i}.ts`,
          `export const r${i} = 1\n// needle-${i % 3}\nconst NeedleCase = ${i}\n`,
        ]),
      ),
    )

  test('a scan start outside the canonical root is a typed refusal, not an error-message match', () => {
    const root = grepRepo()
    const req = {
      canonicalRoot: join(root, 'pkg0'),
      start: root,
      query: 'needle',
      offset: 0,
      pageSize: 5,
      maxFiles: 10,
      maxFileBytes: 4096,
      maxRetained: 10,
      maxSnippetChars: 80,
    }
    assert.deepEqual(scanGrepSourceTree(req), { refused: 'PATH_OUTSIDE_REPO' })
  })
})
