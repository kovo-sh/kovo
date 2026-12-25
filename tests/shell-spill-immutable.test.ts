/**
 * Write-once `/kovo-scratch` spills: a `turn-N.txt` the model was already pointed at never changes, whichever runner
 * (a replaced container restarts its numbering) writes the next one. Hermetic: the real worker runner on the host.
 */
import assert from 'node:assert/strict'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { createShellExecRunner } from '../worker/shell-exec.ts'

const LINES = 2_000

function scratchOf(t: TestContext): { dir: string; outputs: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-spill-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const outputs = join(dir, 'outputs')
  mkdirSync(outputs)
  return { dir, outputs }
}

/** Run a command whose output (`LINES` lines of `word`) always spills; returns the spill path. */
async function spill(run: ReturnType<typeof createShellExecRunner>, word: string): Promise<string> {
  const res = await run({ command: `yes ${word} | head -n ${LINES}`, maxInlineBytes: 1_024 })
  assert.equal(res.exitCode, 0)
  assert.ok(res.truncated, 'the output spilled')
  assert.equal(readFileSync(res.outputPath, 'utf8'), `${word}\n`.repeat(LINES))
  return res.outputPath
}

describe('shell_exec spills are write-once', () => {
  test('a replacement runner over the same scratch numbers past the existing spills', async t => {
    const { dir, outputs } = scratchOf(t)
    const first = await spill(createShellExecRunner({ scratchDir: dir }), 'first')
    assert.equal(first, join(outputs, 'turn-1.txt'))
    const replacement = createShellExecRunner({ scratchDir: dir })
    assert.equal(await spill(replacement, 'second'), join(outputs, 'turn-2.txt'))
    assert.equal(await spill(replacement, 'third'), join(outputs, 'turn-3.txt'))
    assert.equal(readFileSync(first, 'utf8'), 'first\n'.repeat(LINES), 'turn-1.txt is unchanged')
  })

  test('concurrent runners over one scratch never share a spill file', async t => {
    const { dir, outputs } = scratchOf(t)
    const words = ['a', 'b', 'c', 'd']
    const paths = await Promise.all(
      words.map(word => spill(createShellExecRunner({ scratchDir: dir }), word)),
    )
    assert.equal(new Set(paths).size, words.length)
    for (const [i, path] of paths.entries())
      assert.equal(readFileSync(path, 'utf8'), `${words[i]}\n`.repeat(LINES))
    assert.equal(readdirSync(outputs).length, words.length)
  })

  test('a symlink planted at the next spill name is skipped, never written through', async t => {
    const { dir, outputs } = scratchOf(t)
    const target = join(dir, 'note.txt')
    writeFileSync(target, 'kept')
    symlinkSync(target, join(outputs, 'turn-1.txt'))
    symlinkSync(join(dir, 'absent'), join(outputs, 'turn-2.txt'))
    const path = await spill(createShellExecRunner({ scratchDir: dir }), 'x')
    assert.equal(path, join(outputs, 'turn-3.txt'))
    assert.equal(readFileSync(target, 'utf8'), 'kept')
  })

  test('a spill that cannot be created for any other reason fails the command', async t => {
    const { dir, outputs } = scratchOf(t)
    const run = createShellExecRunner({ scratchDir: dir })
    // The command replaces the spill dir with a file before it prints: ENOTDIR, never an endless name search.
    const command = `rmdir '${outputs}' && : > '${outputs}' && yes x | head -n ${LINES}`
    await assert.rejects(run({ command, maxInlineBytes: 1_024 }), { code: 'ENOTDIR' })
  })
})
