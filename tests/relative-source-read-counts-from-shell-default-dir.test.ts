/**
 * A worker shell starts in the checkout, so a file read by its repo-relative path counts in the board's `readFiles`
 * exactly like one read by its `/repos` path (Rung 1, hermetic, `$0`): the real shell runner, engine, board and graph;
 * only the LLM and the worker container are stood in for.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { createShellExecRunner } from '../worker/shell-exec.ts'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'
import { bash, runRootOverCorpus } from './helpers/code-graph-root-run.ts'

function corpus(t: TestContext): string {
  const repo = writeCodeGraphCorpus()
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  return repo
}

/** The `app/` row `kovo-board open` prints after the Root ran `command`. */
async function appRow(t: TestContext, command: string): Promise<string | undefined> {
  const { seen } = await runRootOverCorpus(corpus(t), [
    bash(command),
    bash('kovo-board open'),
    ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
  ])
  const listed = seen.at(-1)!.findLast(m => m.role === 'tool')?.content ?? ''
  return String(listed)
    .split('\n')
    .find(line => line.startsWith('DIR\tapp/\t'))
}

describe('source reads by repo-relative path', () => {
  it('the real shell runner starts a command in the checkout', async t => {
    const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-rel-read-'))
    t.after(() => rmSync(scratchDir, { recursive: true, force: true }))
    const run = createShellExecRunner({ scratchDir })
    // `KOVO_REPO` stands in for the container's `/repos` mount.
    const read = await run({ command: 'cat app/base.py', env: { KOVO_REPO: corpus(t) } })
    assert.equal(read.exitCode, 0, read.stderr)
    assert.match(read.stdout, /class BaseView/)
  })

  for (const [command, readFiles] of [
    ['cat /repos/app/base.py', 1],
    ['cat app/base.py', 1],
    ['sed -n 1,20p ./app/base.py', 1],
    ['cd app && cat base.py views.py', 2],
    // Clean twins: the same words name no checkout file once the shell has left it.
    ['cd /tmp && cat app/base.py', 0],
    ['cd .. && cat app/base.py', 0],
    ['cat /tmp/app/base.py', 0],
  ] as const) {
    it(`\`${command}\` counts ${readFiles} of app/`, async t => {
      const row = `DIR\tapp/\topen\treadFiles=${readFiles}/2\tanchoredFiles=0`
      assert.equal(await appRow(t, command), row)
    })
  }
})
