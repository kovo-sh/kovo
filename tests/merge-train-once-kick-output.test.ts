/**
 * systemic-cbbb688870 P2-3: the DAG landing wait's one-shot `--once` drain (merge-train-queue.mjs `createDagMergeTrain`
 * `kick` -> merge-train-once-kick.mts `runOnceDrain`) streams the child's output, never buffers it: a real child that
 * writes 2 MiB of stderr (past execFile's 1 MiB default `maxBuffer`, which SIGTERMed the drain) runs to its end, its
 * stderr reaches the log line by line, and its `--json` summary is parsed.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { runOnceDrain } from '../scripts/lib/merge-train-once-kick.mts'

const LINE = 'x'.repeat(1023) // 1 KiB with its newline
const LINES = 2048 // 2 MiB of stderr

const child = (summary: string, code: number) =>
  [
    `const line = ${JSON.stringify(LINE)} + '\\n'`,
    `let n = 0`,
    `const pump = () => {`,
    `  while (n < ${LINES}) { n++; if (!process.stderr.write(line)) return process.stderr.once('drain', pump) }`,
    `  process.stderr.write('drain finished\\n')`,
    `  process.stdout.write(${JSON.stringify(summary)}, () => process.exit(${code}))`,
    `}`,
    `pump()`,
  ].join('\n')

test('a 2 MiB stderr drain runs to its end, streams every line to the log, and returns its summary', async () => {
  const said: string[] = []
  const summary = JSON.stringify({ status: 'DRAINED', landed: 3 })
  const r = await runOnceDrain(process.execPath, ['-e', child(`${summary}\n`, 0)], {
    cwd: process.cwd(),
    env: process.env,
    say: l => said.push(l),
  })
  assert.deepEqual(r, { status: 'DRAINED', landed: 3 })
  assert.equal(said.filter(l => l === LINE).length, LINES, 'every stderr line reached the log')
  assert.equal(said.at(-1), 'drain finished', 'the drain was never killed mid-output')
})

test('a drain that exits non-zero with no summary is CYCLE_FAILED naming its exit and last stderr line', async () => {
  const said: string[] = []
  const r = await runOnceDrain(process.execPath, ['-e', child('', 3)], {
    cwd: process.cwd(),
    env: process.env,
    say: l => said.push(l),
  })
  assert.deepEqual(r, {
    status: 'CYCLE_FAILED',
    error: 'merge-queue-daemon --once exit 3: drain finished',
  })
})
