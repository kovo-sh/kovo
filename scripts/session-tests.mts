#!/usr/bin/env node
/**
 * `node scripts/session-tests.mts <test files...>`: `node --test` per file, for a coding session. The files start here at
 * once; when a tests-only machine takes the run, no further file starts here (scripts/lib/session-tests-run.mts).
 * Exit: 0 every file passed, 1 a file failed, 2 usage, 128 + n ended by a signal.
 *
 * `node scripts/session-tests.mts --fault-tree <dir> <test files...>`, from the session's own worktree: do these tests notice
 * the fault planted in `<dir>`, another worktree or copy of this repository? They run on a tests-only machine, and wait for
 * one; a failure there is the answer and does not run again here (scripts/lib/session-tests-fault.mts). One line per file:
 * `passed`, `failed` with the first failed case, or `no answer` with the reason. Several may run at once.
 * Exit: 0 every file passed (the fault was NOT caught), 1 a test failed (caught), 2 usage, 3 no verdict (a file has no
 * answer, or the tree does not load), 128 + n ended by a signal.
 */
import { parseArgs } from 'node:util'
import { runFaultTree } from './lib/session-tests-fault.mts'
import { runSessionTests } from './lib/session-tests-run.mts'

function readArgs(): { files: string[]; tree: string | undefined } | null {
  try {
    const options = { 'fault-tree': { type: 'string' } } as const
    const { values, positionals } = parseArgs({ options, allowPositionals: true })
    const tree = values['fault-tree']
    return positionals.length > 0 && tree !== '' ? { files: positionals, tree } : null
  } catch (err) {
    process.stderr.write(`${(err as Error).message}\n`)
    return null
  }
}

const args = readArgs()
if (args === null) {
  process.stderr.write(
    'usage: node scripts/session-tests.mts [--fault-tree <dir>] <test files...>\n',
  )
  process.exitCode = 2
} else {
  const io = {
    cwd: process.cwd(),
    env: process.env,
    out: (line: string) => void process.stdout.write(`${line}\n`),
  }
  process.exitCode =
    args.tree === undefined
      ? await runSessionTests(args.files, io)
      : await runFaultTree(args.tree, args.files, io)
}
