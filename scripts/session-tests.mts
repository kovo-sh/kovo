#!/usr/bin/env node
/**
 * `node scripts/session-tests.mts <test files...>`: `node --test` per file, for a coding session. The files start here at
 * once; when a tests-only machine takes the run, no further file starts here (scripts/lib/session-tests-run.mts).
 * Exit: 0 every file passed, 1 a file failed, 2 usage, 128 + n ended by a signal.
 *
 * `node scripts/session-tests.mts --fault-tree <dir> <test files...>`, from the session's own worktree: do these tests notice
 * the fault planted in `<dir>`, another worktree or copy of this repository? They wait about a minute for a tests-only machine,
 * then start here; a machine that comes later takes what has not started. A failure there is the answer and does not run
 * again here (scripts/lib/session-tests-fault.mts). One line per file:
 * `passed`, `failed` with the first failed case, or `no answer` with the reason. Several may run at once.
 * Exit: 0 every file passed (the fault was NOT caught), 1 a test failed (caught), 2 usage, 3 no verdict (a file has no
 * answer, or the tree does not load), 128 + n ended by a signal.
 *
 * `node scripts/session-tests.mts --fault-list <list>`: many faults in one call, on every tests-only machine that comes free,
 * and here, a few at a time, from about a minute on, whenever none has the list.
 * One line per fault, `{"patch":"1.patch","files":["tests/a.test.ts"]}`: a `git diff` against this worktree as it is now, its
 * path from the folder of the list, and the test files to run on it (scripts/lib/session-tests-fault-list.mts). The same
 * lines per fault as above, then how many files ran here and on which machine, and the counts. The verdicts are printed at the
 * end.
 * Exit: 0 every fault has a verdict (caught or NOT caught: read the lines), 2 usage, 3 a fault has none, 128 + n as above.
 */
import { parseArgs } from 'node:util'
import { runFaultTree } from './lib/session-tests-fault.mts'
import { runFaultList } from './lib/session-tests-fault-list.mts'
import { runSessionTests } from './lib/session-tests-run.mts'

type Args =
  | { readonly kind: 'files'; readonly files: string[] }
  | { readonly kind: 'tree'; readonly tree: string; readonly files: string[] }
  | { readonly kind: 'list'; readonly list: string }

function readArgs(): Args | null {
  try {
    const options = { 'fault-tree': { type: 'string' }, 'fault-list': { type: 'string' } } as const
    const { values, positionals: files } = parseArgs({ options, allowPositionals: true })
    const { 'fault-tree': tree, 'fault-list': list } = values
    if (list !== undefined)
      return list !== '' && tree === undefined && files.length === 0 ? { kind: 'list', list } : null
    if (files.length === 0 || tree === '') return null
    return tree === undefined ? { kind: 'files', files } : { kind: 'tree', tree, files }
  } catch (err) {
    process.stderr.write(`${(err as Error).message}\n`)
    return null
  }
}

const args = readArgs()
if (args === null) {
  process.stderr.write(
    'usage: node scripts/session-tests.mts [--fault-tree <dir>] <test files...>\n' +
      '       node scripts/session-tests.mts --fault-list <list>\n',
  )
  process.exitCode = 2
} else {
  const io = {
    cwd: process.cwd(),
    env: process.env,
    out: (line: string) => void process.stdout.write(`${line}\n`),
  }
  const run = () => {
    switch (args.kind) {
      case 'files':
        return runSessionTests(args.files, io)
      case 'tree':
        return runFaultTree(args.tree, args.files, io)
      case 'list':
        return runFaultList(args.list, io)
    }
  }
  process.exitCode = await run()
}
