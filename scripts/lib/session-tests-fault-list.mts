/**
 * `session-tests.mts --fault-list <list>`: many planted faults in one call. The list has one JSON object per line,
 *
 *   {"patch":"faults/1.patch","files":["tests/a.test.ts","tests/b.test.ts"]}
 *
 * the patch as `git diff` writes it, named from the folder of the list, and the test files as named from here. Each patch
 * is for the worktree as it is now, uncommitted changes included.
 *
 * The list is one fault tree (session-tests-fault.mts): a copy of the worktree with a generated test file per fault and test
 * file (session-tests-planted.mts). It is asked for, leased, batched, judged and run again like any test files; only what
 * such a file says is read by `unpackOutcome`, and the request names the test file behind each generated one, so that a
 * machine gets no fault whose test file it may not run. Without a machine for about a minute the faults start here, first one
 * first; the machines take them from the other end.
 */
import { isUtf8 } from 'node:buffer'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import {
  FAULT_EXIT,
  type FaultIo,
  type FileVerdict,
  inScratch,
  reportFault,
  runFaultFiles,
} from './session-tests-fault.mts'
import { copyTree, NO_RUNNER_ENV, PLANTED_PREFIX, runPlanted } from './session-tests-planted.mts'
import { ranWhere, snapshotWorktree, topOf } from './session-tests-run.mts'

interface Planted {
  /** The patch as the list names it. */
  readonly name: string
  readonly patch: string
  readonly files: readonly string[]
}

/** The faults of the list at `path`; throws with what is wrong in which line. */
function readList(path: string, at: { readonly root: string; readonly cwd: string }): Planted[] {
  const lines = readFileSync(path, 'utf8').split('\n')
  const faults = lines.flatMap((line, i): Planted[] => {
    if (line.trim() === '') return []
    const wrong = (what: string) => new Error(`line ${i + 1}: ${what}`)
    let row: { readonly patch?: unknown; readonly files?: unknown } | null
    try {
      row = JSON.parse(line) as typeof row
    } catch {
      throw wrong('no JSON object')
    }
    const { patch: name, files: named } = row ?? {}
    if (typeof name !== 'string' || !Array.isArray(named) || named.length === 0)
      throw wrong('needs "patch" and "files"')
    const from = resolve(dirname(path), name)
    if (!existsSync(from)) throw wrong(`no patch ${name}`)
    const bytes = readFileSync(from)
    if (!isUtf8(bytes)) throw wrong(`${name} is no UTF-8 text`)
    const patch = bytes.toString('utf8')
    const files = [...new Set(named.map(f => relative(at.root, resolve(at.cwd, String(f)))))]
    for (const file of files)
      if (file.startsWith('..') || !(existsSync(join(at.root, file)) || patch.includes(file)))
        throw wrong(`no file ${file}`)
    return [{ name, patch, files }]
  })
  if (faults.length === 0) throw new Error('it names no fault')
  return faults
}

/** The generated test file. The patch is in it as text: a machine is kept from files that name what it lacks. */
const plantedBody = (
  file: string,
  patch: string,
) => `// @isolated: it runs a planted fault in a copy of the tree
import { ${runPlanted.name} } from '../scripts/lib/session-tests-planted.mts'
await ${runPlanted.name}(${JSON.stringify(file)}, ${JSON.stringify(patch)})
`

/** Run the faults of `list`; resolves to the exit code. */
export async function runFaultList(list: string, io: FaultIo): Promise<number> {
  const { env, out } = io
  const at = topOf(io.cwd, env)
  let faults: readonly Planted[]
  try {
    faults = readList(resolve(io.cwd, list), at)
  } catch (err) {
    out(`session-tests: --fault-list ${list}: ${(err as Error).message}`)
    return FAULT_EXIT.usage
  }
  /** Generated file -> the fault and the test file it runs. */
  const planted = new Map<string, { readonly fault: Planted; readonly file: string }>(
    faults.flatMap((fault, n) =>
      fault.files.map(
        (file, m) => [`${PLANTED_PREFIX}${n}-${m}.test.ts`, { fault, file }] as const,
      ),
    ),
  )
  const verdicts = await inScratch(env, scratch => {
    const tree = join(scratch, 'tree')
    copyTree(at.root, tree, snapshotWorktree(at.root, env))
    for (const [name, { fault, file }] of planted)
      writeFileSync(join(tree, name), plantedBody(file, fault.patch))
    const tmp = join(scratch, 'run/here/t') // the copies go to `run` (session-tests-planted.mts)
    mkdirSync(tmp, { recursive: true })
    const told = (line: string) =>
      out(
        line.replace(/\S+\.test\.ts/g, name => {
          const of = planted.get(name)
          return of ? `${of.file} with ${of.fault.name}` : name
        }),
      )
    return runFaultFiles([...planted.keys()], {
      ...{ root: at.root, tree, scratch, out: told },
      ...{ unheardMs: io.unheardMs, waitMs: io.waitMs },
      env: { ...env, TMPDIR: tmp, [NO_RUNNER_ENV]: '1' },
      behind: [...planted.values()].map(p => p.file),
    })
  })
  const byFault = new Map<Planted, FileVerdict[]>(faults.map(f => [f, []]))
  for (const v of verdicts) {
    const of = planted.get(v.file)
    if (of) byFault.get(of.fault)?.push({ ...v, file: of.file })
  }
  const exits = [...byFault].map(([f, rows]) => reportFault(`fault ${f.name}`, rows, out))
  const count = (exit: number) => exits.filter(e => e === exit).length
  const open = count(FAULT_EXIT.noVerdict)
  const there = verdicts.filter(v => v.where !== 'here')
  const here = { size: verdicts.length - there.length }
  out(`session-tests: ${ranWhere({ here, proven: new Map(there.map(v => [v.file, v.where])) })}`)
  out(
    `session-tests: ${faults.length} fault(s): ${count(FAULT_EXIT.caught)} caught, ` +
      `${count(FAULT_EXIT.notCaught)} NOT caught, ${open} without a verdict`,
  )
  return open > 0 ? FAULT_EXIT.noVerdict : 0
}
