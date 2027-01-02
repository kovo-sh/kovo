/**
 * What a test shard on a tests-only machine (pool-registry `testsOnly`) proved, and the files it keeps getting wrong.
 * Such a machine lacks Docker, KVM or Linux itself, so only a file whose every case ran and passed there, or that
 * skipped exactly the cases it also skips on Linux, counts as checked. Any other file is `open`: the pre-queue check
 * (`pre-enqueue-sharded.mts`) or the merge gate (`tests-only-gate.mts`) runs it again on another pool node, and that
 * run decides as any run there does: a file without a failed case is settled, whatever it skipped, and one without a
 * result stays open. A `todo` case is a known gap that no other machine closes: it leaves nothing open.
 *
 * Receipt: `suites` (one row per file the runner finished, `suiteCasesField`). A file skipped cases when it has fewer
 * passed or `todo` than total cases, or none at all. A receipt without rows (an older checkout, or a red run that names no file)
 * leaves every file open.
 *
 * A skipped `describe` block counts as one skipped case, however many cases it holds: node:test never names them. So a
 * file with such a block beside cases that passed stays open too. For one file content, the same block name on two
 * machines is the same block.
 *
 * Record: `<state dir>/tests-only-second-runs.jsonl`, append-only, one row per file that failed only on the tests-only
 * machine or skipped cases there (`SecondRunRow`). It is no flake ledger: no timeout or flake rate reads it. A file with
 * a row for its present content (git blob) stays off tests-only machines (`testsOnlyRules`), unless every such row
 * names the cases both machines skipped and all these sets are equal. Then it may run there again, and is proven when it
 * skips exactly that set and passes the rest. Equal counts alone say nothing: they may be other cases.
 * A file that names Docker's or KVM's own switches stays off them without a row.
 */
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

/** One finished test file of a runner report. */
export interface SuiteCases {
  readonly file: string
  readonly ok: boolean
  readonly tests: number
  readonly pass: number
  /** Cases that did not pass (skipped, todo, or a quarantined failure). */
  readonly skipped: number
  /** Those of `skipped` that are marked `todo`; 0 from an older checkout. */
  readonly todo: number
  /**
   * The skipped cases by name (runtime-profile.ts `skippedCaseNames`), without the `todo` ones. Null unless the file
   * passed, with at least one passed case, and each of them has a name of its own; null from an older checkout. A
   * tests-only machine's names are untrusted: only ever compared, or written as JSON.
   */
  readonly skippedNames: readonly string[] | null
  /** The runner's failure reason (a timeout included); '' when it passed. */
  readonly reason: string
}

const isCount = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 0

/** A list of different names; null: it is none. */
function readNames(v: unknown): readonly string[] | null {
  if (!Array.isArray(v) || !v.every(n => typeof n === 'string')) return null
  return new Set(v).size === v.length ? v : null
}

/** Whether two lists from `readNames` name the same cases. */
const sameNames = (a: readonly string[], b: readonly string[]): boolean => {
  const known = new Set(a)
  return a.length === b.length && b.every(n => known.has(n))
}

function readRow(v: unknown): SuiteCases | null {
  const o = v as Partial<SuiteCases> | null
  if (typeof o?.file !== 'string' || typeof o.ok !== 'boolean') return null
  if (!isCount(o.tests) || !isCount(o.pass) || o.pass > o.tests) return null
  const skipped = Math.max(0, o.tests - o.pass, isCount(o.skipped) ? o.skipped : 0)
  const todo = isCount(o.todo) ? o.todo : 0
  const reason = typeof o.reason === 'string' ? o.reason : ''
  const names = o.ok && o.pass > 0 ? readNames(o.skippedNames) : null
  const skippedNames = names?.length === skipped - todo ? names : null
  return {
    file: o.file,
    ok: o.ok,
    tests: o.tests,
    pass: o.pass,
    skipped,
    todo,
    skippedNames,
    reason,
  }
}

/** The receipt field of a receipt's `suites`: absent unless every row is well-formed. */
export function suiteCasesField(rows: unknown): { suites?: SuiteCases[] } {
  if (!Array.isArray(rows)) return {}
  const suites = rows.flatMap(r => readRow(r) ?? [])
  return suites.length === rows.length ? { suites } : {}
}

/** The receipt field of a run-fast-tests.sh report; absent when the report is red for more than its test files. */
export function reportSuiteCases(report: {
  readonly files: readonly object[]
  readonly failedFiles: readonly { readonly file: string; readonly reason: string }[]
  readonly staleEntries: readonly unknown[]
  readonly ledgerDrift: readonly unknown[]
}): { suites?: SuiteCases[] } {
  if (report.staleEntries.length || report.ledgerDrift.length) return {}
  const why = new Map(report.failedFiles.map(f => [f.file, f.reason]))
  return suiteCasesField(
    report.files.map(f => ({ ...f, reason: why.get((f as { file?: string }).file ?? '') ?? '' })),
  )
}

/** A file a tests-only machine left open. `unrun`: it has no result, which says nothing about the file itself. */
export type OpenFile = { readonly file: string; readonly reason: string } & (
  | { readonly why: 'failed' | 'unrun' }
  | { readonly why: 'skipped'; readonly names: SuiteCases['skippedNames'] }
)

/** File -> the cases its present content skips on Linux and on a tests-only machine alike. */
export type UsualSkips = ReadonlyMap<string, readonly string[]>

/**
 * The files of `handed` that the conclusive receipt `r` of a tests-only machine does not prove; `usual` is the record's
 * (`testsOnlyRules`). A receipt with two rows for one file proves none.
 */
export function openFiles(
  r: { readonly ok: boolean; readonly suites?: readonly SuiteCases[] },
  handed: readonly string[],
  usual: UsualSkips,
): OpenFile[] {
  const suites = r.suites ?? []
  const rows = new Map(suites.map(s => [s.file, s]))
  const doubled = rows.size !== suites.length
  // Red without a failing file: the fault is the machine's or the tree's, so no pass in it counts.
  const unnamed = !r.ok && !handed.some(f => rows.get(f)?.ok === false)
  return handed.flatMap((file): OpenFile[] => {
    const row = rows.get(file)
    if (!row || unnamed || doubled)
      return [{ file, why: 'unrun', reason: 'no result for this file' }]
    if (!row.ok) return [{ file, why: 'failed', reason: row.reason }]
    const unproven = row.skipped - row.todo
    if (row.pass > 0 && unproven === 0) return []
    const names = row.skippedNames
    const expected = usual.get(file)
    // `names` holds every case that did not pass, so the others did.
    if (row.pass > 0 && names && expected && sameNames(names, expected)) return []
    return [{ file, why: 'skipped', reason: `${unproven} of ${row.tests} cases skipped`, names }]
  })
}

interface Machine {
  readonly node: string
  readonly os: string
}

/** One line of the record. */
export interface SecondRunRow {
  readonly at: string
  /** The checked branch head. */
  readonly commit: string
  readonly file: string
  /** The file's git blob in the checked tree: the row holds for exactly this content. */
  readonly blob: string
  readonly why: 'failed' | 'skipped'
  /** The tests-only machine's failure, or how many cases it skipped. */
  readonly reason: string
  readonly first: Machine
  /** The deciding machine; `skipped`: the cases it skipped too (null: a merge gate's log does not say). */
  readonly second: Machine & { readonly skipped: number | null }
  /** The cases each machine skipped; absent when either list is unknown, and in older rows. */
  readonly names?: { readonly first: readonly string[]; readonly second: readonly string[] }
}

type Env = Readonly<Record<string, string | undefined>>
type Say = (line: string) => void

export const secondRunRecordPath = (env: Env): string =>
  join(resolveKovoStateDir(env), 'tests-only-second-runs.jsonl')

/** File -> git blob of `files` at `commit` (a file it does not have is absent). */
function blobsAt(repo: string, commit: string, files: readonly string[]): Map<string, string> {
  if (files.length === 0) return new Map()
  const r = spawnSync('git', ['-C', repo, 'ls-tree', '-z', commit, '--', ...files], {
    encoding: 'utf8',
    maxBuffer: Number.POSITIVE_INFINITY,
  })
  if (r.status !== 0) throw new Error(`git ls-tree ${commit}: ${r.stderr || String(r.error)}`)
  const out = new Map<string, string>()
  for (const entry of r.stdout.split('\0')) {
    const m = /^\d+ blob ([0-9a-f]+)\t(.*)$/s.exec(entry)
    if (m) out.set(m[2], m[1])
  }
  return out
}

/** What a row says about its file's content; `skips`: the cases both machines skipped alike, null when it shows no such set. */
interface RecordRow {
  readonly file: string
  readonly blob: string
  readonly skips: readonly string[] | null
}

function readSkips(row: Partial<SecondRunRow>): RecordRow['skips'] {
  const [first, second] = [readNames(row.names?.first), readNames(row.names?.second)]
  return row.why === 'skipped' && first && second && sameNames(first, second) ? second : null
}

function readRecord(path: string, say: Say): RecordRow[] {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT')
      say(`TESTS_ONLY_RECORD_UNREADABLE path=${path} (${String(err)}); open files just run twice`)
    return []
  }
  const lines = text.split('\n').filter(Boolean)
  const rows = lines.flatMap(line => {
    try {
      const o = JSON.parse(line) as Partial<SecondRunRow> | null
      return typeof o?.file === 'string' && typeof o.blob === 'string'
        ? [{ file: o.file, blob: o.blob, skips: readSkips(o) }]
        : []
    } catch {
      return [] // a torn line, counted below
    }
  })
  if (rows.length < lines.length)
    say(`TESTS_ONLY_RECORD_SKIPPED lines=${lines.length - rows.length} path=${path}`)
  return rows
}

/**
 * A test file that names one of these needs a pool node: the switch and header of the Docker suites, and the KVM device.
 * Whatever else skips cases elsewhere is found by its first run.
 */
export const POOL_ONLY_RE = `KOVO_REQUIRE_DOCKER_TESTS|@landing-docker-images|/dev/kvm`

/** The files under tests/ at `commit` that match `POOL_ONLY_RE`. Throws when git cannot tell. */
function poolOnlyFiles(repo: string, commit: string): string[] {
  const grep = ['grep', '-lzE', '--full-name', POOL_ONLY_RE, commit, '--', 'tests']
  const r = spawnSync('git', ['-C', repo, ...grep], {
    encoding: 'utf8',
    maxBuffer: Number.POSITIVE_INFINITY,
  })
  // 1: no file names one.
  if (r.status !== 0 && r.status !== 1)
    throw new Error(`git grep ${commit}: ${r.stderr || String(r.error)}`)
  const hits = r.stdout.split('\0').filter(Boolean)
  return hits.map(hit => hit.slice(commit.length + 1))
}

/** Which files of a check or gate tests-only machines may get, and what the record lets them skip. */
export interface TestsOnlyRules {
  /** No tests-only machine may get these. */
  readonly keptOff: ReadonlySet<string>
  readonly usual: UsualSkips
}

/**
 * The rules for `tests`, in the pre-queue check and in the merge gate alike. Kept off: those that need Docker or KVM
 * (`POOL_ONLY_RE`), and those with a row for the content they have at `commit`, unless all these rows show one and the
 * same set of skipped cases on both machines; that set is then the file's usual one.
 */
export function testsOnlyRules(
  at: { readonly repo: string; readonly commit: string; readonly env: Env; readonly say: Say },
  tests: readonly string[],
): TestsOnlyRules {
  const selected = new Set(tests)
  const rows = readRecord(secondRunRecordPath(at.env), at.say).filter(r => selected.has(r.file))
  const blobs = blobsAt(at.repo, at.commit, [...new Set(rows.map(r => r.file))])
  const keptOff = new Set(poolOnlyFiles(at.repo, at.commit).filter(f => selected.has(f)))
  const usual = new Map<string, readonly string[]>()
  for (const { file, blob, skips } of rows) {
    if (blobs.get(file) !== blob) continue
    const before = usual.get(file) ?? skips
    if (skips && before && sameNames(before, skips)) usual.set(file, skips)
    else keptOff.add(file)
  }
  for (const file of keptOff) usual.delete(file)
  return { keptOff, usual }
}

/**
 * Append what the second run `suites` says about `open`: a file that failed on the tests-only machine and passed now,
 * and every file that skipped cases there. A failure on both machines is the branch's, never a row. A write error is
 * one line: the verdict stands without the row, and the file runs twice again next time.
 */
export function recordSecondRun(o: {
  readonly repo: string
  /** The branch head, and the merged commit both machines ran. */
  readonly tip: string
  readonly merged: string
  readonly env: Env
  readonly say: Say
  readonly first: Machine
  readonly second: Machine
  readonly open: readonly OpenFile[]
  readonly suites: readonly (Pick<SuiteCases, 'file' | 'ok' | 'skippedNames'> & {
    readonly skipped: number | null
  })[]
}): void {
  const ran = new Map(o.suites.map(s => [s.file, s]))
  const path = secondRunRecordPath(o.env)
  try {
    const settled = o.open.flatMap(left => {
      const { file, why, reason } = left
      const again = ran.get(file)
      if (!again || why === 'unrun' || (why === 'failed' && !again.ok)) return []
      const [first, second] = [why === 'skipped' ? left.names : null, again.skippedNames]
      const names = first && second ? { names: { first, second } } : {}
      return [{ file, why, reason, skipped: again.skipped, names }]
    })
    const blobs = blobsAt(
      o.repo,
      o.merged,
      settled.map(s => s.file),
    )
    const rows = settled.flatMap(({ file, why, reason, skipped, names }): SecondRunRow[] => {
      const blob = blobs.get(file)
      if (!blob) return []
      const at = new Date().toISOString()
      const second = { ...o.second, skipped }
      return [{ at, commit: o.tip, file, blob, why, reason, first: o.first, second, ...names }]
    })
    if (rows.length === 0) return
    mkdirSync(dirname(path), { recursive: true })
    appendFileSync(path, rows.map(r => `${JSON.stringify(r)}\n`).join(''))
    for (const r of rows)
      o.say(
        `TESTS_ONLY_SECOND_RUN file=${r.file} why=${r.why} first=${r.first.node} second=${r.second.node} ` +
          `second_skipped=${r.second.skipped ?? 'unknown'} reason=${JSON.stringify(r.reason)}`,
      )
  } catch (err) {
    o.say(`TESTS_ONLY_RECORD_FAILED path=${path} (${String(err)})`)
  }
}
