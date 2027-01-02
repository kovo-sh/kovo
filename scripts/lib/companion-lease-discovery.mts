/**
 * PROOF-GT-BLITZ-NOW a: high-fan-in census tests never become pre-dispatch companion leases.
 *
 * A pre-dispatch companion (kovo-dispatch-dag-lease.mjs `expandCompanionLeases`) is an EXCLUSIVE lease: while one
 * worker holds it, every other job that wants the same file waits. A whole-repo census / contract suite (one that
 * walks `src/server/kernel/**` or imports dozens of `src/` modules) is wanted by nearly every job, so auto-leasing it
 * serializes unrelated lanes behind one holder. The classification is structural, never a file-name list: a test's
 * direct `src/` fan-in is the number of distinct tracked `src/` code files it names through a runtime import, a path
 * literal, or a directory it scans (every tracked code file below the directory counts), read with the merge gate's
 * own scanner (test-impact-scan.mts `scanSource`). A test at or above `HIGH_FANIN_CENSUS_MIN_SOURCES` is skipped from
 * auto-expansion (COMPANION_LEASE_SKIPPED_HIGH_FANIN); a lease that names it explicitly is untouched (candidates never
 * include already-leased files), and the merge train still runs it on every merged tree that impacts it.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { FAST_TEST_FILE_RE } from './dispatch-lease-rules.mts'
import { isCodeFile } from './test-impact-code-file.mts'
import { scanSource } from './test-impact-scan.mts'

/** Distinct direct `src/` sources at which a test is a whole-repo census suite (operator-set in the brief). */
export const HIGH_FANIN_CENSUS_MIN_SOURCES = 15 // kovo-cap: physical:COMPANION_LEASE_HIGH_FANIN
const SOURCE_ROOT = 'src'
const GIT_LS_BUFFER_BYTES = 64 * 1024 * 1024

export type CompanionFanInSplit =
  | {
      readonly kind: 'split'
      readonly keep: readonly string[]
      readonly highFanIn: readonly string[]
    }
  | {
      readonly kind: 'unreadable'
      readonly keep: readonly string[]
      readonly unmeasured: readonly string[]
      readonly reason: string
    }

type SourceIndex =
  | {
      readonly kind: 'indexed'
      readonly files: ReadonlySet<string>
      readonly sorted: readonly string[]
    }
  | { readonly kind: 'unreadable'; readonly reason: string }

function indexSources(repoRoot: string): SourceIndex {
  const ls = spawnSync('git', ['-C', repoRoot, 'ls-files', '-z', '--', SOURCE_ROOT], {
    encoding: 'utf8',
    maxBuffer: GIT_LS_BUFFER_BYTES,
  })
  if (ls.status !== 0)
    return { kind: 'unreadable', reason: `git ls-files exit ${ls.status}: ${ls.stderr.trim()}` }
  const sorted = ls.stdout.split('\0').filter(isCodeFile).sort()
  return { kind: 'indexed', files: new Set(sorted), sorted }
}

/** Repo-relative target of a scanned spec, or null for a bare / builtin specifier or a path outside `src/`. */
function repoTarget(test: string, spec: string): string | null {
  const s = spec.replace(/\/+$/, '')
  const rel = s.startsWith('.') ? posix.normalize(posix.join(posix.dirname(test), s)) : s
  return rel === SOURCE_ROOT || rel.startsWith(`${SOURCE_ROOT}/`) ? rel : null
}

/** Distinct tracked `src/` code files `test` names directly (imports, path literals, scanned directories). */
export function directSourceFanIn(
  test: string,
  source: string,
  index: ReadonlySet<string>,
  sorted: readonly string[],
): number {
  const { deps, dirPrefixes } = scanSource(source, true)
  const hit = new Set<string>()
  for (const spec of [...deps.map(d => d.spec), ...dirPrefixes.map(d => d.prefix)]) {
    const t = repoTarget(test, spec)
    if (t === null) continue
    if (index.has(t)) hit.add(t)
    else for (const f of sorted) if (f.startsWith(`${t}/`)) hit.add(f)
  }
  return hit.size
}

/**
 * Splitter over one repository checkout: `split(files)` keeps every non-test companion and every test below the
 * census threshold, and reports the high-fan-in tests. The `src/` index is read once, on the first test candidate;
 * an unreadable index or test file admits no test (`unmeasured`) and names the cause.
 */
export function companionFanInSplitter(
  repoRoot: string,
): (files: readonly string[]) => CompanionFanInSplit {
  let index: SourceIndex | undefined
  const fanIn = new Map<string, number>()
  return files => {
    const tests = files.filter(f => FAST_TEST_FILE_RE.test(f))
    const others = files.filter(f => !FAST_TEST_FILE_RE.test(f))
    if (!tests.length) return { kind: 'split', keep: [...files], highFanIn: [] }
    index ??= indexSources(repoRoot)
    if (index.kind === 'unreadable')
      return { kind: 'unreadable', keep: others, unmeasured: tests, reason: index.reason }
    const highFanIn: string[] = []
    const keep = [...others]
    for (const test of tests) {
      let n = fanIn.get(test)
      if (n === undefined) {
        let source: string
        try {
          source = readFileSync(join(repoRoot, test), 'utf8')
        } catch (err) {
          return {
            kind: 'unreadable',
            keep: others,
            unmeasured: tests,
            reason: `${test}: ${(err as Error).message}`,
          }
        }
        n = directSourceFanIn(test, source, index.files, index.sorted)
        fanIn.set(test, n)
      }
      ;(n >= HIGH_FANIN_CENSUS_MIN_SOURCES ? highFanIn : keep).push(test)
    }
    return { kind: 'split', keep: keep.sort(), highFanIn }
  }
}
