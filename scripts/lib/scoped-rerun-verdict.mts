/**
 * Verdicts of one base re-run (merge-batch-main-red, merge-batch-remote-rerun) read from the scoped runner's per-file
 * lines (`<STATUS> tests/x.test.ts: <detail>`, fast-test-hang-classifier `classifyFileRun`). The re-run executes the
 * base commit's own runner, so this reads the line format already on main:
 *   - `TEST_FAIL`: reproduced on base, with the case names it lists.
 *   - `PASS`, and an `OPEN_HANDLE_HANG` whose process exited on its own after a complete all-pass summary (a leaked
 *     handle, parseOpenHandleHang): clean. The gate's runner has no exit probe and calls the same run a pass.
 *   - `TEST_TIMEOUT`, `INCONCLUSIVE`, and an `OPEN_HANDLE_HANG` killed at the wall cap: no verdict, never clean.
 */
import { type FileRunClass, parseOpenHandleHang } from './fast-test-hang-classifier.mts'
import { assertNever } from './merge-infra-verdict.mts'

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
const SCOPED_VERDICT_RE =
  /^(PASS|TEST_FAIL|TEST_TIMEOUT|OPEN_HANDLE_HANG|INCONCLUSIVE) (tests\/[\w./-]+\.test\.[cm]?[jt]sx?):(?: (.*))?$/
// fast-test-hang-classifier TEST_FAIL detail: `<n> of <m> test(s) failed: <case>; <case>`.
const SCOPED_CASES_RE = /^(\d+) of \d+ test\(s\) failed: (.+)$/

/** One file's verdict on base (`reproduced.cases` is `[]` when its summary named no usable case list). */
type ScopedFileVerdict =
  | { readonly kind: 'clean' }
  | { readonly kind: 'reproduced'; readonly cases: readonly string[] }
  | { readonly kind: 'no_verdict' }

/** Reproduced file -> failing case names the scoped runner listed (`[]`: failed without a usable case list). */
export type FailedCases = Readonly<Record<string, readonly string[]>>

function failedCaseNames(detail: string): readonly string[] {
  const c = SCOPED_CASES_RE.exec(detail)
  const names = c?.[2]?.split('; ') ?? []
  return names.length === Number(c?.[1]) ? names : []
}

function lineVerdict(status: FileRunClass, detail: string): ScopedFileVerdict {
  switch (status) {
    case 'PASS':
      return { kind: 'clean' }
    case 'TEST_FAIL':
      return { kind: 'reproduced', cases: failedCaseNames(detail) }
    case 'TEST_TIMEOUT':
    case 'INCONCLUSIVE':
      return { kind: 'no_verdict' }
    case 'OPEN_HANDLE_HANG': {
      const hang = parseOpenHandleHang(detail)
      switch (hang.kind) {
        case 'leaked_after_exit':
          return { kind: 'clean' }
        case 'killed_at_wall_cap':
          return { kind: 'no_verdict' }
        default:
          return assertNever(hang)
      }
    }
    default:
      return assertNever(status)
  }
}

/** A file named by several lines: no verdict outranks a reproduction, which outranks a clean run. */
function merged(a: ScopedFileVerdict, b: ScopedFileVerdict): ScopedFileVerdict {
  if (a.kind === 'no_verdict' || b.kind === 'clean') return a
  if (b.kind === 'no_verdict' || a.kind === 'clean') return b
  return { kind: 'reproduced', cases: [...new Set([...a.cases, ...b.cases])] }
}

function scopedFileVerdicts(scopedOutput: string): ReadonlyMap<string, ScopedFileVerdict> {
  const out = new Map<string, ScopedFileVerdict>()
  for (const line of scopedOutput.split('\n')) {
    const m = SCOPED_VERDICT_RE.exec(line.replace(ANSI_RE, '').trim())
    const file = m?.[2]
    if (!m || file === undefined) continue
    const verdict = lineVerdict(m[1] as FileRunClass, m[3] ?? '')
    const prev = out.get(file)
    out.set(file, prev ? merged(prev, verdict) : verdict)
  }
  return out
}

/**
 * A completed scoped-runner exit -> reproduced failures of `files` (a re-run never reproduces a file it was not asked
 * to run), or null (base state unknown) when any of them has no verdict, or the runner exited non-zero without naming
 * one for every file (a crashed loader / runner). Pure.
 */
export function scopedRerunCases(
  code: number,
  scopedOutput: string,
  files: readonly string[],
): FailedCases | null {
  const verdicts = scopedFileVerdicts(scopedOutput)
  const cases: Record<string, readonly string[]> = {}
  for (const f of files) {
    const v = verdicts.get(f)
    if (v === undefined) {
      if (code !== 0) return null
      continue
    }
    switch (v.kind) {
      case 'clean':
        break
      case 'no_verdict':
        return null
      case 'reproduced':
        cases[f] = [...v.cases].sort()
        break
      default:
        return assertNever(v)
    }
  }
  return cases
}
