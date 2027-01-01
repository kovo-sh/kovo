#!/usr/bin/env node
/**
 * Verdict-Flip parity-corpus pin guard (`R3-05`).
 *
 * Existing `tests/parity/corpus/*.json` cases are immutable pins: modifying or deleting one in
 * merge-base(<base>, HEAD)..HEAD requires a `Verdict-flip: <case>[,<case>...] <reason>` trailer on some commit in
 * the range naming that pin: a corpus pin's case id is its file basename without `.json`, a kernel suite's is its
 * basename without `.test.ts` (the repo-relative path also matches). A trailer authorizes only the pins it names. Newly added corpus cases are always allowed. Existing kernel suites (`KERNEL_TEST_RE`, or a
 * `@kernel` header tag at the merge-base) are pinned too: a `true <-> false` / `'confirmed' <-> 'rejected'`
 * flip or a removal of a verdict assertion in a modified/deleted suite needs the same trailer. `.test.*`
 * files are outside `check-kernel-review.ts` and `scripts/kernel-manifest.json`, so this is their only
 * verdict guard. The trailer read runs only when a pin was touched. Git-read failures fail closed (exit 3).
 *
 * Usage:
 *   node scripts/check-verdict-flip.ts [--base <ref>] [--root <dir>] [--json] [-h|--help]
 */
import { realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseUnifiedDiff, readProtectedPathspecDiff, resolveCommitBaseRef } from './check-contract-change.ts'
import type { ParsedDiffHunk } from './check-contract-change.ts'
import { KERNEL_TEST_RE } from './test-tiers.ts'
import { GATE_GIT_READ_FAILED_EXIT, gateGitRead, runGateFailingClosedOnGitRead } from './lib/gate-git.mts'
import { gateExits } from './lib/merge-infra-verdict.mts'
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './lib/git-commit-trailers.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CORPUS_DIR = 'tests/parity/corpus/'
/** A `Verdict-flip:` trailer VALUE: `<case>[,<case>...] <reason>` (the key is read by the one trailer grammar). */
const VERDICT_FLIP_VALUE_RE = /^(\S{2,})[ \t]+(\S.{5,})$/
const KERNEL_TAG_LINE_RE = /^\s*(?:\/\/|\/\*|\*)\s*@kernel\b/i
const KERNEL_TAG_HEADER_LINES = 40
const NO_PREFIX_CONFIG = ['-c', 'diff.mnemonicPrefix=false', '-c', 'diff.noprefix=false'] as const
const VERDICT_WORDS = 'confirmed|rejected|unconfirmed|denied|false_positive|not_confirmed'
const VERDICT_LITERAL_RE = new RegExp(`\\b(?:true|false)\\b|(['"])(?:${VERDICT_WORDS})\\1`, 'gi')

type Polarity = 'true' | 'false'
type PolarLine = { lineNo: number; text: string; polarity: Polarity }

/** One verdict assertion flipped or removed inside an existing kernel suite. */
export interface KernelSuiteVerdictFlip {
  file: string
  line: number
  before: string
  /** `null` = the verdict assertion was removed without an equal-polarity replacement. */
  after: string | null
}

export interface VerdictFlipRepoResult {
  ok: boolean
  range: string | null
  /** Existing corpus pins modified (`M`) or deleted (`D`) in the range. */
  touchedCorpusFiles: string[]
  /** Verdict assertion flips/removals in existing kernel `.test.ts` suites in the range. */
  kernelSuiteFlips: KernelSuiteVerdictFlip[]
  authorized: boolean
  /** Touched pins (corpus files and flipped kernel suites) no `Verdict-flip:` trailer names by case id. */
  unauthorizedPins: string[]
}

function stripLineComment(line: string): string {
  let quote: string | null = null
  let escaped = false
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!
    if (quote) {
      if (escaped) escaped = false
      else if (ch === '\\') escaped = true
      else if (ch === quote) quote = null
      continue
    }
    if (ch === '/' && line[i + 1] === '/') return line.slice(0, i)
    if (ch === "'" || ch === '"' || ch === '`') quote = ch
  }
  return line
}

const fromVerdictWord = (w: string): Polarity => (w.toLowerCase() === 'confirmed' ? 'true' : 'false')

/** Polarity of a verdict assertion / expected-verdict literal on one source line, or `null`. */
function extractVerdictPolarity(rawLine: string): Polarity | null {
  const line = stripLineComment(rawLine).trim()
  if (!line) return null
  const keys = 'confirmed|verdict|shouldConfirm|expectConfirmed|expectedConfirmed'
  const assertBool = new RegExp(`\\bassert\\.(?:strictEqual|equal)\\s*\\([^,]*\\b(?:${keys})\\b[^,]*,\\s*(true|false)\\b`, 'i').exec(line)
  if (assertBool) return assertBool[1]!.toLowerCase() as Polarity
  const assertStr = new RegExp(`\\bassert\\.(?:strictEqual|equal)\\s*\\([^,]*\\bverdict\\b[^,]*,\\s*['"](${VERDICT_WORDS})['"]`, 'i').exec(line)
  if (assertStr) return fromVerdictWord(assertStr[1]!)
  const assertOk = /\bassert\.ok\s*\(\s*(!)?\s*[^,)]*\b(?:confirmed|shouldConfirm)\b/i.exec(line)
  if (assertOk) return assertOk[1] ? 'false' : 'true'
  const cmpBool = new RegExp(`\\b(?:${keys})\\s*===?\\s*(true|false)\\b`, 'i').exec(line)
  if (cmpBool) return cmpBool[1]!.toLowerCase() as Polarity
  const cmpStr = new RegExp(`\\bverdict\\s*===?\\s*['"](${VERDICT_WORDS})['"]`, 'i').exec(line)
  if (cmpStr) return fromVerdictWord(cmpStr[1]!)
  const propBool = /['"]?(?:confirmed|shouldConfirm|expectConfirmed|expectedConfirmed)['"]?\s*:\s*(true|false)\b/.exec(line)
  if (propBool) return propBool[1]!.toLowerCase() as Polarity
  const propStr = new RegExp(`['"]?(?:verdict|expectedVerdict)['"]?\\s*:\\s*['"](${VERDICT_WORDS})['"]`, 'i').exec(line)
  if (propStr) return fromVerdictWord(propStr[1]!)
  return null
}

/** Verdict line identity with every polarity literal masked: same key = same case/assertion row. */
function verdictLineKey(text: string): string {
  return stripLineComment(text).trim().replace(/,\s*$/, '').replace(VERDICT_LITERAL_RE, '<V>').replace(/\s+/g, ' ')
}

function isOrderedSubsequence(sub: readonly Polarity[], sup: readonly Polarity[]): boolean {
  let j = 0
  for (const v of sub) {
    while (j < sup.length && sup[j] !== v) j += 1
    if (j === sup.length) return false
    j += 1
  }
  return true
}

/**
 * Per-hunk verdict polarity diff. Removed/added verdict lines pair by masked key; a key whose ordered
 * polarity sequence is not preserved (flip, swap, removal) is a hit. Lines whose key changed entirely
 * (renames, rewraps) fall back to per-polarity counts, so a lost polarity still fails closed.
 */
function findHunkVerdictFlip(file: string, hunk: ParsedDiffHunk): KernelSuiteVerdictFlip | null {
  const polar = (lines: ParsedDiffHunk['removed']): PolarLine[] =>
    lines.flatMap(l => {
      const polarity = extractVerdictPolarity(l.text)
      return polarity ? [{ ...l, polarity }] : []
    })
  const removed = polar(hunk.removed)
  if (removed.length === 0) return null
  const added = polar(hunk.added)
  const group = (lines: readonly PolarLine[]) => {
    const byKey = new Map<string, PolarLine[]>()
    for (const l of lines) byKey.set(verdictLineKey(l.text), [...(byKey.get(verdictLineKey(l.text)) ?? []), l])
    return byKey
  }
  const remByKey = group(removed)
  const addByKey = group(added)
  const hit = (rem: PolarLine, add: PolarLine | undefined): KernelSuiteVerdictFlip => ({
    file,
    line: add?.lineNo ?? rem.lineNo,
    before: rem.text.trim(),
    after: add ? add.text.trim() : null,
  })
  for (const [key, rems] of remByKey) {
    const adds = addByKey.get(key)
    if (!adds) continue
    if (isOrderedSubsequence(rems.map(r => r.polarity), adds.map(a => a.polarity))) continue
    const at = Math.max(0, rems.findIndex((r, i) => adds[i]?.polarity !== r.polarity))
    return hit(rems[at]!, adds[at] ?? adds.find(a => a.polarity !== rems[at]!.polarity))
  }
  const remLeft = removed.filter(r => !addByKey.has(verdictLineKey(r.text)))
  const addLeft = added.filter(a => !remByKey.has(verdictLineKey(a.text)))
  const count = (lines: readonly PolarLine[], p: Polarity) => lines.filter(l => l.polarity === p).length
  const flipped = remLeft.find(r => count(remLeft, r.polarity) > count(addLeft, r.polarity))
  if (!flipped) return null
  return hit(flipped, addLeft.find(a => a.polarity !== flipped.polarity))
}

/** Kernel suite membership is judged at the merge-base: the pinned version is the one being edited. */
function isKernelSuiteAtBase(rootDir: string, baseRef: string, file: string): boolean {
  if (KERNEL_TEST_RE.test(file)) return true
  const header = gateGitRead(rootDir, ['show', `${baseRef}:${file}`]).split(/\r?\n/, KERNEL_TAG_HEADER_LINES)
  return header.some(line => KERNEL_TAG_LINE_RE.test(line))
}

/** The case id a trailer must name to authorize an edit of `file` (corpus `.json` or kernel `.test.ts`). */
function pinCaseId(file: string): string {
  const base = file.slice(file.lastIndexOf('/') + 1)
  return base.endsWith('.test.ts') ? base.slice(0, -'.test.ts'.length) : base.replace(/\.json$/, '')
}

/**
 * Every case id named by a `Verdict-flip:` git trailer over `range` (comma-separated lists split), read with the one
 * trailer grammar (`git-commit-trailers.mts`): subject lines, indented lines and body prose never authorize, and every
 * trailer paragraph counts (not only git's last one). An unreadable log names no case (fail closed: unauthorized).
 * Also read by the pre-enqueue Proof-GT replay (pre-enqueue-proof-gt-replay.mts), where it names lost recorded cases.
 */
export function verdictFlipCaseIds(rootDir: string, range: string): Set<string> {
  const ids = new Set<string>()
  const commits = parseCommitTrailerLog(gateGitRead(rootDir, ['log', ...COMMIT_BODY_LOG_ARGS, range]), 'Verdict-flip')
  for (const value of (commits ?? []).flatMap(c => c.values)) {
    const m = VERDICT_FLIP_VALUE_RE.exec(value)
    if (m) for (const id of m[1]!.split(',')) if (id) ids.add(id)
  }
  return ids
}

function isSuitePath(file: string): boolean {
  return file.startsWith('tests/') && file.endsWith('.test.ts')
}

/** Verdict flips/removals in modified or deleted (never added) kernel `.test.ts` suites over `range`. */
function findKernelSuiteVerdictFlips(rootDir: string, baseRef: string, range: string): KernelSuiteVerdictFlip[] {
  const diffText = readProtectedPathspecDiff(rootDir, {
    nameStatusArgs: ['diff', '--name-status', '-z', '--no-renames', '--diff-filter=MD', range, '--', 'tests/'],
    diffArgs: [...NO_PREFIX_CONFIG, 'diff', '--no-ext-diff', '--no-renames', '--diff-filter=MD', '--unified=3', range],
    isProtected: isSuitePath,
  })
  const flips: KernelSuiteVerdictFlip[] = []
  for (const entry of parseUnifiedDiff(diffText)) {
    const fileFlips = entry.hunks.flatMap(h => findHunkVerdictFlip(entry.file, h) ?? [])
    if (fileFlips.length > 0 && isKernelSuiteAtBase(rootDir, baseRef, entry.file)) flips.push(...fileFlips)
  }
  return flips
}

export function checkVerdictFlipRepo(opts: { rootDir: string; baseRef: string | null }): VerdictFlipRepoResult {
  const baseRef = resolveCommitBaseRef(opts.rootDir, opts.baseRef)
  if (!baseRef) {
    return { ok: true, range: null, touchedCorpusFiles: [], kernelSuiteFlips: [], authorized: false, unauthorizedPins: [] }
  }
  const range = `${baseRef}..HEAD`
  const nameStatus = gateGitRead(opts.rootDir, ['diff', '--name-status', '-z', '--no-renames', '--diff-filter=MD', range, '--', CORPUS_DIR])
  const fields = nameStatus.split('\0').filter(Boolean)
  const touchedCorpusFiles: string[] = []
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const file = fields[i + 1]!
    if (file.startsWith(CORPUS_DIR) && file.endsWith('.json')) touchedCorpusFiles.push(file)
  }
  const kernelSuiteFlips = findKernelSuiteVerdictFlips(opts.rootDir, baseRef, range)
  if (touchedCorpusFiles.length === 0 && kernelSuiteFlips.length === 0) {
    return { ok: true, range, touchedCorpusFiles, kernelSuiteFlips, authorized: false, unauthorizedPins: [] }
  }
  const named = verdictFlipCaseIds(opts.rootDir, range)
  const pins = [...new Set([...touchedCorpusFiles, ...kernelSuiteFlips.map(f => f.file)])]
  const unauthorizedPins = pins.filter(f => !named.has(pinCaseId(f)) && !named.has(f))
  const authorized = unauthorizedPins.length === 0
  return { ok: authorized, range, touchedCorpusFiles, kernelSuiteFlips, authorized, unauthorizedPins }
}

export function formatVerdictFlipReport(r: VerdictFlipRepoResult): string {
  const label = r.range ?? '0 commits ahead of base'
  const n = r.touchedCorpusFiles.length + r.kernelSuiteFlips.length
  if (n === 0) return `check-verdict-flip [${label}]: PASS (no existing parity corpus pins or kernel suite verdicts touched)`
  const files = [
    ...r.touchedCorpusFiles.map(f => `  - ${f}`),
    ...r.kernelSuiteFlips.map(f => `  - ${f.file}:${f.line}: ${f.before} -> ${f.after ?? '(verdict assertion removed)'}`),
  ].join('\n')
  if (r.ok) return `check-verdict-flip [${label}]: PASS (${n} pinned verdict edit(s) authorized by Verdict-flip trailers naming each case)\n${files}`
  const missing = r.unauthorizedPins.map(f => `  - ${pinCaseId(f)} (${f})`).join('\n')
  return `check-verdict-flip [${label}]: FAIL existing parity corpus pins or kernel suite verdict assertions changed without a "Verdict-flip: <case>[,<case>...] <reason>" commit trailer naming each pin:\n${files}\nUnnamed case ids:\n${missing}\nAdd new cases as new files/tests, or add a trailer naming each case id to authorize the verdict change.`
}

const usage = `Kovo Verdict-Flip parity-corpus pin guard (R3-05)

Usage:
  node scripts/check-verdict-flip.ts [options]

Options:
  --base <ref>             Check merge-base(<ref>, HEAD)..HEAD (default: auto merge-base)
  --root <dir>             Repository root directory (default: repo root)
  --json                   Emit structured JSON result
  -h, --help               Show this help
`

/**
 * main()'s exit vocabulary (callers grade this gate through it): 0 pass, 1 verdict flip without its trailer; 2 usage
 * and GATE_GIT_READ_FAILED_EXIT (a verdict-bearing git read failed) name no verdict.
 */
export const VERDICT_FLIP_EXITS = gateExits({
  verdicts: { 0: 'pass', 1: 'fail' },
  faults: { usage: 2, gitRead: GATE_GIT_READ_FAILED_EXIT },
})

export function main(argv: string[] = process.argv.slice(2)): number {
  let rootDir = REPO_ROOT
  let baseRef: string | null = null
  let json = false
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--help' || arg === '-h') { process.stdout.write(usage); return 0 }
    if (arg === '--json') { json = true; continue }
    const next = argv[i + 1]
    if (arg === '--base' && next !== undefined) { baseRef = next; i += 1; continue }
    if (arg === '--root' && next) { rootDir = resolve(next); i += 1; continue }
    process.stderr.write(arg === '--base' || arg === '--root' ? `error: ${arg} requires a value\n` : `error: unknown argument '${arg}'\n`)
    return 2
  }
  return runGateFailingClosedOnGitRead('check-verdict-flip', json, () => {
    const result = checkVerdictFlipRepo({ rootDir, baseRef })
    if (json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    else (result.ok ? process.stdout : process.stderr).write(`${formatVerdictFlipReport(result)}\n`)
    return result.ok ? 0 : 1
  })
}

// Node realpaths import.meta.url: compare it to the realpath'd argv[1], so a symlinked path still runs main().
const isMain = process.argv[1] ? import.meta.url === pathToFileURL(realpathSync(resolve(process.argv[1]))).href : false
if (isMain) process.exit(main())
