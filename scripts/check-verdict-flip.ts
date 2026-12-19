#!/usr/bin/env node
/**
 * Verdict-Flip parity-corpus pin guard (`R3-05`).
 *
 * Existing `tests/parity/corpus/*.json` cases are immutable pins: modifying or deleting one in
 * merge-base(<base>, HEAD)..HEAD requires a `Verdict-flip: <case> <reason>` trailer on some commit in the
 * range. Newly added corpus cases are always allowed. Kernel `.test.ts` edits are covered by the independent
 * R3-05 kernel review (`check-kernel-review.ts`), not by this guard. One `git diff --name-status` decides the
 * common case; the trailer read runs only when a pin was touched. Git-read failures fail closed (exit 3).
 *
 * Usage:
 *   node scripts/check-verdict-flip.ts [--base <ref>] [--root <dir>] [--json] [-h|--help]
 */
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { resolveCommitBaseRef } from './check-contract-change.ts'
import { checkChoreographyTwinCoverage, formatChoreographyTwinReport } from './check-choreography-twin-coverage.ts'
import { gateGitRead, runGateFailingClosedOnGitRead } from './lib/gate-git.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CORPUS_DIR = 'tests/parity/corpus/'
const VERDICT_FLIP_TRAILER_RE = /^[ \t]*Verdict-flip:[ \t]*(\S{2,})[ \t]+(\S.{5,})$/im

export interface VerdictFlipRepoResult {
  ok: boolean
  range: string | null
  /** Existing corpus pins modified (`M`) or deleted (`D`) in the range. */
  touchedCorpusFiles: string[]
  authorized: boolean
}

export function checkVerdictFlipRepo(opts: { rootDir: string; baseRef: string | null }): VerdictFlipRepoResult {
  const baseRef = resolveCommitBaseRef(opts.rootDir, opts.baseRef)
  if (!baseRef) return { ok: true, range: null, touchedCorpusFiles: [], authorized: false }
  const range = `${baseRef}..HEAD`
  const nameStatus = gateGitRead(opts.rootDir, ['diff', '--name-status', '-z', '--no-renames', '--diff-filter=MD', range, '--', CORPUS_DIR])
  const fields = nameStatus.split('\0').filter(Boolean)
  const touchedCorpusFiles: string[] = []
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const file = fields[i + 1]!
    if (file.startsWith(CORPUS_DIR) && file.endsWith('.json')) touchedCorpusFiles.push(file)
  }
  if (touchedCorpusFiles.length === 0) return { ok: true, range, touchedCorpusFiles, authorized: false }
  const authorized = VERDICT_FLIP_TRAILER_RE.test(gateGitRead(opts.rootDir, ['log', '--format=%B', range]))
  return { ok: authorized, range, touchedCorpusFiles, authorized }
}

export function formatVerdictFlipReport(r: VerdictFlipRepoResult): string {
  const label = r.range ?? '0 commits ahead of base'
  if (r.touchedCorpusFiles.length === 0) return `check-verdict-flip [${label}]: PASS (no existing parity corpus pins touched)`
  const files = r.touchedCorpusFiles.map(f => `  - ${f}`).join('\n')
  if (r.ok) return `check-verdict-flip [${label}]: PASS (${r.touchedCorpusFiles.length} corpus pin edit(s) authorized by Verdict-flip trailer)\n${files}`
  return `check-verdict-flip [${label}]: FAIL existing parity corpus pins modified/deleted without a "Verdict-flip: <case> <reason>" commit trailer:\n${files}\nAdd new cases as new files, or add the trailer to authorize the verdict change.`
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
    // Same-range trailer guard riding this registry entry: host choreography diffs need a real-wire loopback twin.
    const twin = checkChoreographyTwinCoverage({ rootDir, baseRef })
    if (json) process.stdout.write(`${JSON.stringify({ ...result, choreographyTwin: twin }, null, 2)}\n`)
    else {
      ;(result.ok ? process.stdout : process.stderr).write(`${formatVerdictFlipReport(result)}\n`)
      ;(twin.ok ? process.stdout : process.stderr).write(`${formatChoreographyTwinReport(twin)}\n`)
    }
    return result.ok && twin.ok ? 0 : 1
  })
}

const isMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isMain) process.exit(main())
