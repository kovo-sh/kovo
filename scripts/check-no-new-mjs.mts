/**
 * check-no-new-mjs — down-only ratchet banning NEW untyped `.mjs` files under `scripts/`.
 *
 * Every `.mjs` file under `scripts/` (node_modules excluded) must be listed in `scripts/mjs-legacy-baseline.json`;
 * new scripts and helpers are written as `.mts` / `.ts` (Node runs them natively; `tsc` checks them).
 * Any unlisted `.mjs` fails (exit 1). Baseline entries whose file is gone are reported so the list can shrink.
 *
 * `--update-baseline` rewrites the baseline to the current files, but ONLY to shrink it: it refuses (exit 1)
 * while any unlisted `.mjs` exists, so it can never admit a new one. With `KOVO_GATE_BASE_REF` set, the committed
 * baseline may not list any file the base ref's baseline does not (`scripts/lib/ratchet-base-compare.ts`), so a
 * branch cannot admit a new `.mjs` by adding it to the baseline in the same diff.
 *
 *   node scripts/check-no-new-mjs.mts [--json] [--update-baseline] [--root <repo>]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  EMPTY_MOVE_LEDGER,
  loadRepoMoveLedger,
  resolveHistoricalSources,
} from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'
import { enforceBaseRatchet } from './lib/ratchet-base-compare.ts'

const TAG = 'check-no-new-mjs'
const DEFAULT_BASELINE = 'scripts/mjs-legacy-baseline.json'
const SCAN_DIR = 'scripts'

export interface MjsBaseline {
  version: 1
  generator: string
  description: string
  files: string[]
}

export interface MjsReport {
  ok: boolean
  current: number
  baseline: number
  /** `.mjs` files present but not baselined (the failure). */
  unexpected: string[]
  /** Baselined files that no longer exist (shrink with `--update-baseline`). */
  removed: string[]
  wroteBaseline?: string
}

/** Repo-relative, sorted `.mjs` files under `scripts/` (node_modules and dot-dirs skipped). */
export function listScriptsMjs(rootDir: string): string[] {
  const out: string[] = []
  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === 'node_modules' || ent.name.startsWith('.')) continue
      const abs = join(dir, ent.name)
      if (ent.isDirectory()) walk(abs)
      else if (ent.isFile() && ent.name.endsWith('.mjs'))
        out.push(relative(rootDir, abs).split('\\').join('/'))
    }
  }
  const base = join(rootDir, SCAN_DIR)
  if (existsSync(base)) walk(base)
  return out.sort()
}

/** Pure ratchet evaluation. */
export function evaluateMjs(current: readonly string[], baseline: readonly string[]): MjsReport {
  const known = new Set(baseline)
  const present = new Set(current)
  const unexpected = current.filter(f => !known.has(f))
  const removed = baseline.filter(f => !present.has(f))
  return {
    ok: unexpected.length === 0,
    current: current.length,
    baseline: baseline.length,
    unexpected,
    removed,
  }
}

function parseBaseline(text: string, label: string): string[] {
  const doc = JSON.parse(text) as Partial<MjsBaseline>
  if (
    doc.version !== 1 ||
    !Array.isArray(doc.files) ||
    !doc.files.every(f => typeof f === 'string')
  )
    throw new Error(`${label}: malformed baseline (want { version: 1, files: string[] })`)
  return doc.files
}

function loadBaseline(path: string): string[] {
  return parseBaseline(readFileSync(path, 'utf8'), path)
}

/**
 * Baseline entries the candidate lists but the base ref's baseline does not (the base-relative ratchet). A
 * ledger-recorded move (`scripts/path-moves.d`) is not new: its historical source is in the base baseline and has
 * left the candidate, so the entry count is conserved. Each departed source pays for exactly ONE new entry (1:1,
 * via a maximum bipartite matching so candidate order never matters): a 1->N split admits one target and the other
 * N-1 count as new `.mjs` entries.
 */
export function addedMjsBaselineEntries(
  base: readonly string[],
  candidate: readonly string[],
  ledger: PathMoveLedger = EMPTY_MOVE_LEDGER,
): string[] {
  const known = new Set(base)
  const listed = new Set(candidate)
  const fresh = candidate.filter(f => !known.has(f))
  const sourcesOf = new Map(
    fresh.map(f => [
      f,
      resolveHistoricalSources(f, ledger).filter(src => known.has(src) && !listed.has(src)),
    ]),
  )
  const owner = new Map<string, string>()
  const claim = (f: string, seen: Set<string>): boolean => {
    for (const src of sourcesOf.get(f) ?? []) {
      if (seen.has(src)) continue
      seen.add(src)
      const holder = owner.get(src)
      if (holder === undefined || claim(holder, seen)) {
        owner.set(src, f)
        return true
      }
    }
    return false
  }
  const conserved = new Set<string>()
  for (const f of fresh) if (claim(f, new Set())) conserved.add(f)
  // Augmenting paths only ever re-route an already matched entry, so `conserved` stays exactly the matched set.
  return fresh.filter(f => !conserved.has(f)).map(f => `${f} added to the legacy .mjs baseline`)
}

export function buildMjsBaseline(files: readonly string[]): MjsBaseline {
  return {
    version: 1,
    generator: `node scripts/${TAG}.mts --update-baseline`,
    description:
      'Legacy untyped scripts/**/*.mjs files. Down-only ratchet: entries may only be removed; new scripts are .mts/.ts.',
    files: [...files].sort(),
  }
}

export function runCheckNoNewMjs(opts: { rootDir: string; updateBaseline?: boolean }): MjsReport {
  const rootDir = resolve(opts.rootDir)
  const baselinePath = resolve(rootDir, DEFAULT_BASELINE)
  const current = listScriptsMjs(rootDir)
  const report = evaluateMjs(current, loadBaseline(baselinePath))
  if (opts.updateBaseline && report.ok && report.removed.length > 0) {
    writeFileSync(baselinePath, `${JSON.stringify(buildMjsBaseline(current), null, 2)}\n`)
    report.wroteBaseline = relative(rootDir, baselinePath)
  }
  return report
}

function parseArgs(argv: readonly string[]): {
  json: boolean
  updateBaseline: boolean
  root?: string
} {
  const out: { json: boolean; updateBaseline: boolean; root?: string } = {
    json: false,
    updateBaseline: false,
  }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    const value = (): string => {
      const next = argv[i + 1]
      if (next === undefined || next.startsWith('--')) throw new Error(`${arg} needs a value`)
      i += 1
      return next
    }
    if (arg === '--json') out.json = true
    else if (arg === '--update-baseline') out.updateBaseline = true
    else if (arg === '--root') out.root = value()
    else throw new Error(`unknown argument: ${arg}`)
  }
  return out
}

function main(): void {
  let opts: ReturnType<typeof parseArgs>
  try {
    opts = parseArgs(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n`)
    process.stderr.write(
      `Usage: node scripts/${TAG}.mts [--json] [--update-baseline] [--root <dir>]\n`,
    )
    process.exit(2)
  }
  const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const rootDir = resolve(opts.root ?? repoRoot)
  let report: MjsReport
  try {
    const baselinePath = resolve(rootDir, DEFAULT_BASELINE)
    const ledger = loadRepoMoveLedger(rootDir)
    const gate = enforceBaseRatchet({
      root: rootDir,
      baselineRel: DEFAULT_BASELINE,
      candidate: existsSync(baselinePath) ? loadBaseline(baselinePath) : null,
      parse: parseBaseline,
      compare: (base, candidate) => addedMjsBaselineEntries(base, candidate, ledger),
    })
    for (const m of gate.messages) process.stderr.write(`${TAG}: ${m}\n`)
    if (gate.exitCode !== 0) process.exit(gate.exitCode)
    report = runCheckNoNewMjs({
      rootDir,
      updateBaseline: opts.updateBaseline,
    })
  } catch (err) {
    process.stderr.write(`${TAG}: FAIL ${(err as Error).message}\n`)
    process.exit(1)
  }
  if (opts.json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  else {
    for (const f of report.unexpected)
      process.stderr.write(
        `FAIL [${TAG}] ${f}: new .mjs file — write it as .mts/.ts (legacy baseline is down-only)\n`,
      )
    if (report.removed.length > 0 && !report.wroteBaseline)
      process.stdout.write(
        `NOTE: ${report.removed.length} baselined .mjs file(s) gone — shrink via: node scripts/${TAG}.mts --update-baseline\n`,
      )
    if (report.wroteBaseline)
      process.stdout.write(
        `${TAG}: baseline shrunk to ${report.current} (${report.wroteBaseline})\n`,
      )
    if (report.ok) process.stdout.write(`${TAG}: OK ${report.current} legacy .mjs file(s), 0 new\n`)
  }
  if (opts.updateBaseline && !report.ok)
    process.stderr.write(
      `${TAG}: --update-baseline refused: it can only remove entries, never admit new .mjs files\n`,
    )
  process.exit(report.ok ? 0 : 1)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
