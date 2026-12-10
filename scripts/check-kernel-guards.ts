#!/usr/bin/env node
/**
 * Confirmation Micro-Kernel v2 — Cut C0 structural ratchet guard (read-only over the kernel TCB).
 *
 * Scans every file listed in `scripts/kernel-manifest.json` (never written here) and enforces one non-regressing
 * ratchet against `scripts/kernel-guards-baseline.json`:
 *   R1. Line length (target <= 160 chars): a baselined file's count of >160-char lines and its max line length may
 *       only shrink; a file absent from the baseline (new or zero-debt) may carry zero >160-char lines.
 * A manifest file missing on disk always fails closed. Raw HTTP status heuristics are ratcheted by the AST scan in
 * `scripts/check-status-literals.ts --baseline` (the former byte / `is2xx` / 401-403 regex ratchets are retired).
 * The baseline lists only files that still carry >160-char debt, so kernel edits that keep lines short never churn it.
 *
 * Usage:
 *   node scripts/check-kernel-guards.ts                    # enforce (exit 0 PASS / exit 1 FAIL)
 *   node scripts/check-kernel-guards.ts --json             # machine-readable result
 *   node scripts/check-kernel-guards.ts --write-baseline   # tighten-only rewrite of the baseline
 *   node scripts/check-kernel-guards.ts --write-baseline --allow-loosen   # deliberate, reviewed loosening
 *
 * `runKernelGuards(opts)` is exported so `scripts/worker-gate.sh` / static-check runners can call it in-process.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const MAX_LINE_LENGTH = 160
export const DEFAULT_MANIFEST_REL = 'scripts/kernel-manifest.json'
export const DEFAULT_BASELINE_REL = 'scripts/kernel-guards-baseline.json'

const DEFAULT_REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

export interface KernelFileMetrics {
  longLines: number
  maxLineLength: number
}

export interface KernelGuardTotals {
  manifestFiles: number
  over160CharLines: number
}

export interface KernelGuardsBaseline {
  version: 2
  generator: string
  targets: { maxLineLength: number }
  totals: { over160CharLines: number }
  /** Only files with >160-char debt; an absent file must stay at zero long lines. */
  files: Record<string, KernelFileMetrics>
}

export interface KernelGuardsOptions {
  repoRoot?: string
  manifestPath?: string
  baselinePath?: string
  /** In-memory baseline (wins over `baselinePath`); used by unit tests and in-process callers. */
  baseline?: KernelGuardsBaseline
}

export interface KernelGuardsResult {
  ok: boolean
  violations: string[]
  /** Ratchets that could be tightened (informational; `--write-baseline` locks them in). */
  tightenable: string[]
  totals: KernelGuardTotals
  files: Record<string, KernelFileMetrics>
  summary: string
}

export function measureKernelSource(text: string): KernelFileMetrics {
  let longLines = 0
  let maxLineLength = 0
  for (const line of text.split('\n')) {
    const len = line.endsWith('\r') ? line.length - 1 : line.length
    if (len > MAX_LINE_LENGTH) longLines += 1
    if (len > maxLineLength) maxLineLength = len
  }
  return { longLines, maxLineLength }
}

export function readManifestFiles(manifestPath: string): string[] {
  const raw = JSON.parse(readFileSync(manifestPath, 'utf8')) as { files?: unknown }
  if (!Array.isArray(raw.files) || raw.files.some(f => typeof f !== 'string')) {
    throw new Error(`kernel manifest ${manifestPath} has no string[] "files" list`)
  }
  return [...new Set(raw.files as string[])].sort()
}

export function measureKernel(repoRoot: string, manifestFiles: readonly string[]): {
  files: Record<string, KernelFileMetrics>
  totals: KernelGuardTotals
  missing: string[]
} {
  const files: Record<string, KernelFileMetrics> = {}
  const missing: string[] = []
  for (const rel of manifestFiles) {
    const abs = join(repoRoot, rel)
    if (!existsSync(abs)) { missing.push(rel); continue }
    files[rel] = measureKernelSource(readFileSync(abs, 'utf8'))
  }
  const totals: KernelGuardTotals = {
    manifestFiles: manifestFiles.length,
    over160CharLines: Object.values(files).reduce((s, m) => s + m.longLines, 0),
  }
  return { files, totals, missing }
}

/** Baseline of the remaining >160-char debt only; zero-debt files are pruned so clean edits never churn it. */
export function buildKernelGuardsBaseline(files: Record<string, KernelFileMetrics>, totals: KernelGuardTotals): KernelGuardsBaseline {
  const debt: Record<string, KernelFileMetrics> = {}
  for (const k of Object.keys(files).sort()) {
    const m = files[k]!
    if (m.longLines > 0) debt[k] = { longLines: m.longLines, maxLineLength: m.maxLineLength }
  }
  return {
    version: 2,
    generator: 'scripts/check-kernel-guards.ts --write-baseline',
    targets: { maxLineLength: MAX_LINE_LENGTH },
    totals: { over160CharLines: totals.over160CharLines },
    files: debt,
  }
}

/** Pure R1 ratchet comparison of current measurements against a baseline. */
export function compareKernelGuards(
  files: Record<string, KernelFileMetrics>,
  totals: KernelGuardTotals,
  baseline: KernelGuardsBaseline,
): { violations: string[]; tightenable: string[] } {
  const violations: string[] = []
  const tightenable: string[] = []
  for (const [rel, cur] of Object.entries(files)) {
    const base = baseline.files[rel]
    if (!base) {
      if (cur.longLines > 0) {
        violations.push(`${rel}: file without baselined debt has ${cur.longLines} line(s) > ${MAX_LINE_LENGTH} chars (max ${cur.maxLineLength})`)
      }
      continue
    }
    if (cur.longLines > base.longLines) {
      violations.push(`${rel}: >${MAX_LINE_LENGTH}-char lines grew ${base.longLines} -> ${cur.longLines}`)
    }
    if (cur.maxLineLength > Math.max(MAX_LINE_LENGTH, base.maxLineLength)) {
      violations.push(`${rel}: max line length grew ${base.maxLineLength} -> ${cur.maxLineLength}`)
    }
    if (cur.longLines < base.longLines || cur.maxLineLength < base.maxLineLength) tightenable.push(rel)
  }
  for (const rel of Object.keys(baseline.files)) if (!files[rel]) tightenable.push(rel)
  if (totals.over160CharLines > baseline.totals.over160CharLines) {
    violations.push(`total >${MAX_LINE_LENGTH}-char lines grew ${baseline.totals.over160CharLines} -> ${totals.over160CharLines}`)
  }
  return { violations, tightenable }
}

export function formatKernelGuardsSummary(ok: boolean, t: KernelGuardTotals): string {
  return `check-kernel-guards: ${ok ? 'PASS' : 'FAIL'} (manifestFiles=${t.manifestFiles}, over160CharLines=${t.over160CharLines})`
}

function loadBaseline(path: string): KernelGuardsBaseline {
  if (!existsSync(path)) throw new Error(`kernel guards baseline missing: ${path} (run with --write-baseline)`)
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as KernelGuardsBaseline
  if (parsed.version !== 2 || !parsed.totals || !parsed.files) throw new Error(`kernel guards baseline ${path} is malformed`)
  return parsed
}

export function runKernelGuards(opts: KernelGuardsOptions = {}): KernelGuardsResult {
  const repoRoot = resolve(opts.repoRoot ?? DEFAULT_REPO_ROOT)
  const manifestPath = resolve(repoRoot, opts.manifestPath ?? DEFAULT_MANIFEST_REL)
  const baseline = opts.baseline ?? loadBaseline(resolve(repoRoot, opts.baselinePath ?? DEFAULT_BASELINE_REL))
  const { files, totals, missing } = measureKernel(repoRoot, readManifestFiles(manifestPath))
  const { violations, tightenable } = compareKernelGuards(files, totals, baseline)
  for (const rel of missing) violations.unshift(`${rel}: listed in kernel manifest but missing on disk`)
  const ok = violations.length === 0
  return { ok, violations, tightenable, totals, files, summary: formatKernelGuardsSummary(ok, totals) }
}

/** Returns the ratchets a candidate baseline would loosen relative to the current one (empty = tighten-only). */
export function loosenedRatchets(current: KernelGuardsBaseline, candidate: KernelGuardsBaseline): string[] {
  const out: string[] = []
  if (candidate.totals.over160CharLines > current.totals.over160CharLines) {
    out.push(`totals.over160CharLines ${current.totals.over160CharLines} -> ${candidate.totals.over160CharLines}`)
  }
  for (const [rel, cand] of Object.entries(candidate.files)) {
    const cur = current.files[rel] ?? { longLines: 0, maxLineLength: 0 }
    if (cand.longLines > cur.longLines) out.push(`${rel}.longLines ${cur.longLines} -> ${cand.longLines}`)
    if (cand.maxLineLength > Math.max(MAX_LINE_LENGTH, cur.maxLineLength)) out.push(`${rel}.maxLineLength ${cur.maxLineLength} -> ${cand.maxLineLength}`)
  }
  return out
}

/** CLI + in-process entry (`scripts/run-static-checks.ts`): returns the exit code, never calls `process.exit()`. */
export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const json = argv.includes('--json')
  const repoRoot = DEFAULT_REPO_ROOT
  const baselinePath = resolve(repoRoot, DEFAULT_BASELINE_REL)
  if (argv.includes('--write-baseline')) {
    const { files, totals, missing } = measureKernel(repoRoot, readManifestFiles(resolve(repoRoot, DEFAULT_MANIFEST_REL)))
    if (missing.length > 0) {
      console.error(`check-kernel-guards: refusing to write baseline; missing manifest files: ${missing.join(', ')}`)
      return 1
    }
    const candidate = buildKernelGuardsBaseline(files, totals)
    if (existsSync(baselinePath) && !argv.includes('--allow-loosen')) {
      const loosened = loosenedRatchets(loadBaseline(baselinePath), candidate)
      if (loosened.length > 0) {
        console.error(`check-kernel-guards: --write-baseline is tighten-only; pass --allow-loosen to loosen:\n  ${loosened.join('\n  ')}`)
        return 1
      }
    }
    writeFileSync(baselinePath, `${JSON.stringify(candidate, null, 2)}\n`)
    console.log(`${formatKernelGuardsSummary(true, totals)} [baseline written]`)
    return 0
  }
  const res = runKernelGuards({ repoRoot })
  if (json) {
    console.log(JSON.stringify({ ok: res.ok, totals: res.totals, violations: res.violations, tightenable: res.tightenable }, null, 2))
  } else {
    for (const v of res.violations) console.error(`  - ${v}`)
    if (res.ok && res.tightenable.length > 0) {
      console.log(`  (ratchet can tighten for ${res.tightenable.length} file(s); run --write-baseline to lock in)`)
    }
    console.log(res.summary)
  }
  return res.ok ? 0 : 1
}

const isDirectMain = process.argv[1] ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href : false
if (isDirectMain) process.exitCode = await main()
