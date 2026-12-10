#!/usr/bin/env node
/**
 * Extension Footprint Gate + Layer-Map Self-Check (Wave 0 stream W0-C).
 *
 * CLI over the shared layer-map schema in `scripts/lib/layer-map.ts` (also consumed by
 * `scripts/check-layer-boundaries.ts` for the full DAG ratchet).
 *
 * Modes:
 *   --self-check
 *       Validate `layer-map.json` structure: `version === 1`, layers (globs, ranks, flags), the
 *       `allow` matrix (known layers, own-layer value edge, strictly-decreasing ranks => DAG,
 *       isolated layers admit no cross-layer edges), `legacyAssign`, `workerProtocol`, `fileCaps`,
 *       `maxFlatServerFiles`, and the five required extension seams
 *       (`auth`, `discovery`, `verification`, `sandbox`, `provider`): non-empty `files` globs,
 *       non-empty `registry` path, positive-integer `maxRegistryLines`.
 *
 *   --seam <id> --base <ref> [--head <ref>]
 *       Diff `merge-base(<base>, <head|HEAD>)` against `<head>` (or the working tree + untracked
 *       files when `--head` is omitted) and fail closed unless:
 *         1. every changed file matches one of the seam's `files` globs or is its `registry`
 *            (or `secondaryRegistry`) file — touching any other file fails;
 *         2. the registry edit stays within `maxRegistryLines` changed non-blank lines
 *            (max of added / removed non-blank lines, so pure deletions are bounded too).
 *
 * Usage:
 *   node scripts/check-extension-footprint.ts --self-check [--root <dir>] [--json]
 *   node scripts/check-extension-footprint.ts --seam auth --base main [--head HEAD] [--root <dir>] [--json]
 */
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DEFAULT_LAYER_MAP, loadLayerMap, matchesAnyGlob, validateLayerMap } from './lib/layer-map.ts'

// Schema, globs and validation live in `scripts/lib/layer-map.ts`; re-exported for existing importers.
export { DEFAULT_LAYER_MAP, loadLayerMap, matchesGlob, validateLayerMap } from './lib/layer-map.ts'

// ---------------------------------------------------------------------------------------------
// --self-check
// ---------------------------------------------------------------------------------------------

export interface SelfCheckResult {
  readonly ok: boolean
  readonly layerMapPath: string
  readonly errors: string[]
  readonly seams: string[]
  readonly durationMs: number
}

function defaultRoot(): string {
  return resolve(join(fileURLToPath(import.meta.url), '../..'))
}

export function selfCheckLayerMap(options: { rootDir?: string } = {}): SelfCheckResult {
  const t0 = Date.now()
  const rootDir = resolve(options.rootDir ?? defaultRoot())
  const layerMapPath = resolve(rootDir, DEFAULT_LAYER_MAP)
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(layerMapPath, 'utf8'))
  } catch (err) {
    return { ok: false, layerMapPath, errors: [`cannot read layer map: ${(err as Error).message}`], seams: [], durationMs: Date.now() - t0 }
  }
  const errors = validateLayerMap(raw)
  const rawSeams = typeof raw === 'object' && raw !== null ? (raw as { seams?: unknown }).seams : undefined
  const seams = typeof rawSeams === 'object' && rawSeams !== null && !Array.isArray(rawSeams) ? Object.keys(rawSeams).sort() : []
  return { ok: errors.length === 0, layerMapPath, errors, seams, durationMs: Date.now() - t0 }
}

// ---------------------------------------------------------------------------------------------
// --seam <id> --base <ref>
// ---------------------------------------------------------------------------------------------

export interface FootprintOptions {
  readonly seam: string
  readonly base: string
  readonly head?: string
  readonly rootDir?: string
}

export interface FootprintViolation {
  readonly kind: 'outside-seam' | 'registry-overflow' | 'unknown-seam' | 'git'
  readonly file?: string
  readonly detail: string
}

export interface FootprintReport {
  readonly ok: boolean
  readonly seam: string
  readonly baseSha: string | null
  readonly head: string
  readonly changedFiles: string[]
  readonly registryChangedLines: number
  readonly maxRegistryLines: number
  readonly violations: FootprintViolation[]
  readonly durationMs: number
}

function git(rootDir: string, args: readonly string[]): string {
  return execFileSync('git', ['-c', 'core.quotepath=false', ...args], {
    cwd: rootDir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 64 * 1024 * 1024,
  })
}

function nulList(out: string): string[] {
  return out.split('\0').filter(s => s !== '')
}

/** Count non-blank added/removed lines of a unified diff; returns max(added, removed). */
export function countChangedNonBlankLines(unifiedDiff: string): number {
  let added = 0
  let removed = 0
  for (const line of unifiedDiff.split('\n')) {
    if (line.startsWith('+++') || line.startsWith('---')) continue
    if (line.startsWith('+') && line.slice(1).trim() !== '') added += 1
    else if (line.startsWith('-') && line.slice(1).trim() !== '') removed += 1
  }
  return Math.max(added, removed)
}

function untrackedNonBlankLines(rootDir: string, file: string): number {
  try {
    return readFileSync(join(rootDir, file), 'utf8').split('\n').filter(l => l.trim() !== '').length
  } catch (err) {
    throw new Error(`cannot read untracked registry ${file}: ${(err as Error).message}`)
  }
}

export function checkExtensionFootprint(options: FootprintOptions): FootprintReport {
  const t0 = Date.now()
  const rootDir = resolve(options.rootDir ?? defaultRoot())
  const map = loadLayerMap(resolve(rootDir, DEFAULT_LAYER_MAP))
  const head = options.head ?? 'WORKTREE'
  const seam = map.seams[options.seam]
  const report = (fields: Partial<FootprintReport> & { violations: FootprintViolation[] }): FootprintReport => ({
    ok: fields.violations.length === 0,
    seam: options.seam,
    baseSha: fields.baseSha ?? null,
    head,
    changedFiles: fields.changedFiles ?? [],
    registryChangedLines: fields.registryChangedLines ?? 0,
    maxRegistryLines: seam?.maxRegistryLines ?? 0,
    violations: fields.violations,
    durationMs: Date.now() - t0,
  })
  if (!seam) {
    return report({ violations: [{ kind: 'unknown-seam', detail: `unknown seam '${options.seam}' (known: ${Object.keys(map.seams).sort().join(', ')})` }] })
  }
  let baseSha: string
  let changed: string[]
  let untracked: string[] = []
  try {
    baseSha = git(rootDir, ['merge-base', options.base, options.head ?? 'HEAD']).trim()
    const range = options.head ? [baseSha, options.head] : [baseSha]
    changed = nulList(git(rootDir, ['diff', '--name-only', '--no-renames', '-z', ...range, '--']))
    if (!options.head) {
      untracked = nulList(git(rootDir, ['ls-files', '--others', '--exclude-standard', '-z']))
      changed = [...new Set([...changed, ...untracked])]
    }
  } catch (err) {
    return report({ violations: [{ kind: 'git', detail: `git diff against '${options.base}' failed: ${(err as Error).message.split('\n')[0]}` }] })
  }
  changed.sort()
  const registries = [seam.registry, ...(seam.secondaryRegistry ? [seam.secondaryRegistry] : [])]
  const violations: FootprintViolation[] = []
  let registryChangedLines = 0
  for (const file of changed) {
    if (registries.includes(file)) {
      if (untracked.includes(file)) registryChangedLines += untrackedNonBlankLines(rootDir, file)
      else {
        const range = options.head ? [baseSha, options.head] : [baseSha]
        registryChangedLines += countChangedNonBlankLines(git(rootDir, ['diff', '-U0', '--no-renames', ...range, '--', file]))
      }
      continue
    }
    if (!matchesAnyGlob(file, seam.files)) {
      violations.push({ kind: 'outside-seam', file, detail: `not part of seam '${options.seam}' (files: ${seam.files.join(', ')}; registry: ${seam.registry})` })
    }
  }
  if (registryChangedLines > seam.maxRegistryLines) {
    violations.push({
      kind: 'registry-overflow',
      file: seam.registry,
      detail: `${registryChangedLines} changed non-blank registry line(s) > maxRegistryLines ${seam.maxRegistryLines}`,
    })
  }
  return report({ baseSha, changedFiles: changed, registryChangedLines, violations })
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

interface CliArgs {
  selfCheck: boolean
  seam?: string
  base?: string
  head?: string
  rootDir?: string
  json: boolean
  help: boolean
}

function parseArgs(argv: readonly string[]): CliArgs {
  const out: CliArgs = { selfCheck: false, json: false, help: false }
  const value = (i: number, flag: string): string => {
    const v = argv[i + 1]
    if (!v || v.startsWith('--')) throw new Error(`${flag} requires a value`)
    return v
  }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!
    if (a === '--self-check') out.selfCheck = true
    else if (a === '--json') out.json = true
    else if (a === '--seam') { out.seam = value(i, a); i += 1 }
    else if (a === '--base') { out.base = value(i, a); i += 1 }
    else if (a === '--head') { out.head = value(i, a); i += 1 }
    else if (a === '--root') { out.rootDir = value(i, a); i += 1 }
    else if (a === '-h' || a === '--help') out.help = true
    else throw new Error(`unknown option: ${a}`)
  }
  if (!out.help && out.selfCheck === Boolean(out.seam)) throw new Error('pass exactly one of --self-check or --seam <id> --base <ref>')
  if (out.seam && !out.base) throw new Error('--seam requires --base <ref>')
  return out
}

export function main(): void {
  let args: CliArgs
  try {
    args = parseArgs(process.argv.slice(2))
  } catch (err) {
    console.error(`check-extension-footprint: ${(err as Error).message}`)
    process.exit(2)
  }
  if (args.help) {
    console.log('Usage: node scripts/check-extension-footprint.ts --self-check | --seam <id> --base <ref> [--head <ref>] [--root <dir>] [--json]')
    return
  }
  try {
    if (args.selfCheck) {
      const r = selfCheckLayerMap(args)
      if (args.json) console.log(JSON.stringify(r, null, 2))
      else {
        console.log(`check-extension-footprint --self-check ${r.ok ? 'PASS' : 'FAIL'} (${r.durationMs}ms): seams [${r.seams.join(', ')}]`)
        for (const e of r.errors) console.error(`FAIL [schema] ${e}`)
      }
      process.exit(r.ok ? 0 : 1)
    }
    const r = checkExtensionFootprint({ seam: args.seam!, base: args.base!, head: args.head, rootDir: args.rootDir })
    if (args.json) console.log(JSON.stringify(r, null, 2))
    else {
      console.log(
        `check-extension-footprint --seam ${r.seam} ${r.ok ? 'PASS' : 'FAIL'} (${r.durationMs}ms): ${r.changedFiles.length} changed file(s); ` +
          `registry ${r.registryChangedLines}/${r.maxRegistryLines} line(s)`,
      )
      for (const v of r.violations) console.error(`FAIL [${v.kind}] ${v.file ? `${v.file}: ` : ''}${v.detail}`)
    }
    process.exit(r.ok ? 0 : 1)
  } catch (err) {
    console.error(`FAIL [config] check-extension-footprint: ${(err as Error).message}`)
    process.exit(1)
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
