#!/usr/bin/env node
/**
 * Confirmation Micro-Kernel structural guard (read-only over the kernel TCB): every file listed in
 * `scripts/kernel-manifest.json` (never written here) must exist on disk; a missing one fails closed.
 *
 * Retired ratchets: line length (KERNEL-OXFMT-MIGRATION PR-3 — kernel files are oxfmt-canonical and gated by
 * `scripts/check-oxfmt-changed.mjs` like any file), bytes / `is2xx` / 401-403 regexes (raw HTTP status heuristics
 * are ratcheted by the AST scan in `scripts/check-status-literals.ts --baseline`).
 *
 * Usage:
 *   node scripts/check-kernel-guards.ts          # enforce (exit 0 PASS / exit 1 FAIL)
 *   node scripts/check-kernel-guards.ts --json   # machine-readable result
 *
 * `main(argv)` is exported so `scripts/worker-gate.sh` / static-check runners can call it in-process.
 */
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const DEFAULT_MANIFEST_REL = 'scripts/kernel-manifest.json'

const DEFAULT_REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

export interface KernelGuardsOptions {
  repoRoot?: string
  manifestPath?: string
}

export interface KernelGuardsResult {
  ok: boolean
  violations: string[]
  manifestFiles: number
  summary: string
}

export function readManifestFiles(manifestPath: string): string[] {
  const raw = JSON.parse(readFileSync(manifestPath, 'utf8')) as { files?: unknown }
  if (!Array.isArray(raw.files) || raw.files.some(f => typeof f !== 'string')) {
    throw new Error(`kernel manifest ${manifestPath} has no string[] "files" list`)
  }
  return [...new Set(raw.files as string[])].sort()
}

export function runKernelGuards(opts: KernelGuardsOptions = {}): KernelGuardsResult {
  const repoRoot = resolve(opts.repoRoot ?? DEFAULT_REPO_ROOT)
  const files = readManifestFiles(resolve(repoRoot, opts.manifestPath ?? DEFAULT_MANIFEST_REL))
  const violations = files
    .filter(rel => !existsSync(join(repoRoot, rel)))
    .map(rel => `${rel}: listed in kernel manifest but missing on disk`)
  const ok = violations.length === 0
  const summary = `check-kernel-guards: ${ok ? 'PASS' : 'FAIL'} (manifestFiles=${files.length})`
  return { ok, violations, manifestFiles: files.length, summary }
}

/** CLI + in-process entry (`scripts/run-static-checks.ts`): returns the exit code, never calls `process.exit()`. */
export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const res = runKernelGuards({ repoRoot: DEFAULT_REPO_ROOT })
  if (argv.includes('--json')) {
    const { ok, manifestFiles, violations } = res
    console.log(JSON.stringify({ ok, manifestFiles, violations }, null, 2))
  } else {
    for (const v of res.violations) console.error(`  - ${v}`)
    console.log(res.summary)
  }
  return res.ok ? 0 : 1
}

const isDirectMain = process.argv[1]
  ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href
  : false
if (isDirectMain) process.exitCode = await main()
