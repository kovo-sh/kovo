#!/usr/bin/env node
/**
 * reap-stale-leases: `<1s`, `$0` fail-closed dead-worker reaper for `worker-registry.json`
 * (`PREFLIGHT-AND-TELEMETRY-AUTOMATIONS: c`). Policy lives in scripts/lib/registry-reaper.mts.
 *
 *   node scripts/reap-stale-leases.mts [--dry-run] [--apply] [--json] [--registry <path>]
 *
 * Default is a dry run (nothing written). `--apply` rewrites the registry atomically under its lock.
 * Exit 0 on success, 1 on an unreadable / malformed registry or lock timeout, 2 on bad usage.
 */
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { reapStaleLeases, type ReapResult } from './lib/registry-reaper.mts'

const USAGE = `usage: node scripts/reap-stale-leases.mts [--dry-run] [--apply] [--json] [--registry <path>]
  --dry-run          report what would be reaped (default)
  --apply            atomically rewrite the registry without the stale rows
  --json             structured output on stdout
  --registry <path>  registry file (default: <kovo state dir>/worker-registry.json)`

export interface CliOptions {
  apply: boolean
  dryRun: boolean
  json: boolean
  registry: string | null
  help: boolean
}

export function parseArgs(argv: readonly string[]): CliOptions {
  const opts: CliOptions = { apply: false, dryRun: false, json: false, registry: null, help: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--apply') opts.apply = true
    else if (a === '--dry-run') opts.dryRun = true
    else if (a === '--json') opts.json = true
    else if (a === '--help' || a === '-h') opts.help = true
    else if (a === '--registry') {
      const v = argv[++i]
      if (!v || v.startsWith('--')) throw new Error('--registry needs a path')
      opts.registry = v
    } else throw new Error(`unknown argument: ${a}`)
  }
  if (opts.apply && opts.dryRun) throw new Error('--apply and --dry-run are mutually exclusive')
  return opts
}

function renderText(result: ReapResult, apply: boolean): string {
  const mode = apply ? `apply (rewritten=${result.applied})` : 'dry-run'
  if (!result.registryFound) {
    return `[reap-stale-leases] ${result.registryPath}: no registry (nothing to reap)`
  }
  const lines = [
    `[reap-stale-leases] ${mode} ${result.registryPath}: reap=${result.reaped.length} keep=${result.kept.length}`,
  ]
  for (const d of result.decisions) {
    lines.push(
      `  ${d.action} ${d.key} reason=${d.reason} pid=${d.pid ?? '-'} status=${d.status ?? '-'}`,
    )
  }
  return lines.join('\n')
}

interface Io {
  readonly env: Record<string, string | undefined>
  readonly stdout: { write(text: string): unknown }
  readonly stderr: { write(text: string): unknown }
}

export function main(argv: readonly string[], io: Io): number {
  let opts: CliOptions
  try {
    opts = parseArgs(argv)
  } catch (err) {
    io.stderr.write(`[reap-stale-leases] ${(err as Error).message}\n${USAGE}\n`)
    return 2
  }
  if (opts.help) {
    io.stdout.write(`${USAGE}\n`)
    return 0
  }
  const registryPath = resolve(
    opts.registry ?? join(resolveKovoStateDir(io.env), 'worker-registry.json'),
  )
  let result: ReapResult
  try {
    result = reapStaleLeases({ registryPath, apply: opts.apply })
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    io.stderr.write(
      `[reap-stale-leases] failed (${e?.code ?? 'error'}): ${e?.message ?? String(err)}\n`,
    )
    return 1
  }
  io.stdout.write(opts.json ? `${JSON.stringify(result)}\n` : `${renderText(result, opts.apply)}\n`)
  return 0
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = main(process.argv.slice(2), {
    env: process.env,
    stdout: process.stdout,
    stderr: process.stderr,
  })
}
