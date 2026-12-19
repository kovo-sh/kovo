#!/usr/bin/env node
/**
 * check-cutover-manifest.mts — run a worker brief's `## Deliverable Check` manifest against a repo checkout.
 *
 *   node scripts/check-cutover-manifest.mts --brief <path> [--repo <dir>] [--require] [--stream <slug>]
 *
 * Exit 0: every must_exist / must_not_exist rule holds, or the brief has no block (and neither `--require`, a
 * cutover-shaped `--stream` slug, nor a Design-Jam authority heading in the brief demands one). Exit 1: one structured line per failed rule
 * (DELIVERABLE_MISSING / DELIVERABLE_NOT_DELETED / DELIVERABLE_ANCHOR_MISSING / DELIVERABLE_SCHEMA_INVALID).
 * Exit 2: usage error or unreadable brief. Wired into scripts/worker-self-check.sh via $KOVO_WORKER_BRIEF.
 */
import { readFileSync, realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  evaluateDeliverableCheck,
  formatDeliverableFailure,
  deliverableCheckRequirement,
  parseDeliverableCheck,
} from './lib/cutover-manifest-check.mts'

const USAGE =
  'Usage: node scripts/check-cutover-manifest.mts --brief <path> [--repo <dir>] [--require] [--stream <slug>]'
const TAG = '[check-cutover-manifest]'

interface CliOpts {
  readonly brief: string
  readonly repo: string
  readonly require: boolean
  readonly stream: string
}

function parseArgs(argv: readonly string[]): CliOpts | null {
  let brief: string | null = null
  let repo = process.cwd()
  let require = false
  let stream = ''
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    const next = argv[i + 1]
    if (arg === '--require') require = true
    else if ((arg === '--brief' || arg === '--repo' || arg === '--stream') && next !== undefined) {
      i += 1
      if (arg === '--brief') brief = next
      else if (arg === '--repo') repo = resolve(next)
      else stream = next
    } else return null
  }
  return brief === null ? null : { brief, repo, require, stream }
}

async function runCli(
  argv: readonly string[],
  out: (line: string) => void = l => process.stdout.write(`${l}\n`),
  err: (line: string) => void = l => process.stderr.write(`${l}\n`),
): Promise<number> {
  const opts = parseArgs(argv)
  if (!opts) {
    err(USAGE)
    return 2
  }
  let text: string
  try {
    text = readFileSync(opts.brief, 'utf8')
  } catch (e) {
    err(`${TAG} cannot read brief ${opts.brief}: ${e instanceof Error ? e.message : String(e)}`)
    return 2
  }
  const parsed = parseDeliverableCheck(text)
  switch (parsed.kind) {
    case 'absent': {
      const need = opts.require
        ? ({ kind: 'required', why: '--require' } as const)
        : deliverableCheckRequirement({ stream: opts.stream, brief: text })
      if (need.kind === 'optional') {
        out(`${TAG} OK no "## Deliverable Check" block in ${opts.brief}`)
        return 0
      }
      err(
        `${TAG} DELIVERABLE_SCHEMA_INVALID ${opts.brief}: ${need.why} requires a "## Deliverable Check" block ` +
          '(one fenced ```json must_exist / must_not_exist manifest)',
      )
      return 1
    }
    case 'invalid':
      for (const e of parsed.errors)
        err(`${TAG} DELIVERABLE_SCHEMA_INVALID ${opts.brief}:L${parsed.line} ${e}`)
      return 1
    case 'present': {
      const failures = await evaluateDeliverableCheck(parsed.manifest, opts.repo)
      for (const f of failures) err(`${TAG} ${formatDeliverableFailure(f)}`)
      const total = parsed.manifest.must_exist.length + parsed.manifest.must_not_exist.length
      if (failures.length) {
        err(`${TAG} FAIL ${failures.length}/${total} deliverable rule(s) failed in ${opts.repo}`)
        return 1
      }
      out(`${TAG} OK ${total} deliverable rule(s) hold in ${opts.repo}`)
      return 0
    }
  }
}

function invokedDirectly(): boolean {
  if (!process.argv[1]) return false
  try {
    return realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
}

if (invokedDirectly()) process.exitCode = await runCli(process.argv.slice(2))
