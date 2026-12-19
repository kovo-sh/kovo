#!/usr/bin/env node
/**
 * Release block (FLAKY-TESTS): a release candidate may not ship while tests/QUARANTINE.json has ANY entry
 * (manual or merge-batch auto-quarantined flaky case). Reads the file at a git ref (`--ref <sha>`, the exact release
 * commit) or from disk (`--file <path>`). Exit 0 = no entries; 1 = entries present (each listed); 2 = unreadable /
 * malformed (fail closed).
 *
 *   node scripts/check-release-quarantine.mts --ref <sha> [--repo <dir>]
 *   node scripts/check-release-quarantine.mts --file tests/QUARANTINE.json
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

const REL = 'tests/QUARANTINE.json'

/** Pure: release-blocking entry lines for a parsed QUARANTINE.json; throws on a malformed doc. */
interface Entry {
  file?: string
  testName?: string
  ownerStream?: string
  owner?: string
  expires?: string
  autoQuarantine?: { kind?: string; expiresAt?: string }
}
interface Opts {
  ref: string
  file: string
  repo: string
}

export function releaseBlockers(doc: unknown): string[] {
  const entries = (doc as { entries?: unknown } | null)?.entries
  if (!doc || typeof doc !== 'object' || !Array.isArray(entries))
    throw new Error(`${REL}: entries[] missing`)
  return (entries as Entry[]).map(e => {
    const auto = e?.autoQuarantine
      ? ` auto=${e.autoQuarantine.kind} expiresAt=${e.autoQuarantine.expiresAt}`
      : ''
    return `${e?.file} :: ${e?.testName} (owner=${e?.ownerStream || e?.owner || '-'} expires=${e?.expires}${auto})`
  })
}

function parseArgs(argv: readonly string[]): Opts {
  const o: Opts = { ref: '', file: '', repo: process.cwd() }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    const val = () => {
      const v = argv[++i]
      if (!v) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '--ref') o.ref = val()
    else if (a === '--file') o.file = val()
    else if (a === '--repo') o.repo = resolve(val())
    else throw new Error(`unknown argument: ${a}`)
  }
  if (!o.ref === !o.file) throw new Error('exactly one of --ref <sha> or --file <path> is required')
  return o
}

function readDoc(o: Opts): string {
  if (o.file) return readFileSync(o.file, 'utf8')
  const r = spawnSync('git', ['show', `${o.ref}:${REL}`], { cwd: o.repo, encoding: 'utf8' })
  if (r.status !== 0) throw new Error(`git show ${o.ref}:${REL} failed: ${(r.stderr || '').trim()}`)
  return r.stdout
}

export function main(argv: readonly string[]): number {
  try {
    const o = parseArgs(argv)
    const blockers = releaseBlockers(JSON.parse(readDoc(o)))
    if (!blockers.length) {
      process.stdout.write(`check-release-quarantine: OK (${REL} has no entries)\n`)
      return 0
    }
    process.stderr.write(
      `check-release-quarantine: BLOCKED — ${blockers.length} quarantined case(s) in ${REL}; ` +
        'releases ship only with an empty quarantine:\n',
    )
    for (const b of blockers) process.stderr.write(`  ${b}\n`)
    return 1
  } catch (err) {
    process.stderr.write(`check-release-quarantine: error: ${(err as Error)?.message ?? err}\n`)
    return 2
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = main(process.argv.slice(2))
}
