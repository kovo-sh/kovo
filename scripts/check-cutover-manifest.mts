#!/usr/bin/env node
/**
 * check-cutover-manifest.mts — run a worker brief's `## Deliverable Check` manifest against a repo checkout.
 *
 *   node scripts/check-cutover-manifest.mts (--brief <path> | --manifest-b64 <b64>) [--repo <dir>] [--require]
 *     [--stream <slug>] [--allow-override]
 *
 * Exit 0: every must_exist / must_not_exist / exit_commands rule holds, or the brief has no block (and neither
 * `--require`, a cutover-shaped `--stream` slug, nor a Design-Jam authority heading in the brief demands one).
 * Exit 1: one structured line per failed rule (DELIVERABLE_MISSING / DELIVERABLE_NOT_DELETED /
 * DELIVERABLE_ANCHOR_MISSING / DELIVERABLE_SCHEMA_INVALID / DELIVERABLE_EXIT_COMMAND_FAILED).
 * Exit 2: usage error, unreadable brief, or a throw inside the checker (no verdict; CUTOVER_MANIFEST_EXITS in
 * lib/check-cutover-manifest-exits.mts is the declared vocabulary every grading caller imports). `--manifest-b64` carries the manifest's wire JSON (kovo-dispatch job-done's
 * host gate, local or offloaded: no brief file ships). `--allow-override` (scripts/worker-self-check.sh only; the host
 * never passes it): a valid uncommitted `.kovo/gate-override.json` (scripts/kovo-gate-override.mts) logs
 * HANDOFF_OVERRIDE_RECORDED and exits 0; an invalid or git-tracked receipt exits 1.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  type DeliverableManifest,
  type DeliverableParse,
  evaluateDeliverableCheck,
  formatDeliverableFailure,
  deliverableCheckRequirement,
  manifestFromValue,
  parseDeliverableCheck,
} from './lib/cutover-manifest-check.mts'
import { CUTOVER_MANIFEST_SETUP_EXIT } from './lib/check-cutover-manifest-exits.mts'
import { GATE_OVERRIDE_REL, parseGateOverrideReceipt } from './lib/gate-override.mts'

const USAGE =
  'Usage: node scripts/check-cutover-manifest.mts (--brief <path> | --manifest-b64 <b64>) [--repo <dir>] ' +
  '[--require] [--stream <slug>] [--allow-override]'
const TAG = '[check-cutover-manifest]'

type Source =
  | { readonly kind: 'brief'; readonly path: string }
  | { readonly kind: 'b64'; readonly b64: string }

interface CliOpts {
  readonly source: Source
  readonly repo: string
  readonly require: boolean
  readonly stream: string
  readonly allowOverride: boolean
}

function parseArgs(argv: readonly string[]): CliOpts | null {
  let source: Source | null = null
  let repo = process.cwd()
  let require = false
  let allowOverride = false
  let stream = ''
  const VALUE_FLAGS = ['--brief', '--manifest-b64', '--repo', '--stream']
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    const next = argv[i + 1]
    if (arg === '--require') require = true
    else if (arg === '--allow-override') allowOverride = true
    else if (VALUE_FLAGS.includes(arg) && next !== undefined) {
      i += 1
      if (arg === '--brief' || arg === '--manifest-b64') {
        if (source !== null) return null
        source = arg === '--brief' ? { kind: 'brief', path: next } : { kind: 'b64', b64: next }
      } else if (arg === '--repo') repo = resolve(next)
      else stream = next
    } else return null
  }
  return source === null ? null : { source, repo, require, stream, allowOverride }
}

type Loaded =
  | {
      readonly kind: 'ok'
      readonly label: string
      readonly text: string
      readonly parsed: DeliverableParse
    }
  | { readonly kind: 'error'; readonly why: string }

function load(source: Source): Loaded {
  if (source.kind === 'b64') {
    let value: unknown
    try {
      value = JSON.parse(Buffer.from(source.b64, 'base64').toString('utf8'))
    } catch (e) {
      if (!(e instanceof SyntaxError)) throw e
      return {
        kind: 'ok',
        label: '--manifest-b64',
        text: '',
        parsed: { kind: 'invalid', line: 0, errors: [`malformed JSON: ${e.message}`] },
      }
    }
    return { kind: 'ok', label: '--manifest-b64', text: '', parsed: manifestFromValue(value, 0) }
  }
  try {
    const text = readFileSync(source.path, 'utf8')
    return { kind: 'ok', label: source.path, text, parsed: parseDeliverableCheck(text) }
  } catch (e) {
    return {
      kind: 'error',
      why: `cannot read brief ${source.path}: ${e instanceof Error ? e.message : String(e)}`,
    }
  }
}

/** The manifest's verdict without any override: exit 0 / 1 plus its lines. */
async function verdict(
  opts: CliOpts,
  loaded: Extract<Loaded, { kind: 'ok' }>,
  out: (line: string) => void,
  err: (line: string) => void,
): Promise<0 | 1> {
  const { parsed, label } = loaded
  switch (parsed.kind) {
    case 'absent': {
      const need = opts.require
        ? ({ kind: 'required', why: '--require' } as const)
        : deliverableCheckRequirement({ stream: opts.stream, brief: loaded.text })
      if (need.kind === 'optional') {
        out(`${TAG} OK no "## Deliverable Check" block in ${label}`)
        return 0
      }
      err(
        `${TAG} DELIVERABLE_SCHEMA_INVALID ${label}: ${need.why} requires a "## Deliverable Check" block ` +
          '(one fenced ```json must_exist / must_not_exist / exit_commands manifest)',
      )
      return 1
    }
    case 'invalid':
      for (const e of parsed.errors)
        err(`${TAG} DELIVERABLE_SCHEMA_INVALID ${label}:L${parsed.line} ${e}`)
      return 1
    case 'present': {
      const failures = await evaluateDeliverableCheck(parsed.manifest, opts.repo)
      for (const f of failures) err(`${TAG} ${formatDeliverableFailure(f)}`)
      const m = parsed.manifest
      const total = m.must_exist.length + m.must_not_exist.length + m.exit_commands.length
      if (failures.length) {
        err(`${TAG} FAIL ${failures.length}/${total} deliverable rule(s) failed in ${opts.repo}`)
        return 1
      }
      out(`${TAG} OK ${total} deliverable rule(s) hold in ${opts.repo}`)
      return 0
    }
  }
}

/** `--allow-override`: the local receipt's verdict, or null when the worker wrote none. */
function overrideVerdict(
  repo: string,
  manifest: DeliverableManifest | null,
  out: (line: string) => void,
  err: (line: string) => void,
): 0 | 1 | null {
  const path = join(repo, GATE_OVERRIDE_REL)
  if (!existsSync(path)) return null
  const tracked = spawnSync('git', ['ls-files', '--error-unmatch', '--', GATE_OVERRIDE_REL], {
    cwd: repo,
    encoding: 'utf8',
  })
  if (tracked.status === 0) {
    err(
      `${TAG} GATE_OVERRIDE_COMMITTED ${GATE_OVERRIDE_REL} is tracked in git: never commit the receipt`,
    )
    return 1
  }
  const parsed = parseGateOverrideReceipt(readFileSync(path, 'utf8'), manifest)
  if (parsed.kind === 'invalid') {
    for (const e of parsed.errors) err(`${TAG} GATE_OVERRIDE_INVALID ${e}`)
    return 1
  }
  const r = parsed.receipt
  out(
    `${TAG} HANDOFF_OVERRIDE_RECORDED rule_id=${r.rule_id} reason=${r.reason} ` +
      '(kovo-dispatch settles state=handoff_override: branch preserved, never auto-merged)',
  )
  return 0
}

async function runCli(
  argv: readonly string[],
  out: (line: string) => void = l => process.stdout.write(`${l}\n`),
  err: (line: string) => void = l => process.stderr.write(`${l}\n`),
): Promise<number> {
  const opts = parseArgs(argv)
  if (!opts) {
    err(USAGE)
    return CUTOVER_MANIFEST_SETUP_EXIT
  }
  const loaded = load(opts.source)
  if (loaded.kind === 'error') {
    err(`${TAG} ${loaded.why}`)
    return CUTOVER_MANIFEST_SETUP_EXIT
  }
  const code = await verdict(opts, loaded, out, err)
  if (!opts.allowOverride) return code
  const manifest = loaded.parsed.kind === 'present' ? loaded.parsed.manifest : null
  return overrideVerdict(opts.repo, manifest, out, err) ?? code
}

function invokedDirectly(): boolean {
  if (!process.argv[1]) return false
  try {
    return realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
}

/** A throw inside the checker names no verdict (exit 2), never node's default exit 1 (a deliverable FAIL). */
async function runCliFailingClosed(argv: readonly string[]): Promise<number> {
  try {
    return await runCli(argv)
  } catch (e) {
    process.stderr.write(
      `${TAG} CHECKER_THREW ${e instanceof Error ? (e.stack ?? e.message) : String(e)}\n`,
    )
    return CUTOVER_MANIFEST_SETUP_EXIT
  }
}

if (invokedDirectly()) process.exitCode = await runCliFailingClosed(process.argv.slice(2))
