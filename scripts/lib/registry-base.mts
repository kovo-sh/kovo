#!/usr/bin/env node
/**
 * Scoped registry base resolver for TP scenario / ratchet gates (C103-W0-B, M4).
 *
 * `resolveScenarioBase` resolves the merge base as `baseArg ?? ($KOVO_GATE_BASE_REF || 'main')` and fails closed
 * (typed `unresolvable`, CLI exit 2) when that ref does not name a commit. It is scoped to scenario/ratchet gates
 * only: `checkLegacyOracleFreeze` in `scripts/check-zero-contention-registries.ts` keeps its own `no_base` skip
 * contract (no base given => diff skipped) and does not route through here.
 *
 * Per-item records load from the base tree (`git ls-tree` + `git show`) and from the current working tree. A
 * malformed HISTORICAL base record is a warning (the base is immutable history; failing on it would deadlock every
 * branch until main is rewritten), while a malformed CURRENT-tree record fails closed.
 *
 * CLI (exit 0 PASS / 1 violations / 2 unresolvable base or malformed current record):
 *   node scripts/lib/registry-base.mts --dir <repo-rel dir> [--base <ref>] [--immutable a,b]
 *     [--allow-additions] [--verdict-flip] [--json]
 * Records are `*.json` objects with a string `id`; `status: "active"` puts a record on the monotonic floor.
 * `Registry-add:` / `Verdict-flip:` trailers on commits in `<base>..HEAD` count as the allow flags.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, posix } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  buildInventory,
  diffInventory,
  enforceInventory,
  formatViolation,
  type InventoryItem,
  type RegistryRecordCodec,
} from './registry-inventory.mts'
import { childVerdict, closeExit, foldInfraVerdict } from './merge-infra-verdict.mts'
import { COMMIT_BODY_LOG_ARGS } from './git-commit-trailers.mts'
import { gitTrailerLines } from './kernel-post-review.ts'

const GATE_BASE_REF_ENV = 'KOVO_GATE_BASE_REF'
const DEFAULT_BASE_REF = 'main'
const GIT_MAX_BUFFER_BYTES = 64 * 1024 * 1024

export type ScenarioBase =
  | { readonly kind: 'resolved'; readonly ref: string; readonly commit: string }
  | { readonly kind: 'unresolvable'; readonly ref: string; readonly error: string }

export type BaseRecordLoad<T> =
  | { readonly kind: 'missing_directory' }
  | {
      readonly kind: 'loaded'
      readonly items: readonly InventoryItem<T>[]
      readonly warnings: readonly string[]
    }

export type CurrentRecordLoad<T> =
  | { readonly kind: 'missing_directory' }
  | { readonly kind: 'loaded'; readonly items: readonly InventoryItem<T>[] }
  | { readonly kind: 'malformed'; readonly errors: readonly string[] }

/** A git read as an InfraVerdict: only a clean exit 0 is conclusive; spawn errors, signals and non-zero exits are not. */
function git(
  root: string,
  args: readonly string[],
): { ok: boolean; stdout: string; stderr: string } {
  const res = spawnSync('git', ['-C', root, ...args], {
    encoding: 'utf8',
    maxBuffer: GIT_MAX_BUFFER_BYTES,
  })
  const exit = res.error
    ? ({ kind: 'spawn_error', message: res.error.message } as const)
    : closeExit(res.status, res.signal, '')
  const stdout = res.stdout ?? ''
  return foldInfraVerdict<string, { ok: boolean; stdout: string; stderr: string }>(
    childVerdict(exit, `git ${args[0] ?? ''}`, code => (code === 0 ? stdout : null)),
    {
      conclusive: out => ({ ok: true, stdout: out, stderr: '' }),
      inconclusive: (_fault, detail) => ({
        ok: false,
        stdout,
        stderr: [detail, (res.stderr ?? '').trim()].filter(Boolean).join(': '),
      }),
    },
  )
}

/** `baseArg ?? ($KOVO_GATE_BASE_REF || 'main')`, resolved to a commit or a typed fail-closed `unresolvable`. */
export function resolveScenarioBase(opts: {
  readonly root: string
  readonly baseArg: string | null
  readonly env: NodeJS.ProcessEnv
}): ScenarioBase {
  const ref = opts.baseArg ?? (opts.env[GATE_BASE_REF_ENV]?.trim() || DEFAULT_BASE_REF)
  const inside = git(opts.root, ['rev-parse', '--is-inside-work-tree'])
  if (!inside.ok || inside.stdout.trim() !== 'true')
    return {
      kind: 'unresolvable',
      ref,
      error: `${opts.root} is not a git work tree: ${inside.stderr}`,
    }
  const commit = git(opts.root, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  if (!commit.ok)
    return { kind: 'unresolvable', ref, error: `base ${ref} does not resolve to a commit` }
  return { kind: 'resolved', ref, commit: commit.stdout.trim() }
}

const isRecordFile = (name: string): boolean => name.endsWith('.json')

/** Records under `dir` at the base commit; malformed historical records warn and are skipped. */
export function loadBaseRecords<T>(
  root: string,
  base: Extract<ScenarioBase, { kind: 'resolved' }>,
  dir: string,
  codec: RegistryRecordCodec<T>,
): BaseRecordLoad<T> {
  const prefix = `${dir.replace(/\/+$/, '')}/`
  const listed = git(root, ['ls-tree', '--name-only', base.commit, '--', prefix])
  if (!listed.ok) throw new Error(`git ls-tree ${base.ref} -- ${prefix}: ${listed.stderr}`)
  const files = listed.stdout.split('\n').filter(f => f !== '' && isRecordFile(posix.basename(f)))
  if (listed.stdout.trim() === '') return { kind: 'missing_directory' }
  const items: InventoryItem<T>[] = []
  const warnings: string[] = []
  for (const file of files.sort()) {
    const shown = git(root, ['show', `${base.commit}:${file}`])
    if (!shown.ok) throw new Error(`git show ${base.ref}:${file}: ${shown.stderr}`)
    const label = `${base.ref}:${file}`
    try {
      items.push({ file, record: codec.parse(shown.stdout, label) })
    } catch (err) {
      warnings.push(
        `skipping malformed base record ${label}: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
  }
  return { kind: 'loaded', items, warnings }
}

/** Records under `dir` in the current working tree; any malformed record fails closed. */
export function loadCurrentRecords<T>(
  root: string,
  dir: string,
  codec: RegistryRecordCodec<T>,
): CurrentRecordLoad<T> {
  const abs = join(root, dir)
  if (!existsSync(abs) || !statSync(abs).isDirectory()) return { kind: 'missing_directory' }
  const items: InventoryItem<T>[] = []
  const errors: string[] = []
  for (const name of readdirSync(abs).filter(isRecordFile).sort()) {
    const file = posix.join(dir.replace(/\/+$/, ''), name)
    try {
      items.push({ file, record: codec.parse(readFileSync(join(abs, name), 'utf8'), file) })
    } catch (err) {
      errors.push(
        `malformed current record ${file}: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
  }
  return errors.length > 0 ? { kind: 'malformed', errors } : { kind: 'loaded', items }
}

/** Case-insensitive git trailer key membership (`git interpret-trailers` keys compare case-insensitively). */
export type TrailerKeys = { readonly has: (key: string) => boolean }

/**
 * Trailer keys present on any commit in `<base>..HEAD`, read with the one trailer grammar (`git-commit-trailers.mts`):
 * commit bodies only (a trailer-shaped subject never counts), unindented `Key: value` lines of every trailer
 * paragraph (not only git's last one), and a key counts only with a non-empty value.
 */
export function trailersSinceBase(
  root: string,
  base: Extract<ScenarioBase, { kind: 'resolved' }>,
): TrailerKeys {
  const log = git(root, ['log', ...COMMIT_BODY_LOG_ARGS, `${base.commit}..HEAD`])
  if (!log.ok) throw new Error(`git log ${base.ref}..HEAD: ${log.stderr}`)
  const keys = new Set<string>()
  for (const record of log.stdout.split('\0')) {
    const body = record.replace(/^\n+/, '')
    const nl = body.indexOf('\n')
    if (nl === -1) continue
    for (const line of gitTrailerLines(body.slice(nl + 1))) {
      const colon = line.indexOf(':')
      if (line.slice(colon + 1).trim() !== '') keys.add(line.slice(0, colon).toLowerCase())
    }
  }
  return { has: key => keys.has(key.toLowerCase()) }
}

type JsonRecord = Readonly<Record<string, unknown>>

/** CLI record contract: a JSON object with a non-empty string `id`; `status: "active"` is on the floor. */
export function jsonRecordCodec(
  immutableFields: readonly string[],
): RegistryRecordCodec<JsonRecord> {
  return {
    parse: (text, label) => {
      const raw: unknown = JSON.parse(text)
      if (typeof raw !== 'object' || raw === null || Array.isArray(raw))
        throw new Error(`${label}: not a JSON object`)
      const rec = raw as JsonRecord
      if (typeof rec.id !== 'string' || rec.id.trim() === '')
        throw new Error(`${label}: missing string \`id\``)
      return rec
    },
    id: rec => rec.id as string,
    immutableFields,
    isActive: rec => rec.status === 'active',
    field: (rec, name) => rec[name],
  }
}

interface CliArgs {
  readonly dir: string
  readonly baseArg: string | null
  readonly immutable: readonly string[]
  readonly allowAdditions: boolean
  readonly verdictFlip: boolean
  readonly json: boolean
}

function parseArgs(argv: readonly string[]): CliArgs | string {
  let dir: string | null = null
  let baseArg: string | null = null
  let immutable: string[] = []
  let allowAdditions = false
  let verdictFlip = false
  let json = false
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    const value = (): string | null => (i + 1 < argv.length ? argv[++i]! : null)
    if (arg === '--dir') dir = value()
    else if (arg === '--base') baseArg = value()
    else if (arg === '--immutable') immutable = (value() ?? '').split(',').filter(f => f !== '')
    else if (arg === '--allow-additions') allowAdditions = true
    else if (arg === '--verdict-flip') verdictFlip = true
    else if (arg === '--json') json = true
    else return `unknown argument ${arg}`
  }
  if (dir === null || dir === '') return '--dir <repo-relative registry dir> is required'
  if (baseArg === '') return '--base requires a ref'
  return { dir, baseArg, immutable, allowAdditions, verdictFlip, json }
}

function main(argv: readonly string[]): number {
  const args = parseArgs(argv)
  if (typeof args === 'string') {
    console.error(`registry-base: ${args}`)
    return 2
  }
  const root = process.cwd()
  const base = resolveScenarioBase({ root, baseArg: args.baseArg, env: process.env })
  if (base.kind === 'unresolvable') {
    console.error(`FAIL [unresolvable-base]: ${base.error}`)
    return 2
  }
  const codec = jsonRecordCodec(args.immutable)
  const current = loadCurrentRecords(root, args.dir, codec)
  if (current.kind === 'malformed') {
    for (const e of current.errors) console.error(`FAIL [malformed-current-record]: ${e}`)
    return 2
  }
  const baseLoad = loadBaseRecords(root, base, args.dir, codec)
  const warnings = baseLoad.kind === 'loaded' ? baseLoad.warnings : []
  for (const w of warnings) console.error(`WARN [malformed-base-record]: ${w}`)
  const baseInv = buildInventory(
    args.dir,
    baseLoad.kind === 'loaded' ? baseLoad.items : null,
    codec,
  )
  const nextInv = buildInventory(args.dir, current.kind === 'loaded' ? current.items : null, codec)
  const diff = diffInventory(baseInv, nextInv, codec)
  const trailers = trailersSinceBase(root, base)
  const violations = enforceInventory(diff, nextInv, {
    allowAdditions: args.allowAdditions || trailers.has('Registry-add'),
    verdictFlip: args.verdictFlip || trailers.has('Verdict-flip'),
  })
  if (args.json) {
    const summary = {
      base: { ref: base.ref, commit: base.commit },
      added: [...diff.added],
      removed: [...diff.removed],
      identitySwap: diff.identitySwap,
      missingDirectory: diff.missingDirectory,
      warnings,
      violations: violations.map(v => ({ kind: v.kind, message: formatViolation(v) })),
    }
    console.log(JSON.stringify(summary, null, 2))
  } else {
    for (const v of violations) console.error(`FAIL [${v.kind}]: ${formatViolation(v)}`)
    if (violations.length === 0)
      console.log(`registry-base: ${args.dir} PASS vs ${base.ref} (${base.commit.slice(0, 12)})`)
  }
  return violations.length > 0 ? 1 : 0
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exitCode = main(process.argv.slice(2))
}
