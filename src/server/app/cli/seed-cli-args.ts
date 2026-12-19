/**
 * c57 `kovo seed synthesize | apply | verify` argv contract (fail-closed; consumed by `seed-cli.ts`).
 *
 * Every flag is declared once with the subcommands that accept it; an unknown flag, a flag on a subcommand that does
 * not use it, a repeated single-value flag, or a missing value is a usage error. No flag carries a target password,
 * cookie, header, or token: personas are minted by the recipe, and an `--origin` with userinfo, a query, or a
 * fragment is rejected. The per-apply HMAC key comes from `--apply-key` or a mode-`0600` `--apply-key-file`.
 */
import { resolve } from 'node:path'

export type SeedCliCommand = 'synthesize' | 'apply' | 'verify'

/** Repo + compose input the host pins (`baseTreeSha256` / `composeSha256` / image digests) and boots. */
export interface SeedComposeTarget {
  readonly repo: string
  readonly composeFile: string
  readonly composeNetwork: string | null
}

export type SeedApplyKeySource =
  | { readonly kind: 'argv'; readonly key: string }
  | { readonly kind: 'file'; readonly path: string }

/** Operator wall-clock bound for `apply` / `verify` (always combined with the operator abort signal). */
export type SeedCliTimeout =
  | { readonly kind: 'bounded'; readonly sec: number }
  | { readonly kind: 'operator_signal_only' }

/** `apply --replay`: boot a fresh sandboxed stack, seed it, verify, publish, dispose. `apply --origin`: seed a running lab. */
export type SeedApplyTarget =
  | { readonly kind: 'replay'; readonly target: SeedComposeTarget }
  | { readonly kind: 'running'; readonly target: SeedComposeTarget; readonly origin: string }

export type SeedCliArgs =
  | {
      readonly command: 'synthesize'
      readonly target: SeedComposeTarget
      readonly outDir: string
      readonly budgetUsd: number
      readonly timeoutSec: number
      readonly brief: string
      readonly allowExec: readonly string[]
      readonly json: boolean
    }
  | {
      readonly command: 'apply'
      readonly apply: SeedApplyTarget
      readonly recipe: string
      readonly outDir: string
      readonly applyKey: SeedApplyKeySource
      readonly allowExec: readonly string[]
      readonly timeout: SeedCliTimeout
      readonly json: boolean
    }
  | {
      readonly command: 'verify'
      readonly origin: string
      readonly recipe: string
      readonly outDir: string
      readonly applyKey: SeedApplyKeySource
      readonly timeout: SeedCliTimeout
      readonly json: boolean
    }

export class SeedCliUsageError extends Error {
  constructor(message: string) {
    super(`${message} Run "kovo seed --help".`)
    this.name = 'SeedCliUsageError'
  }
}

type FlagSpec = {
  readonly value: 'string' | 'boolean'
  readonly repeatable: boolean
  readonly commands: readonly SeedCliCommand[]
}

const ALL: readonly SeedCliCommand[] = ['synthesize', 'apply', 'verify']
const FLAGS: Readonly<Record<string, FlagSpec>> = {
  '--repo': { value: 'string', repeatable: false, commands: ['synthesize', 'apply'] },
  '--compose-file': { value: 'string', repeatable: false, commands: ['synthesize', 'apply'] },
  '--compose-network': { value: 'string', repeatable: false, commands: ['synthesize', 'apply'] },
  '--origin': { value: 'string', repeatable: false, commands: ['apply', 'verify'] },
  '--recipe': { value: 'string', repeatable: false, commands: ['apply', 'verify'] },
  '--out-dir': { value: 'string', repeatable: false, commands: ALL },
  '--apply-key': { value: 'string', repeatable: false, commands: ['apply', 'verify'] },
  '--apply-key-file': { value: 'string', repeatable: false, commands: ['apply', 'verify'] },
  '--allow-exec': { value: 'string', repeatable: true, commands: ['synthesize', 'apply'] },
  '--json': { value: 'boolean', repeatable: false, commands: ALL },
  '--timeout-sec': { value: 'string', repeatable: false, commands: ALL },
  '--budget-usd': { value: 'string', repeatable: false, commands: ['synthesize'] },
  '--brief': { value: 'string', repeatable: false, commands: ['synthesize'] },
  '--replay': { value: 'boolean', repeatable: false, commands: ['apply'] },
}

const SERVICE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/

export function formatSeedCliHelp(): string {
  return [
    'Usage:',
    '  kovo seed synthesize --repo <dir> --compose-file <path> --out-dir <dir> --budget-usd <n> --timeout-sec <n>',
    '                       [--compose-network <name>] [--brief <text>] [--allow-exec <service>]... [--json]',
    '  kovo seed apply --replay --repo <dir> --compose-file <path> --recipe <path> --out-dir <generation-dir>',
    '                  (--apply-key <key> | --apply-key-file <0600 file>) [--allow-exec <service>]... [--timeout-sec <n>] [--json]',
    '  kovo seed apply --origin <url> --repo <dir> --compose-file <path> --recipe <path> --out-dir <generation-dir>',
    '                  (--apply-key <key> | --apply-key-file <0600 file>) [--allow-exec <service>]... [--timeout-sec <n>] [--json]',
    '  kovo seed verify --origin <url> --recipe <path> --out-dir <generation-dir>',
    '                   (--apply-key <key> | --apply-key-file <0600 file>) [--timeout-sec <n>] [--json]',
    '',
    'synthesize  LLM-backed: writes a secret-free seed-recipe.json (plus SEEDING_NEEDS.md when a need is declared)',
    '            only after a clean-room fresh-stack $0 replay verifies it.',
    'apply       $0 replay: applies the recipe, verifies whoami / owner readback / shared audience, then atomically',
    '            publishes personas.json (0600), seed-manifest.json (canary-free), ext-host-state.json (0600).',
    'verify      $0 non-interfering re-check of an already seeded running target from a published generation.',
    'Drift exits 2 with a structured SEED_RECIPE_DRIFT JSON error and writes zero files.',
    'Target passwords / cookies / tokens are never accepted on argv; personas are minted from the apply key.',
    'Recipe browser steps run in a fresh sandboxed headless Chromium per step, reaching only the lab origins;',
    'without Playwright Chromium on the host they fail closed (BROWSER_UNAVAILABLE / BROWSER_FAILED).',
    '',
    'Environment:',
    '  KOVO_ALLOW_LOCAL_LAB=1  required whenever kovo seed boots a fresh sandboxed lab stack (synthesize and',
    '                          apply --replay); without it the lab runner refuses with',
    '                          "Local-lab app runner requires KOVO_ALLOW_LOCAL_LAB=1."',
    '  KOVO_INSECURE_NO_SANDBOX=1  local development only: launch seed browser steps without the Chromium sandbox.',
  ].join('\n')
}

function parseOrigin(raw: string): string {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    throw new SeedCliUsageError('--origin must be an absolute http(s) URL.')
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:')
    throw new SeedCliUsageError('--origin must use http or https.')
  if (url.username !== '' || url.password !== '')
    throw new SeedCliUsageError(
      '--origin must not carry credentials; personas are minted by the recipe.',
    )
  if (url.search !== '' || url.hash !== '' || (url.pathname !== '/' && url.pathname !== ''))
    throw new SeedCliUsageError('--origin must be a bare origin (no path, query, or fragment).')
  return url.origin
}

function positiveNumber(flag: string, raw: string, integer: boolean): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0 || (integer && !Number.isInteger(n)))
    throw new SeedCliUsageError(`${flag} must be a positive ${integer ? 'integer' : 'number'}.`)
  return n
}

interface RawFlags {
  readonly values: ReadonlyMap<string, readonly string[]>
  readonly booleans: ReadonlySet<string>
}

function collectFlags(command: SeedCliCommand, argv: readonly string[]): RawFlags {
  const values = new Map<string, string[]>()
  const booleans = new Set<string>()
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i] ?? ''
    const spec = Object.hasOwn(FLAGS, flag) ? FLAGS[flag] : undefined
    if (spec === undefined) throw new SeedCliUsageError(`Unknown seed flag: "${flag}".`)
    if (!spec.commands.includes(command))
      throw new SeedCliUsageError(`${flag} is not accepted by "kovo seed ${command}".`)
    if (spec.value === 'boolean') {
      if (booleans.has(flag)) throw new SeedCliUsageError(`${flag} given more than once.`)
      booleans.add(flag)
      continue
    }
    const value = argv[i + 1]
    if (value === undefined || value.startsWith('--'))
      throw new SeedCliUsageError(`Missing value for ${flag}.`)
    i += 1
    const list = values.get(flag) ?? []
    if (list.length > 0 && !spec.repeatable)
      throw new SeedCliUsageError(`${flag} given more than once.`)
    list.push(value)
    values.set(flag, list)
  }
  return { values, booleans }
}

function one(flags: RawFlags, flag: string): string | null {
  return flags.values.get(flag)?.[0] ?? null
}

function required(flags: RawFlags, command: SeedCliCommand, flag: string): string {
  const value = one(flags, flag)
  if (value === null) throw new SeedCliUsageError(`kovo seed ${command} requires ${flag}.`)
  return value
}

function composeTarget(flags: RawFlags, command: SeedCliCommand): SeedComposeTarget {
  const network = one(flags, '--compose-network')
  return {
    repo: resolve(required(flags, command, '--repo')),
    composeFile: resolve(required(flags, command, '--compose-file')),
    composeNetwork: network,
  }
}

function applyKeySource(flags: RawFlags, command: SeedCliCommand): SeedApplyKeySource {
  const inline = one(flags, '--apply-key')
  const file = one(flags, '--apply-key-file')
  if (inline !== null && file !== null)
    throw new SeedCliUsageError('Pass exactly one of --apply-key or --apply-key-file.')
  if (inline !== null) {
    if (inline.trim().length === 0) throw new SeedCliUsageError('--apply-key must be non-empty.')
    return { kind: 'argv', key: inline }
  }
  if (file !== null) return { kind: 'file', path: resolve(file) }
  throw new SeedCliUsageError(`kovo seed ${command} requires --apply-key or --apply-key-file.`)
}

function allowExec(flags: RawFlags): string[] {
  const services = [...(flags.values.get('--allow-exec') ?? [])]
  for (const service of services)
    if (!SERVICE_NAME_RE.test(service))
      throw new SeedCliUsageError(`--allow-exec "${service}" is not a compose service name.`)
  return [...new Set(services)]
}

function timeoutOf(flags: RawFlags): SeedCliTimeout {
  const raw = one(flags, '--timeout-sec')
  return raw === null
    ? { kind: 'operator_signal_only' }
    : { kind: 'bounded', sec: positiveNumber('--timeout-sec', raw, true) }
}

/** Parses `kovo seed <command> ...` (argv after `seed`); throws {@link SeedCliUsageError} on any invalid input. */
export function parseSeedCliArgs(argv: readonly string[]): SeedCliArgs {
  const [command, ...rest] = argv
  if (command !== 'synthesize' && command !== 'apply' && command !== 'verify')
    throw new SeedCliUsageError(
      'Expected "kovo seed synthesize", "kovo seed apply", or "kovo seed verify".',
    )
  const flags = collectFlags(command, rest)
  const json = flags.booleans.has('--json')
  const outDir = resolve(required(flags, command, '--out-dir'))
  switch (command) {
    case 'synthesize':
      return {
        command,
        target: composeTarget(flags, command),
        outDir,
        budgetUsd: positiveNumber('--budget-usd', required(flags, command, '--budget-usd'), false),
        timeoutSec: positiveNumber(
          '--timeout-sec',
          required(flags, command, '--timeout-sec'),
          true,
        ),
        brief: one(flags, '--brief') ?? '',
        allowExec: allowExec(flags),
        json,
      }
    case 'apply': {
      const origin = one(flags, '--origin')
      const replay = flags.booleans.has('--replay')
      if (replay === (origin !== null))
        throw new SeedCliUsageError(
          'kovo seed apply needs exactly one of --replay (fresh sandboxed stack) or --origin <url> (running lab).',
        )
      const target = composeTarget(flags, command)
      return {
        command,
        apply:
          origin === null
            ? { kind: 'replay', target }
            : { kind: 'running', target, origin: parseOrigin(origin) },
        recipe: resolve(required(flags, command, '--recipe')),
        outDir,
        applyKey: applyKeySource(flags, command),
        allowExec: allowExec(flags),
        timeout: timeoutOf(flags),
        json,
      }
    }
    case 'verify':
      return {
        command,
        origin: parseOrigin(required(flags, command, '--origin')),
        recipe: resolve(required(flags, command, '--recipe')),
        outDir,
        applyKey: applyKeySource(flags, command),
        timeout: timeoutOf(flags),
        json,
      }
  }
}
