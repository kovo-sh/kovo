/** `kovo scan` argv parsing + help text (used by `scripts/lib/cli-scan.ts`). */
import { resolve } from 'node:path'
import { assetOriginForEnvironment, maxWorkerConcurrency } from '../../src/domain.ts'
import type { CapabilityTier } from '../../src/domain.ts'
import { normalizeFocusEndpoints } from '../../src/server/discovery/focus-endpoints-intake.ts'
import type { CodeAuditorBackendConfig } from '../../src/server/engine/code-auditor-backend.ts'
import {
  AUDITOR_BACKEND_HELP,
  isAuditorBackendFlag,
  resolveAuditorBackendFlags,
  type AuditorBackendFlags,
} from './cli-auditor-backend-args.ts'

/** `--budget-requests` defaults and the one CLI ceiling (the parser bound; the run row is never clamped below it). */
export const CLI_DEFAULT_BUDGET_REQUESTS = 4_000
export const CLI_DEFAULT_LOCAL_LAB_BUDGET_REQUESTS = 10_000
export const CLI_MAX_BUDGET_REQUESTS = 25_000
/** `--lab-port` / `--lab-health` defaults for a CLI-booted lab stack. */
export const CLI_DEFAULT_LAB_PORT = 8080
export const CLI_DEFAULT_LAB_HEALTH_PATH = '/health'

/** Typed retirement of a removed `kovo scan` flag (stable `code` + migration guidance; parse fails closed). */
class CliRetiredFlagError extends Error {
  readonly code: 'LAB_SEED_COMMAND_RETIRED'

  constructor(code: 'LAB_SEED_COMMAND_RETIRED', guidance: string) {
    super(`${code}: ${guidance}`)
    this.name = 'CliRetiredFlagError'
    this.code = code
  }
}

const LAB_SEED_RETIRED_GUIDANCE =
  '--lab-seed was retired. Seed the lab with "kovo seed apply --origin <url> ... --out-dir <generation-dir>", ' +
  'then scan with "--seed-manifest <generation-dir>" (optionally "--seed-recipe <recipe>").'

export type FailOnSeverity = 'critical' | 'high' | 'medium' | 'low'

export interface CliOptions {
  command: 'scan' | 'help'
  repos: string[]
  diffBase?: string
  origins: string[]
  tier?: CapabilityTier
  personas: string[]
  maxRps: number
  budgetUsd: number
  budgetRequests?: number
  sarifPath?: string
  failOn: FailOnSeverity
  /** Always true: every scan is of a local lab. The `--local-lab` flag no longer changes anything. */
  localLab: true
  composeFile?: string
  labPort?: number
  labHealthPath?: string
  /** `--seed-manifest <dir>`: a `kovo seed apply` generation whose verified personas this scan admits. */
  seedManifestDir?: string
  /** `--seed-recipe <path>`: the recipe the `--seed-manifest` generation must have been seeded from (sha256 pin). */
  seedRecipePath?: string
  iast: boolean
  outputDir: string
  goal?: string
  timeoutSec: number
  /** True when the operator passed `--timeout-sec` explicitly (makes it the engine's explicit run budget). */
  timeoutExplicit?: boolean
  /**
   * `--worker-concurrency <n>`: operator ceiling on the Root Agent's total agents (`ExecutionOptions.
   * workerConcurrencyOverride` -> `explicitOverride`; pins the width, no burn-rate re-sizing). `null`: budget-scaled.
   */
  workerConcurrencyOverride: number | null
  /** `--resume-run <runId>`: start from the surface checkpoint that prior run (same `--output-dir`) saved. */
  resumeRunId?: string
  /** `--advisory-out <dir>`: one local human-review advisory bundle per root cause of the CVSS >= 7.0 findings. */
  advisoryOut?: string
  /** `--fix` (needs --advisory-out): also write and verify a patch for each bundle. Off unless asked for. */
  fix: boolean
  /** `--known-advisories <file>`: offline OSV/GHSA records for the advisory duplicate check (needs --advisory-out). */
  knownAdvisoriesPath?: string
  /** `--report <path>`: external report staged at `/kovo-shared/external-report.*` as unverified hypotheses; the run is
   *  durably stamped `scoredBenchmarkEligible: false`. */
  reportPath?: string
  /** `--focus-report` (needs `--report`): a seeded-lead micro-run. The Root brief points at the report. */
  focusReport?: true
  /** `--focus-endpoint <spec>` (repeatable / comma-separated; trimmed, deduplicated): dev / diagnostic only. The Root's
   *  Turn-0 brief focuses on these endpoints first and the run is stamped `scoredBenchmarkEligible: false`. */
  focusEndpoints: readonly string[]
  /** Dual-Role Code Auditor backend (`--auditor-*`; absent => the default single-model auditor). */
  auditorBackend?: CodeAuditorBackendConfig
  help: boolean
}

export function formatCliHelp(): string {
  return [
    'Kovo Headless Security Scanner CLI',
    '',
    'Usage:',
    '  kovo scan [options]',
    '  kovo seed synthesize | apply | verify [options]   (see "kovo seed --help")',
    '  kovo auth-capture --origin <url> --persona <handle> --out <file>   Capture a signed-in browser persona',
    '  kovo doctor --json                                Host readiness + model source (one kovo.agent/v1 envelope)',
    '  kovo agent-help [--json]                          Print the coding-agent guide (docs/agent/SKILL.md)',
    '',
    'Options:',
    '  --repo <path>              Local repository path to mount read-only into /repos (repeatable)',
    '  --diff-base <ref>          PR-diff CI mode: scope audit to `git diff --name-only <ref>...HEAD`',
    '  --origin <url>             Target on this computer or in one of its labs: localhost, 127.0.0.1, a .localhost',
    '                             name or a lab container name, with an optional port (repeatable)',
    '  --tier <0-3>               Capability tier (0=offline/static, 1=read-only, 2=auth, 3=active/HITL)',
    '  --persona <handle:file>    Persona credential file (repeatable; file MUST be mode 0600)',
    '                             JSON form: {"secret","authKind":"cookie|bearer|header","headerName",',
    '                             "headers":{"x-api-key":"..."}} sends extra headers with the credential',
    '  --max-rps <n>              Max requests per second per origin (default: 5)',
    '  --budget-usd <n>           Max LLM spend budget in USD (default: 15)',
    `  --budget-requests <n>      Max brokered requests, 0..${CLI_MAX_BUDGET_REQUESTS} ` +
      `(default: ${CLI_DEFAULT_LOCAL_LAB_BUDGET_REQUESTS})`,
    '  --sarif <path>             Write OASIS SARIF 2.1.0 report JSON to path (Tier 2 Live Verified and Tier 3',
    '                             Source-Evidenced rows are kind "review": never confirmed, never an exit code)',
    '  --fail-on <severity>       Exit code 2 threshold: critical|high|medium|low (default: high)',
    '  --local-lab                Deprecated, does nothing: every scan is of a local lab',
    '  --compose <file>           Docker Compose file relative to --repo for the lab stack',
    `  --lab-port <n>             Internal port for the lab container (default: ${CLI_DEFAULT_LAB_PORT})`,
    `  --lab-health <path>        Health check path for the lab container (default: ${CLI_DEFAULT_LAB_HEALTH_PATH})`,
    '  --seed-manifest <dir>      Admit every verified persona of a published "kovo seed apply" generation',
    '                             (personas.json + seed-manifest.json) into the vault and the run scope; the',
    '                             generation is snapshotted under ~/.cache/kovo/fixture-snapshots (digest-verified,',
    '                             restored at the run boundary) and its ext-host OIDC IdP is rehydrated',
    '  --seed-recipe <path>       Recipe the --seed-manifest generation must have been seeded from (sha256 pin)',
    '  --persona-bundle <file>    Multi-persona 0600 bundle (same loader as --persona @<file>; repeatable)',
    '  --iast                     Enable opt-in lab IAST & coverage telemetry side-channel',
    '  --output-dir <dir>         Output directory for SQLite state, Markdown & JSON reports',
    '  --goal <text>              Custom assessment goal prompt',
    '  --timeout-sec <n>          Maximum run duration in seconds (default: 900)',
    `  --worker-concurrency <n>   Pin the swarm to n total agents, 1..${maxWorkerConcurrency} (default: budget-scaled,`,
    '                             re-sized live by the realized USD burn up to the host-memory agent ceiling)',
    '  Model: a scan requires an enabled model profile (an empty --output-dir',
    "                             store mirrors the operator store's) and fails fast with V9_MODEL_REQUIRED",
    '  --advisory-out <dir>       Write local GitHub PVR advisory bundles for the CVSS >= 7.0 findings, one per root',
    '                             cause (human review only; never submitted). See "kovo advisory --help"',
    '  --fix                      With --advisory-out: also write a patch for each bundle and retest it (Gate-6)',
    '  --known-advisories <file>  Offline OSV/GHSA JSON records for the advisory duplicate check',
    '  --report <path>            External report (SARIF / JSON / text) copied verbatim to /kovo-shared/external-report.*',
    '                             as unverified hypotheses: every entry still needs live proof + the confirmation kernel.',
    '                             The run is stamped scoredBenchmarkEligible=false (never scored as unassisted)',
    '  --focus-report             Seeded-lead micro-run over --report (required): the Root starts from its leads',
    '  --focus-endpoint <spec>    DEV/DIAGNOSTIC ONLY (excluded from graded sweeps): focus the Root on an endpoint',
    '                             such as "GET /api/records/:id" and its authz / controller / service / policy code',
    '                             first (repeatable or comma-separated); the run is stamped scoredBenchmarkEligible=false',
    '  --resume-run <runId>       Start from the attack surface a prior run in this --output-dir recorded',
    ...AUDITOR_BACKEND_HELP,
    '  -h, --help                 Show this help message',
    '',
    'Exit Codes:',
    '  0  Completed cleanly with zero confirmed/static_verified findings >= --fail-on',
    '  1  Fatal error, invalid arguments, policy violation, or incomplete/failed run',
    '  2  One or more confirmed/static_verified findings >= --fail-on threshold',
  ].join('\n')
}

/** The normalized origin, or a throw. A scan always asks for a lab origin; `retest` and `auth-capture` still pass a flag. */
export function validateOriginForCli(raw: string, localLab: boolean): string {
  return assetOriginForEnvironment(localLab ? 'local-lab' : 'public').parse(raw)
}

export function parseCliArgs(argv: readonly string[]): CliOptions {
  const args = [...argv]
  let command: 'scan' | 'help' = 'scan'
  if (args[0] === 'scan') {
    args.shift()
  } else if (args[0] === 'help' || args[0] === '--help' || args[0] === '-h') {
    return {
      command: 'help',
      repos: [],
      origins: [],
      personas: [],
      maxRps: 5,
      budgetUsd: 15,
      failOn: 'high',
      localLab: true,
      iast: false,
      fix: false,
      outputDir: resolve('.kovo', 'cli-run'),
      timeoutSec: 900,
      workerConcurrencyOverride: null,
      focusEndpoints: [],
      help: true,
    }
  } else if (args[0] && !args[0].startsWith('-')) {
    throw new Error(`Unknown Kovo CLI command: "${args[0]}". Expected "kovo scan".`)
  }

  const opts: CliOptions = {
    command,
    repos: [],
    origins: [],
    personas: [],
    maxRps: 5,
    budgetUsd: 15,
    failOn: 'high',
    localLab: true,
    iast: false,
    fix: false,
    outputDir: resolve('.kovo', `cli-run-${Date.now()}`),
    timeoutSec: 900,
    workerConcurrencyOverride: null,
    focusEndpoints: [],
    help: false,
  }

  const nextValue = (flag: string, i: number): string => {
    const val = args[i + 1]
    if (val === undefined || val.startsWith('--')) {
      throw new Error(`Missing value for ${flag}.`)
    }
    return val
  }

  const focusEndpointValues: string[] = []
  const auditorFlags: AuditorBackendFlags = {}
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    if (isAuditorBackendFlag(arg)) {
      auditorFlags[arg] = nextValue(arg, i++)
      continue
    }
    switch (arg) {
      case '-h':
      case '--help':
        opts.help = true
        opts.command = 'help'
        return opts
      case '--repo':
        opts.repos.push(resolve(nextValue(arg, i)))
        i++
        break
      case '--diff-base':
        opts.diffBase = nextValue(arg, i).trim()
        i++
        break
      case '--origin':
        opts.origins.push(nextValue(arg, i).trim())
        i++
        break
      case '--tier': {
        const raw = Number(nextValue(arg, i))
        if (!Number.isInteger(raw) || raw < 0 || raw > 3) {
          throw new Error(`Invalid --tier value "${args[i + 1]}": expected integer 0, 1, 2, or 3.`)
        }
        opts.tier = raw as CapabilityTier
        i++
        break
      }
      case '--persona':
        opts.personas.push(nextValue(arg, i))
        i++
        break
      case '--max-rps': {
        const n = Number(nextValue(arg, i))
        if (!Number.isInteger(n) || n < 1 || n > 20) {
          throw new Error(`Invalid --max-rps value "${args[i + 1]}": expected integer 1..20.`)
        }
        opts.maxRps = n
        i++
        break
      }
      case '--budget-usd': {
        const n = Number(nextValue(arg, i))
        if (!Number.isFinite(n) || n < 0.02 || n > 500) {
          throw new Error(`Invalid --budget-usd value "${args[i + 1]}": expected 0.02..500.`)
        }
        opts.budgetUsd = n
        i++
        break
      }
      case '--budget-requests': {
        const n = Number(nextValue(arg, i))
        if (!Number.isInteger(n) || n < 0 || n > CLI_MAX_BUDGET_REQUESTS) {
          throw new Error(
            `Invalid --budget-requests value "${args[i + 1]}": expected 0..${CLI_MAX_BUDGET_REQUESTS}.`,
          )
        }
        opts.budgetRequests = n
        i++
        break
      }
      case '--sarif':
        opts.sarifPath = resolve(nextValue(arg, i))
        i++
        break
      case '--fail-on': {
        const val = nextValue(arg, i).toLowerCase()
        if (!['critical', 'high', 'medium', 'low'].includes(val)) {
          throw new Error(`Invalid --fail-on value "${val}": expected critical|high|medium|low.`)
        }
        opts.failOn = val as FailOnSeverity
        i++
        break
      }
      case '--local-lab':
        console.error(
          '[kovo] --local-lab is deprecated and does nothing: every scan is of a local lab.',
        )
        break
      case '--compose':
        opts.composeFile = nextValue(arg, i).trim()
        i++
        break
      case '--lab-port': {
        const n = Number(nextValue(arg, i))
        if (!Number.isInteger(n) || n < 1 || n > 65_535) {
          throw new Error(`Invalid --lab-port value "${args[i + 1]}": expected integer 1..65535.`)
        }
        opts.labPort = n
        i++
        break
      }
      case '--lab-health':
        opts.labHealthPath = nextValue(arg, i).trim()
        i++
        break
      case '--lab-seed':
        throw new CliRetiredFlagError('LAB_SEED_COMMAND_RETIRED', LAB_SEED_RETIRED_GUIDANCE)
      case '--seed-manifest':
        opts.seedManifestDir = resolve(nextValue(arg, i++))
        break
      case '--seed-recipe':
        opts.seedRecipePath = resolve(nextValue(arg, i++))
        break
      case '--persona-bundle':
        opts.personas.push(`@${resolve(nextValue(arg, i++))}`)
        break
      case '--iast':
        opts.iast = true
        break
      case '--no-llm':
        throw new Error(
          '--no-llm was retired: the pre-LLM deterministic crawl was removed, so a scan needs an enabled model profile.',
        )
      case '--resume-run':
        opts.resumeRunId = nextValue(arg, i++).trim()
        break
      case '--output-dir':
        opts.outputDir = resolve(nextValue(arg, i))
        i++
        break
      case '--advisory-out':
        opts.advisoryOut = resolve(nextValue(arg, i))
        i++
        break
      case '--fix':
        opts.fix = true
        break
      case '--known-advisories':
        opts.knownAdvisoriesPath = resolve(nextValue(arg, i))
        i++
        break
      case '--report':
        opts.reportPath = resolve(nextValue(arg, i++))
        break
      case '--focus-report':
        opts.focusReport = true
        break
      case '--focus-endpoint':
        focusEndpointValues.push(nextValue(arg, i++))
        break
      case '--goal':
        opts.goal = nextValue(arg, i).trim()
        i++
        break
      case '--timeout-sec': {
        const n = Number(nextValue(arg, i))
        if (!Number.isFinite(n) || n < 5 || n > 14_400) {
          throw new Error(`Invalid --timeout-sec value "${args[i + 1]}".`)
        }
        opts.timeoutSec = Math.floor(n)
        opts.timeoutExplicit = true
        i++
        break
      }
      case '--worker-concurrency': {
        const n = Number(nextValue(arg, i))
        if (!Number.isInteger(n) || n < 1 || n > maxWorkerConcurrency) {
          throw new Error(
            `Invalid --worker-concurrency value "${args[i + 1]}": expected integer 1..${maxWorkerConcurrency}.`,
          )
        }
        opts.workerConcurrencyOverride = n
        i++
        break
      }
      default:
        throw new Error(`Unknown CLI flag: "${arg}". Run "kovo scan --help" for usage.`)
    }
  }

  opts.focusEndpoints = normalizeFocusEndpoints(focusEndpointValues)
  const auditorBackend = resolveAuditorBackendFlags(auditorFlags)
  if (auditorBackend.kind !== 'default') opts.auditorBackend = auditorBackend
  if (opts.knownAdvisoriesPath && !opts.advisoryOut)
    throw new Error('--known-advisories requires --advisory-out <dir>.')
  if (opts.fix && !opts.advisoryOut) throw new Error('--fix requires --advisory-out <dir>.')
  if (opts.focusReport && !opts.reportPath)
    throw new Error('--focus-report requires --report <path> (the leads the micro-run focuses on).')
  if (opts.seedRecipePath && !opts.seedManifestDir)
    throw new Error(
      '--seed-recipe requires --seed-manifest <dir> (the recipe pins a published generation).',
    )
  return opts
}
