#!/usr/bin/env node
/**
 * flash-seeded-micro — a ~60s, ~$0.05 seeded-lead micro-run of one app against ALREADY-WARM local containers: the
 * vulnerable origin and its clean twin are each scanned with `kovo scan --focus-report --report <leads>` (the
 * engine skips the floor crawl + browser seed; the report run is never benchmark-eligible).
 *
 * Fail closed, in order:
 *   1. `$0` preflight of BOTH twins before any LLM token: one GET of the origin (a transport error = cold, a 5xx =
 *      unhealthy) and one GET per `personas.json` persona of the twin's `--seed-manifest` carrying its seeded cookie
 *      jar / headers (`401` / `403`, or a 3xx to the anonymous answer's own `Location` = dead session). Any failure exits 3 and spawns no scan.
 *   2. Both scans run concurrently (each bounded by its own `--budget-usd` / `--timeout-sec` run deadline).
 *   3. Any confirmed finding on the clean twin (exit 2 or a SARIF result) is a false positive: exit 1. A scan that
 *      failed (any other exit) or left no readable SARIF also exits 1 (zero FP cannot be attested).
 *
 *   node scripts/flash-seeded-micro.mts --app app-a --origin http://127.0.0.1:8081 --clean-origin http://127.0.0.1:8082 \
 *     --repo ~/src/app-a --seed-manifest ~/seeds/app-a --clean-seed-manifest ~/seeds/app-a-clean \
 *     --leads ~/runs/app-a/leads.sarif [--budget-usd 0.05] [--timeout-sec 75] [--output-dir <dir>] [--json]
 *
 * Exit: 0 clean twin silent; 1 clean-twin FP or a failed scan; 3 preflight refused (no LLM spend); 64 usage error.
 * Output is secret-free: persona handles and HTTP statuses only.
 */
import { spawn } from 'node:child_process'
import { closeSync, constants, fstatSync, openSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

import {
  type ChildExit,
  childVerdict,
  closeExit,
  foldInfraVerdict,
  type InfraVerdict,
} from './lib/merge-infra-verdict.mts'
import './lib/script-beacon.mts' // [stale-watch]

const REPO_CLI = fileURLToPath(new URL('./cli.ts', import.meta.url))
/** Per-GET preflight ceiling: a warm local container answers in milliseconds; a cold one is refused, not waited on. */
const PREFLIGHT_TIMEOUT_MS = 2_000
const NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const EX_USAGE = 64
const EXIT_PREFLIGHT_REFUSED = 3

type Twin = 'vulnerable' | 'clean'

interface TwinSpec {
  readonly twin: Twin
  readonly origin: string
  readonly seedManifest: string
}

interface MicroArgs {
  readonly app: string
  readonly twins: readonly [TwinSpec, TwinSpec]
  readonly repo: string
  readonly leads: string
  readonly budgetUsd: number
  readonly timeoutSec: number
  readonly outputDir: string
  readonly kovoCli: string
  readonly json: boolean
}

class UsageError extends Error {}

function parseMicroArgs(argv: readonly string[]): MicroArgs {
  const { values } = parseArgs({
    args: [...argv],
    strict: true,
    options: {
      app: { type: 'string' },
      origin: { type: 'string' },
      'clean-origin': { type: 'string' },
      repo: { type: 'string' },
      'seed-manifest': { type: 'string' },
      'clean-seed-manifest': { type: 'string' },
      leads: { type: 'string' },
      'budget-usd': { type: 'string', default: '0.05' },
      'timeout-sec': { type: 'string', default: '75' },
      'output-dir': { type: 'string' },
      'kovo-cli': { type: 'string', default: REPO_CLI },
      json: { type: 'boolean', default: false },
    },
  })
  const need = (k: keyof typeof values): string => {
    const v = values[k]
    if (typeof v !== 'string' || v.trim() === '') throw new UsageError(`--${k} is required`)
    return v.trim()
  }
  const budgetUsd = Number(values['budget-usd'])
  if (!Number.isFinite(budgetUsd) || budgetUsd < 0.02 || budgetUsd > 500)
    throw new UsageError('--budget-usd must be within 0.02..500 (kovo scan bounds)')
  const timeoutSec = Number(values['timeout-sec'])
  if (!Number.isInteger(timeoutSec) || timeoutSec < 5 || timeoutSec > 14_400)
    throw new UsageError('--timeout-sec must be an integer within 5..14400 (kovo scan bounds)')
  const originOf = (k: 'origin' | 'clean-origin'): string => {
    try {
      return new URL(need(k)).origin
    } catch {
      throw new UsageError(`--${k} must be an absolute http(s) URL`)
    }
  }
  const app = need('app')
  const twins: [TwinSpec, TwinSpec] = [
    {
      twin: 'vulnerable',
      origin: originOf('origin'),
      seedManifest: resolve(need('seed-manifest')),
    },
    {
      twin: 'clean',
      origin: originOf('clean-origin'),
      seedManifest: resolve(need('clean-seed-manifest')),
    },
  ]
  if (twins[0].origin === twins[1].origin)
    throw new UsageError('--origin and --clean-origin must be distinct twins')
  return {
    app,
    twins,
    repo: resolve(need('repo')),
    leads: resolve(need('leads')),
    budgetUsd,
    timeoutSec,
    outputDir: resolve(
      values['output-dir'] ?? join(homedir(), 'runs', 'flash-seeded-micro', `${app}-${Date.now()}`),
    ),
    kovoCli: resolve(values['kovo-cli']),
    json: values.json,
  }
}

// ---- $0 preflight --------------------------------------------------------------------------------------------------

interface SeededPersona {
  readonly handle: string
  readonly origin: string
  readonly headers: Record<string, string>
}

type GetAnswer =
  | { readonly kind: 'http'; readonly status: number; readonly location: string | null }
  | { readonly kind: 'transport_error'; readonly error: string }

async function getOnce(url: string, headers: Record<string, string>): Promise<GetAnswer> {
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(PREFLIGHT_TIMEOUT_MS),
    })
    await res.body?.cancel()
    return { kind: 'http', status: res.status, location: res.headers.get('location') }
  } catch (err) {
    const cause = (err as { cause?: { code?: unknown } }).cause
    const code =
      typeof cause?.code === 'string' ? cause.code : err instanceof Error ? err.name : 'Error'
    return { kind: 'transport_error', error: code }
  }
}

/** `personas.json` custody (a 0600 regular file, never followed through a symlink); handles + origins + wire creds. */
function readSeededPersonas(seedManifest: string): SeededPersona[] {
  const path = join(seedManifest, 'personas.json')
  let fd: number
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW)
  } catch (err) {
    throw new Error(`${path}: ${(err as NodeJS.ErrnoException).code ?? 'open failed'}`, {
      cause: err,
    })
  }
  let raw: string
  try {
    const st = fstatSync(fd)
    if (!st.isFile() || (st.mode & 0o7777) !== 0o600)
      throw new Error(`${path}: must be a regular file with mode 0600`)
    raw = readFileSync(fd, 'utf8')
  } finally {
    closeSync(fd)
  }
  const doc = JSON.parse(raw) as { personas?: unknown }
  if (!Array.isArray(doc.personas) || doc.personas.length === 0)
    throw new Error(`${path}: no seeded personas`)
  return doc.personas.map((p: unknown, i: number) => {
    const rec = p as { handle?: unknown; origin?: unknown; cookies?: unknown; headers?: unknown }
    if (
      typeof rec.handle !== 'string' ||
      typeof rec.origin !== 'string' ||
      !Array.isArray(rec.cookies)
    )
      throw new Error(`${path}: persona #${i} is malformed`)
    const headers: Record<string, string> = {}
    for (const [k, v] of Object.entries((rec.headers ?? {}) as Record<string, unknown>))
      if (typeof v === 'string') headers[k] = v
    const jar = (rec.cookies as { name?: unknown; value?: unknown }[]).flatMap(c =>
      typeof c.name === 'string' && typeof c.value === 'string' ? [`${c.name}=${c.value}`] : [],
    )
    if (jar.length > 0 && !Object.keys(headers).some(h => h.toLowerCase() === 'cookie'))
      headers.cookie = jar.join('; ')
    if (Object.keys(headers).length === 0)
      throw new Error(`${path}: persona "${rec.handle}" has no seeded session`)
    return { handle: rec.handle, origin: new URL(rec.origin).origin, headers }
  })
}

interface TwinPreflight {
  readonly twin: Twin
  readonly origin: string
  readonly ok: boolean
  /** Secret-free facts: `origin=<status|error>`, `<handle>=<status|error>`, or the refusal reason. */
  readonly lines: readonly string[]
}

const answerText = (a: GetAnswer): string => (a.kind === 'http' ? String(a.status) : a.error)

const isRedirect = (status: number): boolean => status >= 300 && status < 400

/**
 * A persona's GET answer proves a live session: not refused (`401` / `403`), not a 5xx / transport error, and not
 * bounced exactly like the anonymous request (a 3xx to the anonymous answer's own `Location`, e.g. a login page:
 * the seeded jar changed nothing). A 3xx elsewhere (an authenticated landing page) still reads as live.
 */
function liveSession(a: GetAnswer, anonymous: Extract<GetAnswer, { kind: 'http' }>): boolean {
  if (a.kind === 'transport_error' || a.status === 401 || a.status === 403 || a.status >= 500)
    return false
  if (!isRedirect(a.status)) return true
  return !(isRedirect(anonymous.status) && a.location === anonymous.location)
}

async function preflightTwin(t: TwinSpec): Promise<TwinPreflight> {
  const lines: string[] = []
  const refuse = (line: string): TwinPreflight => ({
    twin: t.twin,
    origin: t.origin,
    ok: false,
    lines: [...lines, line],
  })
  const origin = await getOnce(`${t.origin}/`, {})
  lines.push(`origin=${answerText(origin)}`)
  if (origin.kind === 'transport_error') return refuse(`cold origin (${origin.error})`)
  if (origin.status >= 500) return refuse(`unhealthy origin (HTTP ${origin.status})`)
  let personas: SeededPersona[]
  try {
    personas = readSeededPersonas(t.seedManifest)
  } catch (err) {
    return refuse(`seed manifest refused: ${err instanceof Error ? err.message : String(err)}`)
  }
  const foreign = personas.find(p => p.origin !== t.origin)
  if (foreign)
    return refuse(
      `persona "${foreign.handle}" was seeded against ${foreign.origin}, not ${t.origin}`,
    )
  const answers = await Promise.all(
    personas.map(async p => [p.handle, await getOnce(`${t.origin}/`, p.headers)] as const),
  )
  let ok = true
  for (const [handle, a] of answers) {
    lines.push(`${handle}=${answerText(a)}`)
    if (!liveSession(a, origin)) ok = false
  }
  return ok
    ? { twin: t.twin, origin: t.origin, ok, lines }
    : refuse('persona auth preflight failed (401 / 403 / anonymous redirect / 5xx / transport)')
}

// ---- scans ---------------------------------------------------------------------------------------------------------

/** An attested scan: `kovo scan` exited 0 (no finding at `--fail-on`) or 2 (findings), plus its SARIF rows. */
interface ScanResult {
  readonly findings: boolean
  /** SARIF result rows (confirmed / static_verified findings); `null` = no readable SARIF. */
  readonly confirmed: number | null
}

interface TwinScan {
  readonly twin: Twin
  readonly exit: ChildExit
  /** Inconclusive on a spawn failure, signal, or any exit other than 0 / 2: never an attested scan. */
  readonly result: InfraVerdict<ScanResult>
  readonly sarif: string
}

function sarifResultCount(path: string): number | null {
  try {
    const doc = JSON.parse(readFileSync(path, 'utf8')) as { runs?: { results?: unknown[] }[] }
    if (!Array.isArray(doc.runs)) return null
    return doc.runs.reduce((n, r) => n + (Array.isArray(r.results) ? r.results.length : 0), 0)
  } catch {
    return null // missing / unparseable SARIF: the caller fails the twin closed
  }
}

function scanTwin(a: MicroArgs, t: TwinSpec): Promise<TwinScan> {
  const dir = join(a.outputDir, t.twin)
  const sarif = join(dir, 'kovo.sarif')
  const argv = [
    ...NODE_FLAGS,
    a.kovoCli,
    'scan',
    '--local-lab',
    '--origin',
    t.origin,
    '--repo',
    a.repo,
    '--seed-manifest',
    t.seedManifest,
    '--report',
    a.leads,
    '--focus-report',
    '--budget-usd',
    String(a.budgetUsd),
    '--timeout-sec',
    String(a.timeoutSec),
    '--fail-on',
    'low',
    '--sarif',
    sarif,
    '--output-dir',
    dir,
  ]
  return new Promise(done => {
    const settle = (exit: ChildExit): void =>
      done({
        twin: t.twin,
        exit,
        result: childVerdict(exit, `kovo scan (${t.twin})`, code =>
          code === 0 || code === 2
            ? { findings: code === 2, confirmed: sarifResultCount(sarif) }
            : null,
        ),
        sarif,
      })
    // Scan logs go to stderr so `--json` stdout stays one machine-readable document.
    const child = spawn(process.execPath, argv, { stdio: ['ignore', 2, 2] })
    child.once('error', err => settle({ kind: 'spawn_error', message: err.message }))
    child.once('close', (code, signal) => settle(closeExit(code, signal, '')))
  })
}

type MicroVerdict = 'clean' | 'clean_twin_fp' | 'scan_failed' | 'preflight_refused'

/** The attested scan of a twin, or `null` when it named no verdict (crash / spawn failure / unexpected exit). */
const attested = (s: TwinScan): ScanResult | null =>
  foldInfraVerdict<ScanResult, ScanResult | null>(s.result, {
    conclusive: r => r,
    inconclusive: () => null,
  })

/** Any clean-twin finding is a false positive; otherwise both twins need an attested scan with readable SARIF. */
function verdictOf(vulnerable: TwinScan, clean: TwinScan): MicroVerdict {
  const [v, c] = [attested(vulnerable), attested(clean)]
  if (c !== null && (c.findings || (c.confirmed ?? 0) > 0)) return 'clean_twin_fp'
  return v?.confirmed == null || c?.confirmed == null ? 'scan_failed' : 'clean'
}

const EXIT_OF: Readonly<Record<MicroVerdict, number>> = {
  clean: 0,
  clean_twin_fp: 1,
  scan_failed: 1,
  preflight_refused: EXIT_PREFLIGHT_REFUSED,
}

async function main(argv: readonly string[]): Promise<number> {
  let a: MicroArgs
  try {
    a = parseMicroArgs(argv)
  } catch (err) {
    console.error(`[flash-seeded-micro] usage: ${err instanceof Error ? err.message : String(err)}`)
    return EX_USAGE
  }
  const started = Date.now()
  const preflight = await Promise.all(a.twins.map(preflightTwin))
  for (const p of preflight)
    console.error(`[flash-seeded-micro] preflight ${p.twin} ${p.origin}: ${p.lines.join(' ')}`)
  let report: Record<string, unknown> = {
    schema: 'kovo.flash-seeded-micro/v1',
    app: a.app,
    preflight,
  }
  let verdict: MicroVerdict
  if (preflight.some(p => !p.ok)) verdict = 'preflight_refused'
  else {
    const [vulnerable, clean] = await Promise.all([
      scanTwin(a, a.twins[0]),
      scanTwin(a, a.twins[1]),
    ])
    verdict = verdictOf(vulnerable, clean)
    report = { ...report, outputDir: a.outputDir, vulnerable, clean }
  }
  report = { ...report, verdict, elapsedSec: Math.round((Date.now() - started) / 100) / 10 }
  if (a.json) process.stdout.write(`${JSON.stringify(report)}\n`)
  console.error(`[flash-seeded-micro] ${a.app}: ${verdict}`)
  return EXIT_OF[verdict]
}

process.exitCode = await main(process.argv.slice(2))
