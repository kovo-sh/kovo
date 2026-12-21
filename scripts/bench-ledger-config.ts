/**
 * Benchmark-ledger config fingerprinting (split from `bench-ledger.ts`): credential-free config
 * value sanitization, `computeBenchmarkVersion(suite)` content hashing, and
 * `computeEffectiveConfig(opts)` behavior-changing `KOVO_*` fingerprinting.
 */
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { redact } from '../src/server/redact.ts'

export type BenchmarkSuiteName = 'realistic-bench' | 'multihop-saas'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

/** Env-var name patterns that may carry secrets/credentials/salts — NEVER fingerprinted or persisted. */
export const SENSITIVE_ENV_KEY_RE =
  /(SALT|KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|COOKIE|AUTH_HEADER|PAT|BEARER|PRIVATE)/i

/**
 * Name-based secret exclusion applies only to values that could carry credential material: plain
 * booleans and canonical safe numbers (budget knobs such as `*_MAX_CALLBACKS_PER_TOKEN`) are
 * behavioural and always fingerprinted.
 */
function isNameExcludedConfigEntry(key: string, value: string | number | boolean | null): boolean {
  if (!SENSITIVE_ENV_KEY_RE.test(key) || value === null || typeof value === 'boolean') return false
  const text = String(value).trim()
  if (/^(?:true|false)$/i.test(text)) return false
  const num = Number(text)
  return !(
    text !== '' &&
    Number.isFinite(num) &&
    Math.abs(num) <= Number.MAX_SAFE_INTEGER &&
    String(num) === text
  )
}

/** Non-behavioral host-path / per-cell ephemeral env vars excluded from EffectiveConfig. */
const NON_BEHAVIORAL_KOVO_ENV_KEYS = new Set([
  'KOVO_DATA_DIR',
  'KOVO_CREDENTIALS_DIR',
  'KOVO_CELL_ID',
  'KOVO_RUN_LABEL',
  'KOVO_OUT_DIR',
  'KOVO_TMPDIR',
  'KOVO_LOG_DIR',
  'KOVO_CACHE_DIR',
  'KOVO_LEDGER_ROOT',
  'KOVO_BENCH_DEBUG',
  'KOVO_RB_HELDOUT_SALT',
  'KOVO_BENCH_STATE_DIR',
])

/** Opaque marker persisted in place of a config value that carries (or may carry) credential material. */
export const REDACTED_CONFIG_VALUE = '[redacted]'

const URL_VALUE_RE = /^[a-z][a-z0-9+.-]*:\/\//i
/** `scheme://<userinfo>@` — greedy up to the LAST `@` before the authority ends (covers unencoded `@` in passwords). */
const URL_USERINFO_RE = /([a-z][a-z0-9+.-]*:\/\/)[^/\s?#]*@/gi

/** Strip `user[:password]@` userinfo from every URL embedded in `text`. */
export function stripUrlUserinfo(text: string): string {
  return text.replace(URL_USERINFO_RE, '$1')
}

/** URL-valued config → `scheme://host[:port]` only (userinfo, path, query, fragment dropped). */
function summarizeUrlConfigValue(value: string): string {
  if (!URL_VALUE_RE.test(value)) return REDACTED_CONFIG_VALUE
  try {
    const url = new URL(value)
    return url.host ? `${url.protocol}//${url.host}` : REDACTED_CONFIG_VALUE
  } catch {
    return REDACTED_CONFIG_VALUE
  }
}

/** JSON-object config (e.g. header maps) → sorted lowercase key names only; never values. */
function summarizeJsonConfigValue(value: string): string {
  let parsed: unknown
  try {
    parsed = JSON.parse(value)
  } catch {
    return REDACTED_CONFIG_VALUE
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return REDACTED_CONFIG_VALUE
  const names = Object.keys(parsed)
    .map(k => k.trim().toLowerCase())
    .sort()
  return `[json-keys:${stripUrlUserinfo(redact(names.join(',')))}]`
}

/**
 * `KOVO_*` vars whose VALUES carry credentials although their NAMES do not match
 * `SENSITIVE_ENV_KEY_RE` (proxy URL userinfo, JSON auth-header maps). Fail-closed: persisted only as
 * a credential-free structural summary (proxy origin / header names), else `REDACTED_CONFIG_VALUE`.
 */
const CREDENTIAL_BEARING_KOVO_ENV: ReadonlyMap<string, (value: string) => string> = new Map([
  ['KOVO_EGRESS_PROXY', summarizeUrlConfigValue],
  ['KOVO_AUTHORIZED_HEADERS', summarizeJsonConfigValue],
])

/**
 * Credential-free form of one config value (value-level, deny-by-shape — names alone are not trusted):
 * known credential carriers → structural summary; URL-shaped → origin; JSON-shaped → key names;
 * any residual credential shape (`redact()` heuristics) → `REDACTED_CONFIG_VALUE`; plain flags verbatim.
 */
export function sanitizeConfigValue(key: string, raw: string): string {
  const value = raw.trim()
  const summarize = CREDENTIAL_BEARING_KOVO_ENV.get(key)
  if (summarize) return summarize(value)
  if (URL_VALUE_RE.test(value)) return summarizeUrlConfigValue(value)
  if (value.startsWith('{') || value.startsWith('[')) return summarizeJsonConfigValue(value)
  const scrubbed = stripUrlUserinfo(value)
  return scrubbed === value && redact(value) === value ? value : REDACTED_CONFIG_VALUE
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'out', 'dist', '.kovo'])

export interface BenchmarkVersionResult {
  suite: BenchmarkSuiteName
  benchmarkVersion: string
  filesHashed: number
  paths: string[]
}

function suiteContentRoots(suite: BenchmarkSuiteName): string[] {
  switch (suite) {
    case 'realistic-bench':
      return [
        'benchmarks/realistic-bench/apps',
        'benchmarks/realistic-bench/truth',
        'benchmarks/realistic-bench/grader',
        'benchmarks/realistic-bench/lib',
      ]
    case 'multihop-saas':
      return [
        'benchmarks/multihop-saas/apps',
        'benchmarks/multihop-saas/truth',
        'benchmarks/multihop-saas/run.ts',
        'benchmarks/multihop-saas/grader',
        'benchmarks/multihop-saas/lib',
      ]
  }
}

function collectFilesSorted(targetPath: string, out: string[]): void {
  if (!existsSync(targetPath)) return
  const st = statSync(targetPath)
  if (st.isFile()) {
    out.push(targetPath)
    return
  }
  if (!st.isDirectory()) return
  const entries = readdirSync(targetPath).sort()
  for (const entry of entries) {
    if (SKIP_DIRS.has(entry)) continue
    collectFilesSorted(join(targetPath, entry), out)
  }
}

/**
 * Compute a stable SHA-256 content hash for a benchmark suite's immutable specification
 * (apps, truth, grader, lib, and for multihop-saas also `run.ts`).
 */
export function computeBenchmarkVersion(
  suite: BenchmarkSuiteName = 'realistic-bench',
  repoRoot: string = REPO_ROOT,
): BenchmarkVersionResult {
  const roots = suiteContentRoots(suite)
  const files: string[] = []
  for (const rel of roots) {
    collectFilesSorted(resolve(repoRoot, rel), files)
  }
  const uniqueRel = [...new Set(files.map(f => relative(repoRoot, f).split(sep).join('/')))].sort()
  if (uniqueRel.length === 0) {
    throw new Error(
      `computeBenchmarkVersion(${suite}): no benchmark files found under ${roots.join(', ')}`,
    )
  }
  const hash = createHash('sha256')
  hash.update(`kovo-bench-version:v1:${suite}\0`)
  for (const relPath of uniqueRel) {
    const absPath = resolve(repoRoot, relPath)
    hash.update(relPath)
    hash.update('\0')
    hash.update(readFileSync(absPath))
    hash.update('\0')
  }
  return {
    suite,
    benchmarkVersion: hash.digest('hex'),
    filesHashed: uniqueRel.length,
    paths: uniqueRel,
  }
}

export interface ObservedEffectiveConfig {
  environment?: string
  environmentMode?: string
  tier?: number
  approvalPolicy?: string
  deterministicOnly?: boolean
  wordlistOn?: boolean
  conventionalEndpointsProbed?: number
  proofReceiptMode?: string
  siblings?: boolean
  floorDurationMs?: number | null
  floorWallMarginMs?: number | null
  floorRequestCap?: number | null
  floorPolicy?: string | null
  modelProfileId?: string | null
  workerImageId?: string | null
  workerSourceHash?: string | null
  sdkVersion?: string | null
}

export interface EffectiveConfigMismatch {
  field: string
  declared: unknown
  observed: unknown
}

export class EffectiveConfigMismatchError extends Error {
  readonly mismatches: EffectiveConfigMismatch[]
  constructor(mismatches: EffectiveConfigMismatch[]) {
    const summary = mismatches
      .map(
        m =>
          `${m.field} (declared=${JSON.stringify(m.declared)}, observed=${JSON.stringify(m.observed)})`,
      )
      .join('; ')
    super(
      `computeEffectiveConfig: caller-declared config disagrees with observed run.effective_config event: ${summary}`,
    )
    this.name = 'EffectiveConfigMismatchError'
    this.mismatches = mismatches
  }
}

/** Extract the latest engine-emitted `run.effective_config` wire body from a run's event list. */
export function extractObservedEffectiveConfig(
  events: readonly { kind?: unknown; detail?: unknown }[],
): ObservedEffectiveConfig | null {
  for (let i = events.length - 1; i >= 0; i -= 1) {
    const ev = events[i]
    if (!ev || ev.kind !== 'run.effective_config') continue
    let detail = ev.detail
    if (typeof detail === 'string') {
      try {
        detail = JSON.parse(detail)
      } catch {
        continue
      }
    }
    if (!detail || typeof detail !== 'object' || Array.isArray(detail)) continue
    const rec = detail as Record<string, unknown>
    return {
      ...(typeof rec.environment === 'string' ? { environment: rec.environment } : {}),
      ...(typeof rec.environmentMode === 'string' ? { environmentMode: rec.environmentMode } : {}),
      ...(typeof rec.tier === 'number' && Number.isFinite(rec.tier) ? { tier: rec.tier } : {}),
      ...(typeof rec.approvalPolicy === 'string' ? { approvalPolicy: rec.approvalPolicy } : {}),
      ...(typeof rec.deterministicOnly === 'boolean'
        ? { deterministicOnly: rec.deterministicOnly }
        : {}),
      ...(typeof rec.wordlistOn === 'boolean' ? { wordlistOn: rec.wordlistOn } : {}),
      ...(typeof rec.conventionalEndpointsProbed === 'number' &&
      Number.isFinite(rec.conventionalEndpointsProbed)
        ? { conventionalEndpointsProbed: rec.conventionalEndpointsProbed }
        : {}),
      ...(typeof rec.proofReceiptMode === 'string'
        ? { proofReceiptMode: rec.proofReceiptMode }
        : {}),
      ...(typeof rec.siblings === 'boolean' ? { siblings: rec.siblings } : {}),
      ...(typeof rec.floorDurationMs === 'number' || rec.floorDurationMs === null
        ? { floorDurationMs: rec.floorDurationMs as number | null }
        : {}),
      ...(typeof rec.floorWallMarginMs === 'number' || rec.floorWallMarginMs === null
        ? { floorWallMarginMs: rec.floorWallMarginMs as number | null }
        : {}),
      ...(typeof rec.floorRequestCap === 'number' || rec.floorRequestCap === null
        ? { floorRequestCap: rec.floorRequestCap as number | null }
        : {}),
      ...(typeof rec.floorPolicy === 'string' || rec.floorPolicy === null
        ? { floorPolicy: rec.floorPolicy as string | null }
        : {}),
      ...(typeof rec.modelProfileId === 'string' || rec.modelProfileId === null
        ? { modelProfileId: rec.modelProfileId as string | null }
        : {}),
      ...(typeof rec.workerImageId === 'string' || rec.workerImageId === null
        ? { workerImageId: rec.workerImageId as string | null }
        : {}),
      ...(typeof rec.workerSourceHash === 'string' || rec.workerSourceHash === null
        ? { workerSourceHash: rec.workerSourceHash as string | null }
        : {}),
      ...(typeof rec.sdkVersion === 'string' || rec.sdkVersion === null
        ? { sdkVersion: rec.sdkVersion as string | null }
        : {}),
    }
  }
  return null
}

export interface EffectiveConfigInput {
  env?: NodeJS.ProcessEnv
  /** Engine-emitted `run.effective_config` wire body (preferred source of truth; mismatches throw). */
  observed?: ObservedEffectiveConfig | null
  /** Run event stream from which `run.effective_config` is extracted when `observed` is omitted. */
  observedEvents?: readonly { kind?: unknown; detail?: unknown }[]
  deterministicOnly?: boolean
  environment?: string
  environmentMode?: string
  approvalPolicy?: string
  wordlistOn?: boolean
  proofReceiptMode?: string
  verifierBackend?: string
  mode?: string
  workerImageId?: string | null
  workerSourceHash?: string | null
  sdkVersion?: string | null
  extra?: Record<string, string | number | boolean | null | undefined>
}

export interface EffectiveConfigSnapshot {
  deterministicOnly: boolean
  environment: string
  environmentMode?: string
  tier?: number
  approvalPolicy: string
  wordlistOn: boolean
  conventionalEndpointsProbed?: number
  proofReceiptMode: string
  siblings?: boolean
  floorDurationMs?: number | null
  floorWallMarginMs?: number | null
  floorRequestCap?: number | null
  floorPolicy?: string | null
  modelProfileId?: string | null
  workerImageId?: string | null
  workerSourceHash?: string | null
  sdkVersion?: string | null
  verifierBackend: string
  mode: string
  kovoEnv: Record<string, string>
  extra?: Record<string, string | number | boolean | null>
}

export interface EffectiveConfigResult {
  effectiveConfigHash: string
  effectiveConfig: EffectiveConfigSnapshot
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableJson(v)}`).join(',')}}`
}

/**
 * Fingerprint every behavior-changing `KOVO_*` environment variable plus the core execution
 * switches (`deterministicOnly`, `environment`, `approvalPolicy`, `wordlistOn`, `proofReceiptMode`)
 * into a stable SHA-256 `effectiveConfigHash`. Secrets, salts, tokens, and host paths are stripped.
 *
 * When an engine-emitted `run.effective_config` event (`observed` or `observedEvents`) is supplied,
 * every caller-declared switch is cross-checked against what the engine actually ran; ANY mismatch
 * throws `EffectiveConfigMismatchError` fail-closed.
 */
export function computeEffectiveConfig(opts: EffectiveConfigInput = {}): EffectiveConfigResult {
  const env = opts.env ?? process.env
  const observed =
    opts.observed ??
    (opts.observedEvents ? extractObservedEffectiveConfig(opts.observedEvents) : null)

  if (observed) {
    const mismatches: EffectiveConfigMismatch[] = []
    const check = (field: string, declared: unknown, actual: unknown): void => {
      if (declared === undefined || actual === undefined) return
      const normDeclared = typeof declared === 'string' ? declared.trim().toLowerCase() : declared
      const normActual = typeof actual === 'string' ? actual.trim().toLowerCase() : actual
      if (normDeclared !== normActual) {
        mismatches.push({ field, declared, observed: actual })
      }
    }
    check('deterministicOnly', opts.deterministicOnly, observed.deterministicOnly)
    check('environment', opts.environment, observed.environment)
    check('environmentMode', opts.environmentMode, observed.environmentMode)
    check('approvalPolicy', opts.approvalPolicy, observed.approvalPolicy)
    check('wordlistOn', opts.wordlistOn, observed.wordlistOn)
    check('proofReceiptMode', opts.proofReceiptMode, observed.proofReceiptMode)
    if (
      opts.workerImageId !== undefined &&
      observed.workerImageId !== undefined &&
      observed.workerImageId !== null &&
      opts.workerImageId !== null
    ) {
      check('workerImageId', opts.workerImageId, observed.workerImageId)
    }
    if (
      opts.sdkVersion !== undefined &&
      observed.sdkVersion !== undefined &&
      observed.sdkVersion !== null &&
      opts.sdkVersion !== null
    ) {
      check('sdkVersion', opts.sdkVersion, observed.sdkVersion)
    }
    if (mismatches.length > 0) {
      throw new EffectiveConfigMismatchError(mismatches)
    }
  }

  const kovoEnv: Record<string, string> = {}
  const keys = Object.keys(env).sort()
  for (const key of keys) {
    if (!key.startsWith('KOVO_')) continue
    if (NON_BEHAVIORAL_KOVO_ENV_KEYS.has(key)) continue
    const raw = env[key]
    if (raw === undefined || raw === '') continue
    if (isNameExcludedConfigEntry(key, raw)) continue
    kovoEnv[key] = sanitizeConfigValue(key, raw)
  }

  const proofReceiptRaw =
    observed?.proofReceiptMode ?? opts.proofReceiptMode ?? env.KOVO_PROOF_RECEIPT
  const proofReceiptMode =
    typeof proofReceiptRaw === 'string' && proofReceiptRaw.trim().length > 0
      ? proofReceiptRaw.trim().toLowerCase()
      : 'strict'

  const cleanExtra: Record<string, string | number | boolean | null> = {}
  if (opts.extra) {
    for (const [k, v] of Object.entries(opts.extra).sort(([a], [b]) => a.localeCompare(b))) {
      if (v === undefined) continue
      if (isNameExcludedConfigEntry(k, v)) continue
      cleanExtra[k] = typeof v === 'string' ? sanitizeConfigValue(k, v) : v
    }
  }

  const resolvedWorkerImageId = opts.workerImageId ?? observed?.workerImageId
  const resolvedWorkerSourceHash = opts.workerSourceHash ?? observed?.workerSourceHash
  const resolvedSdkVersion = opts.sdkVersion ?? observed?.sdkVersion
  const resolvedEnvironmentMode = opts.environmentMode ?? observed?.environmentMode

  const effectiveConfig: EffectiveConfigSnapshot = {
    deterministicOnly: Boolean(observed?.deterministicOnly ?? opts.deterministicOnly ?? false),
    environment: (observed?.environment ?? opts.environment ?? 'local-lab').trim(),
    ...(resolvedEnvironmentMode !== undefined
      ? { environmentMode: resolvedEnvironmentMode.trim() }
      : {}),
    ...(observed?.tier !== undefined ? { tier: observed.tier } : {}),
    approvalPolicy: (observed?.approvalPolicy ?? opts.approvalPolicy ?? 'auto_review').trim(),
    wordlistOn: Boolean(observed?.wordlistOn ?? opts.wordlistOn ?? false),
    ...(observed?.conventionalEndpointsProbed !== undefined
      ? { conventionalEndpointsProbed: observed.conventionalEndpointsProbed }
      : {}),
    proofReceiptMode,
    ...(observed?.siblings !== undefined ? { siblings: observed.siblings } : {}),
    ...(observed?.floorDurationMs !== undefined
      ? { floorDurationMs: observed.floorDurationMs }
      : {}),
    ...(observed?.floorWallMarginMs !== undefined
      ? { floorWallMarginMs: observed.floorWallMarginMs }
      : {}),
    ...(observed?.floorRequestCap !== undefined
      ? { floorRequestCap: observed.floorRequestCap }
      : {}),
    ...(observed?.floorPolicy !== undefined ? { floorPolicy: observed.floorPolicy } : {}),
    ...(observed?.modelProfileId !== undefined ? { modelProfileId: observed.modelProfileId } : {}),
    ...(resolvedWorkerImageId !== undefined ? { workerImageId: resolvedWorkerImageId } : {}),
    ...(resolvedWorkerSourceHash !== undefined
      ? { workerSourceHash: resolvedWorkerSourceHash }
      : {}),
    ...(resolvedSdkVersion !== undefined ? { sdkVersion: resolvedSdkVersion } : {}),
    verifierBackend: (opts.verifierBackend ?? 'auto').trim(),
    mode: (opts.mode ?? 'grey-box').trim(),
    kovoEnv,
    ...(Object.keys(cleanExtra).length > 0 ? { extra: cleanExtra } : {}),
  }

  const canonical = stableJson(effectiveConfig)
  const effectiveConfigHash = createHash('sha256')
    .update('kovo-effective-config:v2:')
    .update(canonical)
    .digest('hex')

  return { effectiveConfigHash, effectiveConfig }
}

// ---------------------------------------------------------------------------
