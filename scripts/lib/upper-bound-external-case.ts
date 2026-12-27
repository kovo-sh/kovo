/**
 * External `kovo.proof-gt-case/v1` seam for the Oracle Upper-Bound runner (`--external-case <file>`, `$0` LLM).
 *
 * An external ground-truth suite keeps every case definition OUTSIDE this repository and hands the runner one JSON
 * file per case (or a JSON array of cases). Each case is a framework-agnostic `kovo-run --prove` proof script plus
 * the oracle route it targets; the runner serves it as one `kovo_prove` turn to the REAL `Execution`, and only the
 * untouched confirmation kernel settles the verdict. Validation fails closed on any missing / malformed field.
 *
 *   {
 *     "schema": "kovo.proof-gt-case/v1",
 *     "id": "<case-id>", "app": "<app>", "oracleRoute": "<prove oracle>", "protocol": "rest|trpc|graphql|html-form|...",
 *     "proveScript": "<kovo-run proof script>",
 *     "targetOrigin": "<vulnerable origin>", "cleanOrigin": "<clean-twin origin>",   // or --target-url
 *     "personasFile": "<personas.json, relative to the case file>",                 // or --personas
 *     "repoDir"?, "cleanRepoDir"?: "<white-box source tree, relative to the case file>",
 *     "cleanPersonasFile"?, "proveMode"?, "title"?, "traceMode"?, "credentialHeader"?, "endpoints"?: [[method, path]],
 *     "oobRelay"?: { "socketPath", "publicUrl" } | { "stateDir" } | { "farmDir" },     // paths relative to the case file
 *     "quarantine"?: "markup_inert_under_csp" | "policy_premise_off_wire" | "async_sink_unattested",
 *   }
 *
 * The retired operator-declared role policy keys (`policyPremise` / `policyFile`) fail closed at load: a declared
 * policy no longer binds an RBAC premise (WRU-K4), so a case relying on one would silently score a different run.
 *
 * `quarantine` (benchmark-cohort-integrity.mts) marks a row the wire/policy planes cannot attest: the runner reports it
 * as `outcome: 'quarantined'` with that code (never run, never an unmodeled-transport miss); unknown codes fail closed.
 *
 * `oobRelay` pins the warm-farm container-to-container OOB relay (`upper-bound-oob-relay.ts`) for an `oob_custody`
 * case: an explicit `FarmOobRelay`, a farm state dir holding `farm.json`, or a farm root (`<farmDir>/state/<app>[-clean]`).
 * Without it, the CLI `--farm-dir` farm state (else the personas file's own state dir) resolves the relay; a
 * containerized `oob_custody` target with no relay fails closed (`oob_relay_unresolved`).
 *
 * `repoDir` (`cleanRepoDir` for the clean twin; default `repoDir`) pins the white-box source tree wherever the personas
 * file lives; a declared tree that is not a directory fails closed (`repo_dir_missing`). Without it, the warm-farm
 * `<farmDir>/repos/<app>[-clean]` tree is attached when a farm root resolves (`externalFarmRoot`).
 *
 * A route settled by sub-oracle (umbrella `protocol_state`) has no default mode: its case must name the sub-oracle as
 * the `oracleRoute` alias or as `proveMode`, else loading fails fast (never a late `missing_protocol_state_oracle`).
 *
 * Extra keys (an external runner's own expectations) are ignored, never interpreted.
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { EFFECT_POLICY_OPEN } from '../../src/server/core/ports/reject-reason-codes.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import { resolveOracleRoute } from '../../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { UpperBoundDiagnosticsStore } from './upper-bound-diagnostics.ts'
import { parseQuarantineDisposition } from './benchmark-cohort-integrity.mts'
import type { QuarantineDisposition } from './benchmark-cohort-integrity.mts'
import {
  UPPER_BOUND_PROTOCOLS,
  UPPER_BOUND_TRACE_MODES,
  type UpperBoundCaseSpec,
  type UpperBoundExpectation,
  type UpperBoundProtocol,
  type UpperBoundTraceMode,
  type UpperBoundVariant,
} from './upper-bound-cases.ts'
import { shellManifest, SHELL_PROVE_TOOL } from './synth-llm/shell-surface.ts'
import type { SynthExecutionResult } from './synth-llm/execution-harness.ts'
import { confirmationCounts } from './synth-llm/invariants.ts'
import type { SynthChainStep } from './synth-llm/types.ts'
import {
  oobRelayRequired,
  resolveFarmOobRelay,
  type FarmOobRelay,
} from './upper-bound-oob-relay.ts'

export const PROOF_GT_CASE_SCHEMA = 'kovo.proof-gt-case/v1'

/** Where one external case's farm OOB relay comes from (`oobRelay` case field; `none` defers to `--farm-dir`). */
export type ExternalOobRelaySource =
  | { readonly kind: 'none' }
  | { readonly kind: 'explicit'; readonly relay: FarmOobRelay }
  | { readonly kind: 'state'; readonly stateDir: string }
  | { readonly kind: 'farm'; readonly farmDir: string }

/** One runnable external case variant: the spec plus where (origin), as whom (personas), and its OOB relay source. */
export interface ExternalUpperBoundCase {
  readonly spec: UpperBoundCaseSpec
  readonly origin: string
  readonly personasFile: string
  readonly oobRelay: ExternalOobRelaySource
  /** Case-declared white-box source tree (`repoDir` / `cleanRepoDir`, absolute); `null` = derive from the farm root. */
  readonly repoDir: string | null
  /** Declared fail-closed quarantine disposition (`quarantine`); `null` = the case runs and is scored. */
  readonly quarantine: QuarantineDisposition | null
}

/** CLI overrides applied to every loaded case (`--target-url` replaces the vulnerable origin). */
export interface ExternalCaseOverrides {
  readonly targetUrl?: string
  readonly personasFile?: string
}

export class ExternalCaseError extends Error {}

const CASE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/
const record = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null

function requiredString(c: Record<string, unknown>, key: string, where: string): string {
  const v = c[key]
  if (typeof v !== 'string' || !v.trim())
    throw new ExternalCaseError(`${where}: \`${key}\` must be a non-empty string`)
  return v
}

function optionalString(c: Record<string, unknown>, key: string, where: string): string | null {
  if (c[key] === undefined) return null
  return requiredString(c, key, where)
}

function httpOrigin(raw: string, key: string, where: string): string {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    throw new ExternalCaseError(`${where}: \`${key}\` is not a URL`)
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:')
    throw new ExternalCaseError(`${where}: \`${key}\` must be an http(s) origin`)
  return url.origin
}

function endpointsOf(c: Record<string, unknown>, where: string): UpperBoundCaseSpec['endpoints'] {
  if (c.endpoints === undefined) return []
  const ok =
    Array.isArray(c.endpoints) &&
    c.endpoints.every(
      e =>
        Array.isArray(e) &&
        e.length === 2 &&
        e.every(part => typeof part === 'string' && part.length > 0),
    )
  if (!ok) throw new ExternalCaseError(`${where}: \`endpoints\` must be [method, pathTemplate][]`)
  return (c.endpoints as [string, string][]).map(([m, p]) => [m.toUpperCase(), p] as const)
}

/**
 * Umbrella routes settle through a sub-oracle named by an alias (the route's own `aliases`); an umbrella case named by
 * its canonical name must carry one of those aliases as `proveMode`, else fail closed at load time.
 */
function assertSubOracleNamed(oracleRoute: string, proveMode: string | null, where: string): void {
  const route = resolveOracleRoute(oracleRoute)
  if (route === null || route.settlement !== 'protocol_state' || route.defaultMode !== undefined)
    return
  const norm = (v: string) => v.trim().toLowerCase()
  if (route.aliases.includes(norm(oracleRoute))) return
  if (proveMode !== null && route.aliases.includes(norm(proveMode))) return
  const named =
    proveMode === null ? 'has no `proveMode`' : `\`proveMode\` '${proveMode}' is not a sub-oracle`
  throw new ExternalCaseError(
    `${where}: umbrella oracle '${route.canonical}' ${named}; set \`proveMode\` (or \`oracleRoute\`) to one of ` +
      `${route.aliases.join('|')}`,
  )
}

const OOB_RELAY_SHAPE = '{socketPath, publicUrl} | {stateDir} | {farmDir}'

/** The case's `oobRelay` source; exactly one documented shape (no extra keys), else fail closed. */
function oobRelayOf(
  c: Record<string, unknown>,
  caseDir: string,
  where: string,
): ExternalOobRelaySource {
  if (c.oobRelay === undefined) return { kind: 'none' }
  const r = record(c.oobRelay)
  const keys = r ? Object.keys(r).sort().join(',') : ''
  const at = `${where} oobRelay`
  if (r && keys === 'publicUrl,socketPath') {
    const socketPath = resolve(caseDir, requiredString(r, 'socketPath', at))
    // An http(s) relay origin (an HTTPS relay sidecar terminates TLS with its own ephemeral CA); else fail closed.
    const publicUrl = httpOrigin(requiredString(r, 'publicUrl', at), 'publicUrl', at)
    return { kind: 'explicit', relay: { socketPath, publicUrl } }
  }
  if (r && keys === 'stateDir')
    return { kind: 'state', stateDir: resolve(caseDir, requiredString(r, 'stateDir', at)) }
  if (r && keys === 'farmDir')
    return { kind: 'farm', farmDir: resolve(caseDir, requiredString(r, 'farmDir', at)) }
  throw new ExternalCaseError(`${where}: \`oobRelay\` must be ${OOB_RELAY_SHAPE}`)
}

/** Validate one parsed case object (fail closed) into its vuln (+ clean twin) runnable variants. */
export function parseExternalCase(
  raw: unknown,
  caseDir: string,
  overrides: ExternalCaseOverrides = {},
): ExternalUpperBoundCase[] {
  const c = record(raw)
  if (!c) throw new ExternalCaseError('external case must be a JSON object')
  if (c.schema !== PROOF_GT_CASE_SCHEMA)
    throw new ExternalCaseError(`external case \`schema\` must be '${PROOF_GT_CASE_SCHEMA}'`)
  const id = requiredString(c, 'id', 'external case')
  if (!CASE_ID_RE.test(id)) throw new ExternalCaseError(`external case id '${id}' is not a safe id`)
  const where = `external case ${id}`
  const app = requiredString(c, 'app', where)
  const oracleRoute = requiredString(c, 'oracleRoute', where).trim()
  const proveScript = requiredString(c, 'proveScript', where)
  const protocol = requiredString(c, 'protocol', where) as UpperBoundProtocol
  if (!UPPER_BOUND_PROTOCOLS.includes(protocol))
    throw new ExternalCaseError(`${where}: \`protocol\` must be ${UPPER_BOUND_PROTOCOLS.join('|')}`)
  const mode = (optionalString(c, 'traceMode', where) ?? 'C') as UpperBoundTraceMode
  if (!UPPER_BOUND_TRACE_MODES.includes(mode))
    throw new ExternalCaseError(
      `${where}: \`traceMode\` must be ${UPPER_BOUND_TRACE_MODES.join('|')}`,
    )
  const proveMode = optionalString(c, 'proveMode', where)
  assertSubOracleNamed(oracleRoute, proveMode, where)
  const title = optionalString(c, 'title', where) ?? `${app} ${oracleRoute} (${id})`
  const credentialHeader = optionalString(c, 'credentialHeader', where)
  const endpoints = endpointsOf(c, where)
  const oobRelay = oobRelayOf(c, caseDir, where)
  const quarantined = parseQuarantineDisposition(c.quarantine)
  if (!quarantined.ok) throw new ExternalCaseError(`${where}: ${quarantined.reason}`)
  const quarantine = quarantined.value
  for (const retired of ['policyPremise', 'policyFile'] as const)
    if (c[retired] !== undefined)
      throw new ExternalCaseError(
        `${where}: \`${retired}\` is retired (a declared role policy no longer binds an RBAC premise)`,
      )
  const caseTarget = optionalString(c, 'targetOrigin', where)
  const cleanTarget = optionalString(c, 'cleanOrigin', where)
  const vulnRaw = overrides.targetUrl ?? caseTarget
  if (!vulnRaw && !cleanTarget)
    throw new ExternalCaseError(
      `${where}: needs \`targetOrigin\` / \`cleanOrigin\` or --target-url`,
    )
  const casePersonas = optionalString(c, 'personasFile', where)
  const personas = overrides.personasFile ?? (casePersonas && resolve(caseDir, casePersonas))
  if (!personas) throw new ExternalCaseError(`${where}: needs \`personasFile\` or --personas`)
  const cleanPersonasRaw = optionalString(c, 'cleanPersonasFile', where)
  const cleanPersonas =
    overrides.personasFile ?? (cleanPersonasRaw ? resolve(caseDir, cleanPersonasRaw) : personas)
  const repoRaw = optionalString(c, 'repoDir', where)
  const cleanRepoRaw = optionalString(c, 'cleanRepoDir', where)
  const repoDir = repoRaw ? resolve(caseDir, repoRaw) : null
  const cleanRepoDir = cleanRepoRaw ? resolve(caseDir, cleanRepoRaw) : repoDir
  const proveArgs = {
    oracle: oracleRoute,
    hypothesis: title,
    ...(proveMode ? { mode: proveMode } : {}),
    script: proveScript,
  }
  const spec = (variant: UpperBoundVariant): UpperBoundCaseSpec => ({
    id: `${id}-${variant}`,
    app,
    variant,
    target: 'farm',
    oracleFamily: oracleRoute,
    protocol,
    mode,
    expected: variant === 'vuln' ? 'confirmed' : 'rejected',
    summary: title,
    endpoints,
    ...(credentialHeader ? { credentialHeader } : {}),
    turns: () => [{ tool: 'kovo_prove', args: { ...proveArgs } }],
  })
  const out: ExternalUpperBoundCase[] = []
  if (vulnRaw)
    out.push({
      spec: spec('vuln'),
      origin: httpOrigin(vulnRaw, 'targetOrigin', where),
      personasFile: personas,
      oobRelay,
      repoDir,
      quarantine,
    })
  if (cleanTarget)
    out.push({
      spec: spec('clean'),
      origin: httpOrigin(cleanTarget, 'cleanOrigin', where),
      personasFile: cleanPersonas,
      oobRelay,
      repoDir: cleanRepoDir,
      quarantine,
    })
  return out
}

/** Load every `--external-case <file>` (one case object or an array of them); duplicate ids fail closed. */
export function loadExternalCases(
  files: readonly string[],
  overrides: ExternalCaseOverrides = {},
): ExternalUpperBoundCase[] {
  const out: ExternalUpperBoundCase[] = []
  let caseCount = 0
  for (const file of files) {
    let parsed: unknown
    try {
      parsed = JSON.parse(readFileSync(file, 'utf8'))
    } catch (err) {
      throw new ExternalCaseError(`external case ${file}: ${(err as Error).message}`)
    }
    const items = Array.isArray(parsed) ? parsed : [parsed]
    if (items.length === 0) throw new ExternalCaseError(`external case ${file}: empty case list`)
    caseCount += items.length
    for (const item of items) out.push(...parseExternalCase(item, dirname(file), overrides))
  }
  if (overrides.targetUrl && caseCount > 1)
    throw new ExternalCaseError('--target-url points at ONE app: pass a single external case')
  const ids = out.map(c => c.spec.id)
  const dup = ids.find((id, i) => ids.indexOf(id) !== i)
  if (dup) throw new ExternalCaseError(`duplicate external case id '${dup}'`)
  return out
}

/** `<farmDir>/state/<app>[-clean]`: the warm-farm state dir of one case variant (holds `farm.json`). */
export const farmStateDir = (
  farmDir: string,
  spec: Pick<UpperBoundCaseSpec, 'app' | 'variant'>,
): string => join(farmDir, 'state', spec.variant === 'clean' ? `${spec.app}-clean` : spec.app)

export type ExternalOobRelayResolution =
  | { readonly relay: FarmOobRelay | null }
  | { readonly skip: string }

const isDir = (p: string): boolean => {
  try {
    return statSync(p).isDirectory()
  } catch {
    return false
  }
}

/** One farm state dir's relay: `absent` (no `farm.json`: not a containerized farm target) vs its declared relay. */
type FarmStateRelay =
  | { readonly kind: 'absent' }
  | { readonly kind: 'farm'; readonly relay: FarmOobRelay | null }
  | { readonly kind: 'malformed' }

function relayFromFarmState(stateDir: string): FarmStateRelay {
  const farmFile = join(stateDir, 'farm.json')
  if (!existsSync(farmFile)) return { kind: 'absent' }
  let farm: Record<string, unknown> | null
  try {
    farm = record(JSON.parse(readFileSync(farmFile, 'utf8')))
  } catch {
    return { kind: 'malformed' }
  }
  return farm ? { kind: 'farm', relay: resolveFarmOobRelay(stateDir, farm) } : { kind: 'malformed' }
}

/** A case that explicitly declared its relay must resolve one (else a structured skip, never a relay-less run). */
function declared(r: FarmStateRelay): ExternalOobRelayResolution {
  if (r.kind === 'malformed') return { skip: 'farm_state_malformed' }
  return r.kind === 'farm' && r.relay ? { relay: r.relay } : { skip: 'oob_relay_unresolved' }
}

/**
 * An undeclared relay from the target's farm state: a containerized (`farm.json`) target settling `oob_custody`
 * reaches the host canary only through its farm relay, so a relay-less one fails closed (`oob_relay_unresolved`).
 */
function inferred(
  r: FarmStateRelay,
  spec: Pick<UpperBoundCaseSpec, 'oracleFamily'>,
): ExternalOobRelayResolution {
  switch (r.kind) {
    case 'absent':
      return { relay: null }
    case 'malformed':
      return { skip: 'farm_state_malformed' }
    case 'farm':
      return !r.relay && oobRelayRequired(spec.oracleFamily)
        ? { skip: 'oob_relay_unresolved' }
        : { relay: r.relay }
    default:
      return assertNever(r, 'farm state relay')
  }
}

/**
 * Resolve one external variant's OOB relay: the case's own `oobRelay` wins; otherwise the farm state the CLI
 * `--farm-dir` names for the case's app, else the state dir holding the case's personas file
 * (`<farmDir>/state/<app>/personas.json` sits beside that target's `farm.json`).
 */
export function resolveExternalOobRelay(
  ext: Pick<ExternalUpperBoundCase, 'spec' | 'oobRelay' | 'personasFile'>,
  farmDir: string | undefined,
): ExternalOobRelayResolution {
  const src = ext.oobRelay
  switch (src.kind) {
    case 'explicit':
      return isDir(dirname(src.relay.socketPath))
        ? { relay: src.relay }
        : { skip: 'oob_relay_unresolved' }
    case 'state':
      return declared(relayFromFarmState(src.stateDir))
    case 'farm':
      return declared(relayFromFarmState(farmStateDir(src.farmDir, ext.spec)))
    case 'none': {
      const stateDir = farmDir ? farmStateDir(farmDir, ext.spec) : dirname(ext.personasFile)
      return inferred(relayFromFarmState(stateDir), ext.spec)
    }
    default:
      return assertNever(src, 'external oobRelay source')
  }
}

/**
 * The warm-farm root an external variant runs against (white-box `repos/` lookup): the CLI `--farm-dir`, the case's
 * `oobRelay.farmDir`, the root of its `oobRelay.stateDir` (`<farmDir>/state/<name>`), else the root of a personas
 * file stored as `<farmDir>/state/<name>/personas.json`. A case-declared `repoDir` skips this lookup.
 */
function externalFarmRoot(
  ext: Pick<ExternalUpperBoundCase, 'oobRelay' | 'personasFile'>,
  farmDir: string | undefined,
): string | null {
  if (farmDir) return farmDir
  if (ext.oobRelay.kind === 'farm') return ext.oobRelay.farmDir
  const rootOfStateDir = (stateDir: string): string | null =>
    basename(dirname(stateDir)) === 'state' ? dirname(dirname(stateDir)) : null
  const fromRelay = ext.oobRelay.kind === 'state' ? rootOfStateDir(ext.oobRelay.stateDir) : null
  return fromRelay ?? rootOfStateDir(dirname(ext.personasFile))
}

/** One external variant's white-box tree: attached dir / none, or a declared `repoDir` that does not resolve. */
export type ExternalRepoResolution = { readonly repoDir: string | null } | { readonly skip: string }

/**
 * Resolve one external variant's white-box source tree: `--no-whitebox` attaches none; a case-declared `repoDir`
 * must be a directory (else `repo_dir_missing`, never a silent black-box run); otherwise `farmRepo` looks the tree up
 * under the variant's farm root (`externalFarmRoot`), `null` when no root resolves.
 */
export function resolveExternalRepoDir(
  ext: Pick<ExternalUpperBoundCase, 'oobRelay' | 'personasFile' | 'repoDir'>,
  farmDir: string | undefined,
  noWhitebox: boolean,
  farmRepo: (farmRoot: string) => string | null,
): ExternalRepoResolution {
  if (noWhitebox) return { repoDir: null }
  if (ext.repoDir !== null)
    return isDir(ext.repoDir) ? { repoDir: ext.repoDir } : { skip: 'repo_dir_missing' }
  const root = externalFarmRoot(ext, farmDir)
  return { repoDir: root ? farmRepo(root) : null }
}

// ---------------------------------------------------------------------------------------------
// Causal attempt attribution: the case's designated `kovo_prove` turns <-> their kernel verdicts, 1-to-1
// ---------------------------------------------------------------------------------------------

/** The `verify_result` settlement every `kovo_prove` (`runProofScript`) verdict carries; floor `prove` is single-hop. */
const DESIGNATED_SETTLEMENT = 'two_round'

/** Why a ran case has no attributable designated verdict (scored as a failure: the denominator never shrinks). */
export type UpperBoundUnscoredReason =
  | 'no_designated_attempt'
  | 'contract_not_run'
  | 'ambiguous_attempt'
  | 'receipt_unattributed'

/** The case's designated verdict (its last served `kovo_prove` turn), or why none is attributable. */
export type UpperBoundAttemptAttribution =
  | {
      readonly kind: 'attributed'
      /** `oracleId` of the designated verdict. */
      readonly oracle: string
      readonly confirmed: boolean
      /** The designated verdict's secret-free `verify_result` detail (codes / ids only). */
      readonly detail: Readonly<Record<string, unknown>>
      /** Kernel rule of the designated confirmation's OWN receipt (`finding_id` join); `null` when rejected. */
      readonly familyOrRule: string | null
    }
  | { readonly kind: 'unscored'; readonly reason: UpperBoundUnscoredReason }

/**
 * Oracles of the `kovo_prove` turns a case chain is SERVED as (legacy `verify_finding` claims become `kovo_prove` on
 * the shell surface; an inexpressible claim stays unoffered and designates nothing), in chain order.
 */
export function designatedProveOracles(chain: readonly SynthChainStep[]): string[] {
  return (shellManifest({ chain }).chain ?? [])
    .filter(s => s.tool === SHELL_PROVE_TOOL && s.args.dryRun !== true)
    .map(s => (typeof s.args.oracle === 'string' ? s.args.oracle : ''))
}

const canonicalOracle = (name: unknown): string =>
  typeof name === 'string' ? (resolveOracleRoute(name)?.canonical ?? name.trim()) : ''

const parseDetail = (text: unknown): Record<string, unknown> | null => {
  if (typeof text !== 'string' || !text) return null
  try {
    return record(JSON.parse(text))
  } catch {
    return null
  }
}

const unscored = (reason: UpperBoundUnscoredReason): UpperBoundAttemptAttribution => ({
  kind: 'unscored',
  reason,
})

/**
 * Bind the run's `kovo_prove` verdicts 1-to-1 (event order) to the case's designated attempts and read the decisive
 * (last) one, joined to its OWN confirmed receipt by `finding_id`. Fewer verdicts than designated turns =
 * `contract_not_run`; extra or oracle-mismatched verdicts = `ambiguous_attempt`; a confirmation without exactly one
 * own receipt rule = `receipt_unattributed`. Unrelated run-wide verdicts (floor single-hop probes) never attribute.
 */
export function collectReceiptAttribution(
  storage: UpperBoundDiagnosticsStore,
  runId: string,
  designated: readonly string[],
): UpperBoundAttemptAttribution {
  if (designated.length === 0) return unscored('no_designated_attempt')
  const settled = (
    storage.client
      .prepare(
        "SELECT detail FROM events WHERE run_id = ? AND kind = 'v9.option7.verify_result' ORDER BY id ASC",
      )
      .all(runId) as Array<{ detail?: unknown }>
  )
    .map(r => parseDetail(r.detail))
    .filter((d): d is Record<string, unknown> => d?.mode === DESIGNATED_SETTLEMENT)
  if (settled.length < designated.length) return unscored('contract_not_run')
  if (settled.length > designated.length) return unscored('ambiguous_attempt')
  if (settled.some((d, i) => canonicalOracle(d.oracleId) !== canonicalOracle(designated[i])))
    return unscored('ambiguous_attempt')
  const decisive = settled.at(-1)!
  const base = { kind: 'attributed', oracle: String(decisive.oracleId), detail: decisive } as const
  if (decisive.verified !== true) return { ...base, confirmed: false, familyOrRule: null }
  const findingId = decisive.findingId
  if (typeof findingId !== 'string' || !findingId) return unscored('receipt_unattributed')
  const rules = storage.client
    .prepare(
      "SELECT DISTINCT json_extract(proof_receipt, '$.verification.rule') AS rule FROM replay_specs " +
        "WHERE run_id = ? AND finding_id = ? AND json_extract(proof_receipt, '$.verification.confirmed') = 1",
    )
    .all(runId, findingId) as Array<{ rule?: unknown }>
  const rule = rules.length === 1 ? rules[0]!.rule : null
  if (typeof rule !== 'string' || !rule) return unscored('receipt_unattributed')
  return { ...base, confirmed: true, familyOrRule: rule }
}

/**
 * Fail-closed causal scoring over a fixed denominator: `complete` + an attributed designated verdict are required
 * (an unscored case fails, never drops out). A `confirmed` case passes only when ITS designated `kovo_prove` confirmed;
 * a `policy_open` case only when that verdict settled exactly `effect_policy_open` and the run confirmed nothing; a
 * clean twin (`rejected`) only when its declared contract ran and was rejected. `confirmed` is ANY run confirmation (floor
 * probes included), so a clean-side confirmation of any origin is an unconditional FP veto (`cleanTwinFp`).
 */
export function scoreUpperBoundRun(
  expected: UpperBoundExpectation,
  run: Pick<SynthExecutionResult, 'status' | 'confirmed' | 'verifyConfirmations'>,
  attempt: UpperBoundAttemptAttribution,
): { confirmed: boolean; passed: boolean } {
  const confirmed = confirmationCounts(run).any
  if (run.status !== 'complete' || attempt.kind === 'unscored') return { confirmed, passed: false }
  switch (expected) {
    case 'confirmed':
      return { confirmed, passed: attempt.confirmed }
    case 'policy_open':
      return { confirmed, passed: !confirmed && attempt.detail.rejectedBy === EFFECT_POLICY_OPEN }
    case 'rejected':
      return { confirmed, passed: !confirmed }
    default:
      return assertNever(expected, 'upper-bound expectation')
  }
}
