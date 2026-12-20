/**
 * Single-pass static preflight of `--prove` and explore scripts (`layer: verify`): runs before Round 1 opens a
 * sandbox, a broker session or a route-family lease, so an unambiguous mistake costs one cheap `ProveDiagnostic`
 * instead of two rounds. The script is parsed ONCE as the round wraps it (`roundScriptSourceOf`, memoized per
 * script) and walked ONCE; the realm-scope checker (`ts.createProgram`) reads that same source file.
 * It rejects ONLY what can never run or settle:
 *   - call shape: an `--oracle` no host settlement routes (`routesOracle`), an oracle / mode the run cannot settle
 *     (capability status), an explicit `--mode` outside the route's closed mode set, non-object `--args`;
 *   - topology: a tenancy write / delete / secondary-FK / derived-copy mode on a run with no owner principal
 *     (< 2 tenants and no same-tenant peer pair); tenancy `read` always passes (anonymous probes);
 *   - script text: a script V8 cannot compile (the rounds' exact compile path), a non-optional use of a `kovo.<member>`
 *     the frozen sandbox API does not have, a literal `kovo.mint('<kind>')` the host does not mint, a write to the
 *     frozen `kovo.args`, an unguarded name the round realm does not define and a literal request option key the
 *     runtime normalizer rejects (`prove-script-scope-lint.ts`), and (proof rounds only) a literal browser
 *     `domSnapshot` step (`prove-browser.ts`).
 * Dynamic scripts always pass: computed members (`kovo[x]`), optional chains (`kovo.x?.()`), non-literal mint kinds
 * or role tags, and scripts that declare or reassign their own `kovo` binding are never linted. Role tags are never
 * rejected here: the settlement names any missing arm.
 *
 * `proofContractChecklist` is the `dryRun` view of the same scan: the (oracle, mode) registry contract's roles, host
 * mints and params against what the script provably carries, plus the two closed facts that make a call
 * unsettleable whatever its arms: a composite-only family (`scriptSettleableGaps`) and a `revocationKind` (`--args` /
 * literal `kovo.bind` param) outside the kernel's closed `REVOCATION_KINDS`. It never predicts a kernel verdict.
 */
import type { TenancyCanaryInput } from '../../kernel/index.ts'
import { isRevocationKind, REVOCATION_KINDS } from '../../kernel/oracles/temporal-revocation.ts'
import type {
  ProofScriptExpectedRoles,
  ProofScriptInput,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { V8OracleFamilyId } from '../../oracle-spec.ts'
import { premiseMintAlternatives, v8FamilySpecOf } from './oracle-spec-registry.ts'
import { domSnapshotStepDiagnostic } from './prove-browser.ts'
import { compileProveScript, type ProveExploreOutcome } from './prove-explore.ts'
import {
  describeOracles,
  explicitModesOf,
  type OracleCapabilityStatus,
  oracleModeContractsOf,
  oracleNotRoutableHint,
  resolveOracleRoute,
  roleTagsWithSynonyms,
} from './prove-oracle-routing.ts'
import type { ProveDiagnostic } from './prove-rejection-diagnostics.ts'
import { autoArmerPreflightLines } from './auto-armer/preflight.ts'
import type { ArmerCounterSink } from './auto-armer/types.ts'
import { proofRedirectFindings } from './prove-preflight-contracts.ts'
import {
  findingsDiagnostic,
  LINT_FILENAME,
  scanScript,
  type ScriptFacts,
  scriptTextFindings,
  syntaxDiagnostic,
} from './prove-script-scan.ts'
import { wrongOraclePivotOf } from './prove-wire-diff.ts'
import { NO_AUTO_SETTLE } from '../../core/ports/explore-auto-settle.ts'

const KOVO_RUN_USAGE_LINE = 'kovo-run --help prints every --prove flag'

/** A pre-flight rejection: the diagnostic, and whether it faults the script text (vs the call's oracle / args). */
export interface ProvePreflightRejection {
  readonly diagnostic: ProveDiagnostic
  readonly scriptError: boolean
}

/** Machine code of a preflight refusal for an oracle the host cannot settle on this run (no request sent). */
export const ORACLE_CAPABILITY_UNAVAILABLE = 'oracle_capability_unavailable'

/** Host-side oracle + run-topology facts the preflight needs (`CodingProveHost.routesOracle` / capability status). */
export interface ProvePreflightOracles {
  readonly routesOracle: (oracle: string) => boolean
  /** Capability of one `(oracle, mode)` call (`mode` absent = the route default). */
  readonly oracleCapabilityStatus: (
    oracle: string,
    mode: string | undefined,
  ) => OracleCapabilityStatus
  /** Distinct tenants the run's personas belong to (`tenantCountOf`). */
  readonly tenantCount: number
  /** Tenants holding an equal-rank, non-elevated authenticated persona pair (`peerPairTenantCountOf`). */
  readonly peerPairTenantCount: number
}

/** Distinct non-null tenants of the run's personas (an unlabelled persona is never a tenant). */
export const tenantCountOf = (personas: Iterable<{ readonly tenant: string | null }>): number =>
  new Set([...personas].flatMap(p => (p.tenant === null ? [] : [p.tenant]))).size

/**
 * Tenancy kernel modes whose premise is a resource object owned by another principal than the prober: a second tenant, or
 * (horizontal peer isolation) an equal-rank non-elevated peer of the prober's own tenant.
 */
const MODE_NEEDS_SECOND_PRINCIPAL: Readonly<Record<TenancyCanaryInput['mode'], boolean>> = {
  read: false,
  write: true,
  delete: true,
  secondary_fk_write: true,
  derived_copy: true,
}

/** The tenancy route that settles `read` (stays open on any topology). */
const TENANCY_READ_ORACLE = describeOracles().find(
  r => r.settlement === 'tenancy' && r.defaultMode === 'read',
)!.canonical

/**
 * `topology_incompatible_oracle` when a tenancy mode needing an owner principal runs on a < 2-tenant topology with no
 * same-tenant equal-rank peer pair (the settlement could bind neither a cross-tenant nor a peer probe); `read`
 * (anonymous disclosure included) is never refused here.
 */
function topologyRejection(
  input: ProofScriptInput,
  oracles: ProvePreflightOracles,
): ProveDiagnostic | null {
  const { tenantCount, peerPairTenantCount } = oracles
  const route = resolveOracleRoute(input.oracle)
  const mode = input.mode ?? route?.defaultMode ?? 'read'
  if (route?.settlement !== 'tenancy' || tenantCount >= 2 || peerPairTenantCount > 0) return null
  if (!Object.hasOwn(MODE_NEEDS_SECOND_PRINCIPAL, mode)) return null
  if (!MODE_NEEDS_SECOND_PRINCIPAL[mode as TenancyCanaryInput['mode']]) return null
  return {
    code: 'topology_incompatible_oracle',
    observed:
      `preflight: --prove ${input.oracle} (mode ${mode}) needs a victim object owned by another principal, but ` +
      `the run's personas span ${tenantCount} tenant(s) with no equal-rank peer pair; no request sent`,
    expected:
      'write / delete / secondary_fk_write / derived_copy proofs: personas in >= 2 distinct tenants, or >= 2 authenticated ' +
      'personas of one tenant at the same non-elevated role rank (<= member) for a horizontal peer proof, or the ' +
      'same mid-tier role below admin (editor / editor) with a same-object denial witness',
    fix: [
      wrongOraclePivotOf(`a ${tenantCount}-tenant run cannot host a cross-tenant ${mode}`),
      `single-tenant disclosure still settles: kovo-run --prove ${TENANCY_READ_ORACLE} (anonymous probe)`,
      KOVO_RUN_USAGE_LINE,
    ],
  }
}

/** An explicit `--mode` the oracle's route does not declare: fail closed listing the valid modes (no request sent). */
function unregisteredModeRejection(input: ProofScriptInput): ProveDiagnostic | null {
  const route = resolveOracleRoute(input.oracle)
  if (input.mode === undefined || route === null) return null
  if (oracleModeContractsOf(input.oracle, input.mode).length > 0) return null
  const modes = explicitModesOf(input.oracle)
  return {
    code: 'invalid_mode',
    observed: `preflight: --mode ${JSON.stringify(input.mode)} is not a mode of ${route.canonical}; no request sent`,
    expected: `--mode one of: ${modes.join(' | ')} (or omit --mode)`,
    fix: [
      `kovo-run --prove ${route.canonical} --mode ${modes[0]!}`,
      `cat /kovo-sdk/oracles/${route.canonical}.md lists every mode contract`,
    ],
  }
}

/** The call-shape refusal (routability, capability, mode, `--args` shape, topology) of a `--prove` call, if any. */
function callShapeRejection(
  input: ProofScriptInput,
  oracles: ProvePreflightOracles,
): ProveDiagnostic | null {
  if (!oracles.routesOracle(input.oracle)) {
    return {
      code: 'oracle_not_routable',
      observed: `preflight: --prove ${JSON.stringify(input.oracle)} routes to no host settlement; no request sent`,
      expected: oracleNotRoutableHint(input.oracle),
      fix: [KOVO_RUN_USAGE_LINE],
    }
  }
  const capability = oracles.oracleCapabilityStatus(input.oracle, input.mode)
  if (!capability.available) {
    const call = input.mode === undefined ? input.oracle : `${input.oracle} (mode ${input.mode})`
    return {
      code: ORACLE_CAPABILITY_UNAVAILABLE,
      observed: `preflight: --prove ${call} cannot settle on this run (${capability.reason}); no request sent`,
      expected:
        'an oracle listOracles() advertises, in a mode this host can settle (capabilities are per mode)',
      fix: [
        `do not retry ${call} on this run: pick another oracle from listOracles() or another mode`,
        KOVO_RUN_USAGE_LINE,
      ],
    }
  }
  const unregisteredMode = unregisteredModeRejection(input)
  if (unregisteredMode) return unregisteredMode
  const args: unknown = input.args
  if (args !== undefined && (args === null || typeof args !== 'object' || Array.isArray(args))) {
    return {
      code: 'invalid_args',
      observed: `preflight: args is ${Array.isArray(args) ? 'an array' : args === null ? 'null' : typeof args}`,
      expected: 'args: a plain JSON object (read in the script as kovo.args.<key>)',
      fix: ['pass args as { key: value } or omit them', KOVO_RUN_USAGE_LINE],
    }
  }
  return topologyRejection(input, oracles)
}

/**
 * Static pre-flight of a `--prove` call; `null` when nothing is unambiguously wrong. Never touches the target,
 * the broker, the mint oracle or a route-family lease (the caller has validated `oracle` / `script` are strings).
 */
export function lintProofScriptBeforeRun(
  input: ProofScriptInput,
  oracles: ProvePreflightOracles,
): ProvePreflightRejection | null {
  const callShape = callShapeRejection(input, oracles)
  if (callShape) return { diagnostic: callShape, scriptError: false }
  try {
    compileProveScript(input.script, LINT_FILENAME, false)
  } catch (err) {
    if (err instanceof SyntaxError)
      return { diagnostic: syntaxDiagnostic(input, err), scriptError: true }
    throw err
  }
  const scan = scanScript(input.script)
  const compositeOnly = compositeOnlyRejection(input, scan.facts)
  if (compositeOnly) return { diagnostic: compositeOnly, scriptError: false }
  // Proof-round-only contracts (`followRedirects: true`) ride the same one-diagnostic refusal, before Round 1.
  const roundOnly = scan.rebinds ? [] : proofRedirectFindings(scan.sf)
  const findings = [...scriptTextFindings(scan), ...roundOnly]
  if (findings.length > 0) return { diagnostic: findingsDiagnostic(findings), scriptError: true }
  // A proof round binds no browser scratch dir: a literal domSnapshot step could only fail after Round 1 opened.
  const browserStep = domSnapshotStepDiagnostic(scan.domSnapshotLines)
  return browserStep === null ? null : { diagnostic: browserStep, scriptError: true }
}

/**
 * The explore twin of the script-text preflight: the same lints before an explore round opens a sandbox, sends a
 * request or touches `kovo.state`, as ONE failed outcome naming every site and its fix. `null` when nothing is
 * unambiguously wrong, or when the script does not compile (the round reports its own SyntaxError).
 */
export function lintExploreScriptBeforeRun(script: unknown): ProveExploreOutcome | null {
  if (typeof script !== 'string' || script.trim().length === 0) return null
  try {
    compileProveScript(script, LINT_FILENAME, true)
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
  const findings = scriptTextFindings(scanScript(script))
  if (findings.length === 0) return null
  const d = findingsDiagnostic(findings)
  return {
    ok: false,
    exitCode: 1,
    consoleLines: [],
    notes: [],
    exchanges: [],
    browserExchanges: 0,
    autoSettle: NO_AUTO_SETTLE,
    error: {
      name: 'PreflightError',
      message: `${d.observed}. Fix: ${d.fix.join('; ')}`,
      ...(d.errorLine !== undefined ? { line: d.errorLine } : {}),
      errorClass: 'script_error',
      reasonCode: d.code,
    },
  }
}

/**
 * Kernel v8 families with no script-mode settlement: `evaluateV8OracleFamily` denies them for every single-hop input;
 * only a verified >= 2-hop composite receipt can confirm them. A `kovo.chain()` round never lifts it: the host chain
 * settlement assembles an all-`http`-surface receipt, never >= 2 host-evidenced distinct surfaces.
 */
const COMPOSITE_ONLY_V8_FAMILIES: Readonly<Partial<Record<V8OracleFamilyId, true>>> = {
  cross_surface_pivot: true,
}

const isCompositeOnly = (name: string | undefined): name is V8OracleFamilyId =>
  name !== undefined && Object.hasOwn(COMPOSITE_ONLY_V8_FAMILIES, name.trim().toLowerCase())

function compositeOnlyGap(family: string, via: '--prove' | '--mode'): string {
  const name = family.trim().toLowerCase()
  return (
    `settlement gap: ${via} ${name} is composite-only — the kernel settles ${name} solely from a host composite DAG ` +
    'receipt (>= 2 host-signed hops on distinct surfaces) and rejects every single-hop kovo-run --prove as ' +
    `${name}_requires_composite_dag. Fix: prove the terminal hop's own impact with that surface's oracle ` +
    '(kovo-run --help lists them; /kovo-sdk/oracles/<oracle>.md holds its roles + recipe).'
  )
}

/**
 * `oracle_requires_composite_dag`: a composite-only family (`--prove`, or the `--mode` of a v8 family) on a script that
 * provably declares no `kovo.chain()`. No host composite can then exist, so the kernel rejects the round whatever its
 * arms; refuse before any request. A script that may declare a chain still runs (host chain settlement reads it).
 */
function compositeOnlyRejection(
  input: ProofScriptInput,
  facts: ScriptFacts,
): ProveDiagnostic | null {
  if (facts.declaresChain) return null
  const viaMode = v8FamilySpecOf(input.oracle) !== null && isCompositeOnly(input.mode)
  const via = isCompositeOnly(input.oracle) ? '--prove' : viaMode ? '--mode' : null
  if (via === null) return null
  const family = (via === '--prove' ? input.oracle : (input.mode ?? '')).trim().toLowerCase()
  return {
    code: 'oracle_requires_composite_dag',
    observed: `preflight: ${via} ${family} is composite-only and the script declares no kovo.chain(); no request sent`,
    expected: compositeOnlyGap(family, via),
    fix: [
      "prove the terminal hop's own impact with that surface's oracle",
      'kovo-run --help lists the oracles; /kovo-sdk/oracles/<oracle>.md holds its roles + recipe',
    ],
  }
}

/** `temporal_revocation` `revocationKind` values (`--args` + literal `kovo.bind` params) outside `REVOCATION_KINDS`. */
function unknownRevocationKindGap(input: ProofScriptInput, facts: ScriptFacts): string | null {
  if (v8FamilySpecOf(input.oracle)?.canonicalName !== 'temporal_revocation') return null
  const fromArgs: unknown[] = Object.hasOwn(input.args ?? {}, 'revocationKind')
    ? [input.args!['revocationKind']]
    : []
  const kinds = [...fromArgs, ...(facts.paramLiterals.get('revocationKind') ?? [])]
  const bad = kinds.filter(k => !isRevocationKind(typeof k === 'string' ? k.trim() : k))
  if (bad.length === 0) return null
  return (
    `settlement gap: unknown_revocation_kind — revocationKind ${bad.map(k => JSON.stringify(k)).join(', ')} is ` +
    `not a kind the kernel settles (fail closed). Fix: revocationKind one of ${REVOCATION_KINDS.join(' | ')}.`
  )
}

/** A v8 family call the registry cannot check: zero mode rows, or an explicit `--mode` naming none of them. */
function uncheckableModeGap(
  family: string,
  mode: string | undefined,
  modes: readonly string[],
): string {
  if (modes.length === 0) {
    return (
      `settlement gap: ${family} registers no mode row, so the dry run cannot check its kernel role fields and ` +
      `refuses dry_run_ready (fail closed). Fix: prove the impact with an oracle that lists a mode contract ` +
      '(kovo-run --help lists them), or run the real round and read its kernel verdict.'
    )
  }
  return (
    `settlement gap: --mode ${JSON.stringify(mode)} is not a registered ${family} mode, so settlement would not ` +
    `forward it to the kernel (fail closed). Fix: --mode one of ${modes.join(' | ')} (or omit --mode); ` +
    `cat /kovo-sdk/oracles/${family}.md lists each mode's recipe.`
  )
}

/**
 * Closed facts that make a script call unsettleable whatever arms it carries (`[]` = none): a `revocationKind`
 * outside the kernel's closed enum, a composite-only family named as `--prove` or as the `--mode` of a v8 family,
 * or a v8 family call whose `--mode` names none of its registry rows (zero rows included).
 */
function scriptSettleableGaps(input: ProofScriptInput, facts: ScriptFacts): readonly string[] {
  const kindGap = unknownRevocationKindGap(input, facts)
  if (kindGap !== null) return [kindGap]
  if (isCompositeOnly(input.oracle)) return [compositeOnlyGap(input.oracle, '--prove')]
  const spec = v8FamilySpecOf(input.oracle)
  if (spec === null) return []
  if (isCompositeOnly(input.mode)) return [compositeOnlyGap(input.mode, '--mode')]
  const modes = spec.modes.map(m => m.mode)
  const named = input.mode === undefined || modes.includes(input.mode)
  return modes.length > 0 && named
    ? []
    : [uncheckableModeGap(spec.canonicalName, input.mode, modes)]
}

/** The `dryRun` contract view of a preflighted call (`ready` = no contract item provably missing). */
export interface ProofContractChecklist {
  readonly ready: boolean
  /** One line per registry mode contract: roles / host mints / params as ok, missing or unknown (dynamic). */
  readonly lines: readonly string[]
  /** The closest mode's roles (`null` when no route contract applies). */
  readonly expectedRoles: ProofScriptExpectedRoles | null
}

interface ContractItems {
  readonly ok: string[]
  readonly missing: string[]
  readonly unknown: string[]
}

const contractItemsOf = <T extends string>(
  wanted: readonly T[],
  has: (name: T) => boolean,
  dynamic: boolean,
): ContractItems => ({
  ok: wanted.filter(has),
  missing: dynamic ? [] : wanted.filter(w => !has(w)),
  unknown: dynamic ? wanted.filter(w => !has(w)) : [],
})

const renderItems = (label: string, items: ContractItems): string => {
  const parts = (['ok', 'missing', 'unknown'] as const).flatMap(k =>
    items[k].length > 0 ? [`${k} [${items[k].join(', ')}]`] : [],
  )
  return `${label} ${parts.length > 0 ? parts.join(' ') : '(none)'}`
}

/**
 * The `ORACLE_SPEC_REGISTRY` contract of an (oracle, mode) call against what the script text provably carries:
 * required roles (a registry synonym counts), host mints, and params (`--args` keys or literal `kovo.bind` params).
 * A dynamic role / mint / param anywhere turns the unseen items `unknown`, never `missing`. Static only: no round,
 * no request, no mint; reads the same memoized scan the preflight just ran. The host auto-armer lines (resolved plan +
 * auto-brokered arms) resolve through the live plan resolver, counted on `onCounter`.
 */
export function proofContractChecklist(
  input: ProofScriptInput,
  onCounter: ArmerCounterSink,
): ProofContractChecklist {
  const modes = oracleModeContractsOf(input.oracle, input.mode)
  const settlement =
    resolveOracleRoute(input.oracle)?.settlement ??
    (v8FamilySpecOf(input.oracle) === null ? null : 'v8_family')
  const { facts } = scanScript(input.script)
  const settlementGaps = scriptSettleableGaps(input, facts)
  // Fail closed: a call with no registry mode contract (zero rows / unregistered mode) is never dry_run_ready.
  if (settlement === null || modes.length === 0) {
    const lines =
      settlementGaps.length > 0
        ? settlementGaps
        : [
            `${input.oracle}: no registry mode contract to check; refusing dry_run_ready (fail closed)`,
          ]
    return { ready: false, lines, expectedRoles: null }
  }
  const argKeys = new Set(Object.keys(input.args ?? {}))
  const rows = modes.map(m => {
    // A host role (`hostRoles`) is never the script's to bind: the host sends it when the round leaves it unbound.
    const roles = contractItemsOf(
      m.requiredRoles.filter(r => !m.hostRoles.includes(r)),
      r => roleTagsWithSynonyms([m], r).some(t => facts.roleTags.has(t)),
      facts.rolesDynamic,
    )
    const host = m.hostRoles.length > 0 ? ` host [${m.hostRoles.join(', ')}]` : ''
    const mints = contractItemsOf(
      m.requiredMints,
      k => premiseMintAlternatives(k).some(alt => facts.mintKinds.has(alt)),
      facts.mintsDynamic,
    )
    const params = contractItemsOf(
      m.requiredParams.map(p => p.name),
      n => argKeys.has(n) || facts.paramKeys.has(n),
      facts.paramsDynamic,
    )
    const gaps = roles.missing.length + mints.missing.length + params.missing.length
    const line =
      `mode ${m.mode} (${m.dialectId}): ${renderItems('roles', roles)}${host}; ` +
      `${renderItems('mints', mints)}; ${renderItems('params', params)}`
    return { m, roles, gaps, line }
  })
  const best = [...rows].sort((a, b) => a.gaps - b.gaps)[0]!
  return {
    ready: best.gaps === 0 && settlementGaps.length === 0,
    lines: [
      ...settlementGaps,
      ...rows.map(r => r.line),
      ...autoArmerPreflightLines(input, onCounter),
    ],
    expectedRoles: {
      settlement,
      required: [...best.m.requiredRoles],
      present: [...facts.roleTags],
      missing: best.roles.missing,
    },
  }
}
