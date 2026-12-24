/**
 * Structured rejection diagnostics for `CodingProveHost` proof scripts (`layer: verify`): pure formatters over the
 * host-recorded exchanges of a rejected `--prove` run, so the author can fix the script in one turn:
 *   - `trace`: one line per exchange of ANY status (`prove-rejection-trace.ts`);
 *   - `roundDiff`: Round 2 diverged from a settled Round 1 -> the first step whose status changed;
 *   - `expectedRoles` / `contract:`: the `ORACLE_SPEC_REGISTRY` mode contract (roles + synonyms, mints, params,
 *     anonymous control, arm chronology) checked against the rejecting round;
 *   - `literalIdLint` (advisory): literal id-like path segments no earlier response returned;
 *   - `console` (both rounds, mint-scrubbed by the console buffer), `errorLine`, the `timeline` of the rejecting round
 *     and its script position (`unsatDiagnostic.span`, the verdict's code frame);
 *   - `rejectionFacts`: the typed witness / contract gaps / wire facts the verdict's `kernel:` / `why:` / `fix:` lines
 *     render (`kovo-run-prove-text.ts`); `candidateRejects`: the same facts of every non-first universal candidate;
 *   - host fact lines appended to `hint`: the bounded secret-free `wire:` diff, `detail:` lines and the round's host
 *     notes (`<label>: <detail>`, the explore notes format).
 * Every hint line is clipped to the console line budget (`PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes`, clips counted).
 */
import type {
  ProofDecisiveProbe,
  ProofScriptExpectedRoles,
  ProofScriptInput,
  ProofScriptLiteralIdLint,
  ProofScriptOutcome,
  ProofScriptRoundDiff,
  ProveCandidateRejectWire,
  RuntimeResponseBinaryCustody,
  RuntimeResponseHeaderCustody,
  RuntimeWireRequestAttestation,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { JarLineage } from '../../core/ports/kernel-host-ports.ts'
import {
  ORACLE_SPEC_REGISTRY,
  premiseMintAlternatives,
  type OracleModeSpec,
  type RouteOracleSpec,
} from './oracle-spec-registry.ts'
import { oracleModeContractsOf, resolveOracleRoute } from './prove-oracle-routing.ts'
import {
  roundProbeOf,
  type ProveMintKind as HostMintKind,
  type RoundExecutionResult,
  type RoundLedgerMintKind,
} from './prove-round-state.ts'
import { roundProbeAnchorOf } from './prove-round-probe.ts'
import type { ProveScriptNote } from './prove-sandbox-api.ts'
import {
  proveWireDiffOf,
  renderProveWireDiff,
  scriptPathOf,
  visibilityLeafOf,
  wireRouteOf,
} from './prove-wire-diff.ts'
import { rejectionFactsOf } from './prove-rejection-facts.ts'
import { dispatchIdentityOf, pathSegmentsOf, protocolOpOf } from './prove-request-targets.ts'
import type { ProveEvidenceBinding } from './prove-host-ports.ts'
import {
  prefixKeyOf,
  runWidePathsOf,
  sharedNumericPrefixesOf,
} from './prove-tenancy-reject-facts.ts'
import { diagTextSanitizerOf, rejectionSpanOf } from './unsat-diagnostic-ir.ts'
import {
  navigationsTaggedOf,
  presentRoleTagsOf,
  roleSlotMissing,
  type RoleSlotEvidence,
} from './prove-rejection-browser-checklist.ts'
import {
  clipperOf,
  everyCode,
  isDigitCode,
  isHexCode,
  isUrlTokenCode,
  someCode,
  traceOf,
} from './prove-rejection-trace.ts'

/** Per-exchange trace lines (sibling module; re-exported for existing importers). */
export { traceOf } from './prove-rejection-trace.ts'

/** One host-recorded round exchange (raw script-authored request + resolved wire request + response). */
export interface RecordedProveExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly pathAndQuery: string
  readonly query: Readonly<Record<string, string>>
  readonly rawRequestUrl: string
  readonly rawRequestHeaders: Readonly<Record<string, string>>
  readonly rawRequestBody: string | undefined
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | undefined
  readonly requestJson: unknown
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string
  readonly responseJson: unknown
  /** The send port's broker-captured raw response bytes (never script-supplied); absent = none captured. */
  readonly binaryCustody?: RuntimeResponseBinaryCustody
  /** The send port's redacted response trailer fields (`res.trailers`); absent = none arrived. */
  readonly responseTrailers?: Readonly<Record<string, string>>
  /** The send port's reader-attested header custody; absent = unattested (a `Location` read fails closed). */
  readonly headerCustody?: RuntimeResponseHeaderCustody
  /** The send port's broker-attested wire request (host-added header names, CSRF binding); absent = unattested. */
  readonly wireRequest?: RuntimeWireRequestAttestation
  /** The send port's broker-observed egress socket address; absent = unattested (an egress-keyed kernel fails closed). */
  readonly egressIp?: string
  /** The broker's tag of a hop sent under a superseded persona credential generation; absent = no tag (veto only). */
  readonly evidenceInvalid?: 'stale_generation'
  /** DJ-RCP S3: the hop's sealed session-jar lineage, recorded only beside a broker-attested fingerprint. */
  readonly jarLineage?: JarLineage
  readonly actorPersona: string
  readonly actorTenant: string | null
  readonly actorRole: string | null
  readonly credentialFingerprint: string | null
  readonly roleTag?: string
  readonly usedHandles: readonly string[]
}

/** One rejected proof round: structured codes and the round's host-recorded exchanges (never bodies). */
export interface CodingProveRejection {
  readonly oracle: string
  readonly mode: string | null
  readonly round: 1 | 2
  readonly reasonCode: string
  readonly failedStage: string | null
  readonly probe: Pick<RecordedProveExchange, 'exchangeId' | 'origin' | 'method' | 'path'> | null
  readonly exchangeIds: readonly string[]
}

/** A round's (non-confirmed) settlement result as the diagnostics see it (typed facts / citations, never re-parsed). */
export type RejectedRoundResult = Omit<RoundExecutionResult, 'confirmed' | 'receipt'>

/**
 * The oracle a rejection rests on: an unconfirmed universal set's first (attributed) candidate (the verdict's reason,
 * stage and facts are that candidate's own), else the oracle the proof was called with.
 */
export const rejectingOracleOf = (called: string, r: RejectedRoundResult): string =>
  r.witness?.kind === 'unconfirmed' ? (r.witness.rejects[0]?.oracle ?? called) : called

export const probeExchangeOf = (exchanges: readonly RecordedProveExchange[]) =>
  roundProbeOf(exchanges)

/** The round's decisive probe as the rejected outcome carries it: its wire operation and how the host anchored it. */
function decisiveProbeOf(exchanges: readonly RecordedProveExchange[]): ProofDecisiveProbe | null {
  const probe = probeExchangeOf(exchanges)
  if (probe === undefined) return null
  const { method, dispatch } = dispatchIdentityOf(probe)
  return {
    probeMethod: method,
    dispatch,
    wireRoute: wireRouteOf(probe),
    probeAnchor: roundProbeAnchorOf(exchanges).kind,
    persona: probe.actorPersona,
    protocolOp: protocolOpOf(probe),
  }
}

/** Structured rejection of one round: the `roundProbeOf` host exchange names the rejected operation. */
export function roundRejection(
  input: ProofScriptInput,
  round: 1 | 2,
  r: RejectedRoundResult,
  exchanges: readonly RecordedProveExchange[],
): CodingProveRejection {
  const probe = probeExchangeOf(exchanges)
  return {
    oracle: rejectingOracleOf(input.oracle, r),
    mode: input.mode ?? null,
    round,
    reasonCode: r.reasonCode,
    failedStage: r.failedStage ?? null,
    probe: probe
      ? {
          exchangeId: probe.exchangeId,
          origin: probe.origin,
          method: probe.method,
          path: probe.pathAndQuery,
        }
      : null,
    exchangeIds: exchanges.map(e => e.exchangeId),
  }
}

/** First step whose status (or presence) differs between a settled Round 1 and a rejected Round 2. */
export function roundDiffOf(
  r1: readonly RecordedProveExchange[],
  r2: readonly RecordedProveExchange[],
): ProofScriptRoundDiff | undefined {
  for (let i = 0; i < Math.max(r1.length, r2.length); i += 1) {
    const [a, b] = [r1[i], r2[i]]
    if (a && b && a.status === b.status) continue
    const at = b ?? a!
    return {
      step: i + 1,
      persona: at.actorPersona,
      method: at.method,
      path: scriptPathOf(at),
      r1Status: a?.status ?? null,
      r2Status: b?.status ?? null,
    }
  }
  return undefined
}

/** The registry contract a rejected round is checked against (route spec + resolved script mode). */
type ResolvedContract =
  | { readonly kind: 'mode'; readonly spec: RouteOracleSpec; readonly mode: OracleModeSpec }
  | { readonly kind: 'mode_unresolved'; readonly spec: RouteOracleSpec }
  | { readonly kind: 'v8_family'; readonly name: string }
  | { readonly kind: 'unregistered'; readonly name: string }

/**
 * Resolve the `ORACLE_SPEC_REGISTRY` contract of `oracle` + `mode` through the preflight's own resolver
 * (`oracleModeContractsOf`), so the rejection checklist reads exactly the mode row the preflight and the
 * settlement read (sibling-settlement modes included); several candidate rows = `mode_unresolved`.
 */
function resolveContract(oracle: string, mode: string | undefined): ResolvedContract {
  const spec = resolveOracleRoute(oracle)?.spec
  if (!spec) {
    const named = oracle.trim().toLowerCase()
    const v8 = ORACLE_SPEC_REGISTRY.some(s => s.kind === 'v8_family' && s.canonicalName === named)
    return { kind: v8 ? 'v8_family' : 'unregistered', name: oracle }
  }
  const [picked, ...rest] = oracleModeContractsOf(oracle, mode)
  return picked && rest.length === 0
    ? { kind: 'mode', spec, mode: picked }
    : { kind: 'mode_unresolved', spec }
}

/** A role and the registry synonyms the settlement also reads (canonical first). */
const roleAltsOf = (mode: OracleModeSpec, role: string): readonly string[] => [
  role,
  ...(mode.roleAliases[role] ?? []),
]

/** One registry role slot: matched when any exchange or attested navigation carries the role (or a synonym). */
type RoleCheck = RoleSlotEvidence

/** The first chronology inversion: a step of an earlier arm group recorded after a step of a later group. */
interface ChronologyInversion {
  readonly early: string
  readonly earlyStep: number
  readonly late: string
  readonly lateStep: number
}

/**
 * `contractChecklist`: the rejecting round checked against the resolved registry mode — required roles (with
 * synonyms) matched / missing, required host mints minted / missing (+ steps that sent any host handle), required
 * params (`--args` or an in-script `kovo.bind({ params })`), the anonymous-control premise, and the first arm-chronology inversion. Advisory facts only.
 */
interface ContractChecklist {
  readonly contract: ResolvedContract
  readonly roles: readonly RoleCheck[]
  /** `kind`: the alternative actually minted (else the canonical premise); `alts`: every satisfying kind. */
  readonly mints: readonly {
    readonly kind: string
    readonly alts: readonly string[]
    readonly minted: boolean
  }[]
  readonly handleSteps: readonly number[]
  readonly params: readonly { readonly name: string; readonly supplied: boolean }[]
  /** `null` when the mode needs no anonymous control; else whether an unauthenticated step was recorded. */
  readonly anonControlRecorded: boolean | null
  readonly chronology: ChronologyInversion | null
}

function chronologyInversionOf(
  mode: OracleModeSpec,
  exchanges: readonly RecordedProveExchange[],
): ChronologyInversion | null {
  const stepsOf = (role: string): number[] =>
    exchanges.flatMap((e, i) =>
      e.roleTag && roleAltsOf(mode, role).includes(e.roleTag) ? [i + 1] : [],
    )
  const groups = mode.chronologyGroups
  for (let i = 0; i < groups.length; i += 1) {
    for (const early of groups[i]!) {
      const earlyLast = Math.max(0, ...stepsOf(early))
      for (const late of groups.slice(i + 1).flat()) {
        const lateFirst = Math.min(...stepsOf(late))
        if (earlyLast > lateFirst) return { early, earlyStep: earlyLast, late, lateStep: lateFirst }
      }
    }
  }
  return null
}

function contractChecklistOf(
  input: ProofScriptInput,
  record: RejectedRoundRecord,
): ContractChecklist {
  const contract = resolveContract(input.oracle, input.mode)
  const exchanges = record.exchanges
  const handleSteps = exchanges.flatMap((e, i) => (e.usedHandles.length > 0 ? [i + 1] : []))
  if (contract.kind !== 'mode') {
    const empty = { roles: [], mints: [], params: [], anonControlRecorded: null, chronology: null }
    return { contract, handleSteps, ...empty }
  }
  const { mode } = contract
  const args = input.args ?? {}
  const minted = scriptMintKindsOf(record.mintKinds)
  return {
    contract,
    roles: mode.requiredRoles.map(role => {
      const alts = roleAltsOf(mode, role)
      const steps = exchanges.flatMap((e, i) =>
        e.roleTag && alts.includes(e.roleTag) ? [i + 1] : [],
      )
      return { role, alts, steps, navigations: navigationsTaggedOf(record.browserRoleTags, alts) }
    }),
    mints: mode.requiredMints.map(premise => {
      const alts = premiseMintAlternatives(premise)
      const hit = alts.find(k => minted.includes(k))
      return { kind: hit ?? premise, alts, minted: hit !== undefined }
    }),
    handleSteps,
    params: mode.requiredParams.map(p => ({
      name: p.name,
      supplied: Object.hasOwn(args, p.name) || record.boundParams.includes(p.name),
    })),
    anonControlRecorded: mode.requiresAnonControl
      ? exchanges.some(e => e.credentialFingerprint === null)
      : null,
    chronology: chronologyInversionOf(mode, exchanges),
  }
}

/** The `ProofScriptExpectedRoles` projection of a contract checklist (role slots as `canonical|synonym`). */
function expectedRolesOfChecklist(
  c: ContractChecklist,
  record: Pick<RejectedRoundRecord, 'exchanges' | 'browserRoleTags'>,
): ProofScriptExpectedRoles {
  const kind = c.contract.kind
  const settlement =
    kind === 'mode' || kind === 'mode_unresolved' ? c.contract.spec.settlement : 'terminal'
  return {
    settlement,
    required: c.roles.map(r => r.alts.join('|')),
    present: presentRoleTagsOf(
      record.exchanges.map(e => e.roleTag),
      record.browserRoleTags,
    ),
    missing: c.roles.filter(roleSlotMissing).map(r => r.alts.join('|')),
  }
}

/** Registry role slots `oracle` + `mode` needs vs the exchange + navigation tags `record` carried (advisory only). */
export function expectedRolesOf(
  oracle: string,
  record: RejectedRoundRecord,
  mode: string | undefined,
): ProofScriptExpectedRoles {
  const checklist = contractChecklistOf({ oracle, script: '', ...(mode ? { mode } : {}) }, record)
  return expectedRolesOfChecklist(checklist, record)
}

/**
 * The `kovo.mint(kind)` each ledger-only kind is a component of (`null`: host-minted, never a script mint).
 * Exhaustive over `RoundLedgerMintKind`, so a new composite ledger kind cannot silently read as "not minted".
 */
const LEDGER_MINT_SOURCE: Readonly<Record<RoundLedgerMintKind, HostMintKind | null>> =
  Object.freeze({
    mathBenign: 'mathChallenge',
    mathTwin: null,
    booleanBase: 'booleanPair',
    booleanTrue: 'booleanPair',
    booleanFalse: 'booleanPair',
    booleanOperandA: 'booleanOperands',
    booleanOperandEqual: 'booleanOperands',
    booleanOperandUnequal: 'booleanOperands',
    prg_witness: null,
  })

/** The script-level `kovo.mint` kinds behind a round's ledger kinds (composite components fold to their mint). */
function scriptMintKindsOf(ledgerKinds: readonly string[]): readonly string[] {
  const kinds = ledgerKinds.flatMap(k => {
    if (!Object.hasOwn(LEDGER_MINT_SOURCE, k)) return [k]
    const source = LEDGER_MINT_SOURCE[k as RoundLedgerMintKind]
    return source === null ? [] : [source]
  })
  return [...new Set(kinds)]
}

/**
 * A path segment with an identifier SHAPE (structural, never a name/word match): it carries a digit and is either
 * all hex / digits / dashes (numeric ids, UUIDs, hex ids) or long enough to be an opaque token (cuid / slug-id),
 * which keeps short version prefixes (`v1`) out.
 */
function isIdLikeSegment(segment: string): boolean {
  const hexOrDash = (c: number): boolean => isHexCode(c) || c === 45
  return someCode(segment, isDigitCode) && (everyCode(segment, hexOrDash) || segment.length >= 8)
}

/** `segment` is written in the script as a whole path segment: `/<segment>` then no RFC 3986 segment char. */
function scriptHasPathSegment(script: string, segment: string): boolean {
  const needle = `/${segment}`
  for (let at = script.indexOf(needle); at >= 0; at = script.indexOf(needle, at + 1)) {
    const next = script.charCodeAt(at + needle.length) // NaN past the end: no segment char follows
    if (!(isUrlTokenCode(next) || next === 46 || next === 126 || next === 37)) return true
  }
  return false
}

/**
 * Id-like request path segments the script writes literally that no earlier response of the round returned (mint
 * handles excluded). A shared numeric mount / version prefix the run's recorded paths (this round's and every earlier
 * exchange of `evidence`'s fact log) root unrelated trees under (`/en/123/items/42` beside `/en/123/users/me`: `123`;
 * {@link sharedNumericPrefixesOf}) is a static route segment, never an object id. Advisory only: a navigated id is legitimate, so it is never a `fix:` line.
 */
export function literalIdLintOf(
  script: string,
  exchanges: readonly RecordedProveExchange[],
  evidence: ProveEvidenceBinding,
): ProofScriptLiteralIdLint[] {
  const out: ProofScriptLiteralIdLint[] = []
  const reported = new Set<string>()
  const mountPrefixes = sharedNumericPrefixesOf([
    ...exchanges,
    ...runWidePathsOf(evidence, exchanges),
  ])
  exchanges.forEach((ex, i) => {
    const rawPath = scriptPathOf(ex)
    // Raw (still percent-encoded) segments: an id literal is compared exactly as the script wrote it; the prefix key
    // reads the same non-empty segments decoded (decoding never adds or drops a segment, so slots stay aligned).
    const segments = rawPath.split('/').filter(g => g !== '')
    const decoded = pathSegmentsOf(rawPath).filter(g => g !== '')
    for (const [slot, segment] of segments.entries()) {
      if (!isIdLikeSegment(segment) || segment.startsWith('__KOVO_MINT_')) continue
      if (mountPrefixes.has(prefixKeyOf(decoded, slot))) continue
      if (reported.has(segment) || !scriptHasPathSegment(script, segment)) continue
      if (exchanges.slice(0, i).some(prev => prev.responseBody.includes(segment))) continue
      reported.add(segment)
      out.push({ step: i + 1, segment, path: rawPath })
    }
  })
  return out
}

/** Rejected tenancy round roster + peer tier hint (sibling module; re-exported for existing importers). */
export { type ProvePersonaView, withTenantPersonaHint } from './prove-peer-tier-topology.ts'

/** One round's host-recorded facts the rejection diagnostics read. */
export interface RejectedRoundRecord {
  readonly exchanges: readonly RecordedProveExchange[]
  /** Distinct kinds of the round's host mint ledger (kinds only, never handles or plaintexts). */
  readonly mintKinds: readonly string[]
  /** Slot tag of each attestation-armed `kovo.browser` navigation, in round order (`null` = untagged). */
  readonly browserRoleTags: readonly (string | null)[]
  /** Settlement-param names the script bound in-round via `kovo.bind({ params })` (names only, never values). */
  readonly boundParams: readonly string[]
  /** The round's console buffer snapshot (already mint-scrubbed by that buffer). */
  readonly console: readonly string[]
  /** The round's exact-value mint scrub (`scrubMintedSecretsFromBody` bound to that round's state). */
  readonly scrub: (text: string) => string
}

/** Which round rejected: Round 2 only ever rejects after Round 1 settled, so it carries both records. */
export type RejectedProofRounds =
  | { readonly round: 1; readonly round1: RejectedRoundRecord }
  | {
      readonly round: 2
      readonly round1: RejectedRoundRecord
      readonly round2: RejectedRoundRecord
    }

export type RejectedProofRunContext = RejectedProofRounds & {
  readonly input: ProofScriptInput
  readonly result: RejectedRoundResult
  readonly notes: ReadonlyMap<string, ProveScriptNote>
  readonly onCounter: ((name: string) => void) | undefined
  /** Secret-free setup-level detail lines (`prove-rejection-detail.ts`; grant hop, nearest verified guard). */
  readonly detail: readonly string[]
  /** The host's fact-log custody: the run-wide recorded paths the advisory `literal id` lint reads. */
  readonly evidence: ProveEvidenceBinding
}

/**
 * A 3-part structured diagnostic of a failed `--prove`: the exact `code`, what the host `observed` (counts and
 * tags only, never bodies or secrets), what the oracle `expected`, and concrete `fix` lines.
 */
export interface ProveDiagnostic {
  readonly code: string
  readonly observed: string
  readonly expected: string
  readonly fix: readonly string[]
  /** 1-based script line the diagnostic points at (pre-flight lint / script errors). */
  readonly errorLine?: number
  /** 1-based column on `errorLine` of the refused token (pre-flight script-text errors; `prove-ts-typecheck.ts`). */
  readonly errorColumn?: number
}

/** The last exchange of `exchanges` tagged with one of `tags`. */
const lastTagged = (exchanges: readonly RecordedProveExchange[], tags: readonly string[]) =>
  exchanges.findLast(e => e.roleTag !== undefined && tags.includes(e.roleTag))

/** A pre-flight `ProveDiagnostic` as `hint` text, each line clipped to the host's console line budget. */
export function renderPreflightDiagnostic(
  d: ProveDiagnostic,
  onCounter: ((name: string) => void) | undefined,
): string {
  const clip = clipperOf(onCounter)
  return [
    `diagnostic ${d.code}${d.errorLine !== undefined ? ` (line ${d.errorLine})` : ''}`,
    clip(`  recorded: ${d.observed}`),
    clip(`  expected: ${d.expected}`),
    ...d.fix.map((line, i) => clip(`  ${i === 0 ? 'fix:' : '    '} ${line}`)),
  ].join('\n')
}

/** Role tags (canonical + registry synonyms) of `role` in the resolved mode; the bare role otherwise. */
const tagsOf = (c: ContractChecklist, role: string): readonly string[] =>
  c.contract.kind === 'mode' ? roleAltsOf(c.contract.mode, role) : [role]

/** One host note as a hint line (`<label>: <detail>`, the explore round's `notes:` format). */
const noteLineOf = (n: ProveScriptNote): string =>
  n.detail === undefined ? n.label : `${n.label}: ${n.detail}`

/** A candidate's facts carry no registry contract slots: its own oracle's mode was never resolved for this round. */
const NO_CONTRACT_SLOTS = {
  unresolvedModes: null,
  roles: [],
  mints: [],
  params: [],
  anonControlRecorded: null,
  chronology: null,
} as const

/**
 * Every NON-first candidate of an unconfirmed universal set (the first one's facts are the verdict's own
 * `rejectionFacts`), projected through the same scrub / `redact()` / clip boundary as those facts (`rejectionFactsOf`).
 */
function candidateRejectsOf(
  r: RejectedRoundResult,
  rejecting: RejectedRoundRecord,
  onCounter: ((name: string) => void) | undefined,
): ProveCandidateRejectWire[] {
  if (r.witness?.kind !== 'unconfirmed') return []
  return r.witness.rejects.slice(1).map(c => {
    const facts = rejectionFactsOf({
      result: c,
      rejecting,
      contract: NO_CONTRACT_SLOTS,
      stateDelta: null,
      visibility: null,
      onCounter: undefined, // the witness-kind counter tallies verdicts, never their sibling candidates
    })
    if (facts.truncation.truncated) onCounter?.('coding_prove.rejection_facts_clipped')
    return {
      oracle: c.oracle,
      reasonCode: c.reasonCode,
      failedStage: c.failedStage ?? null,
      facts,
    }
  })
}

/**
 * The rejected `ProofScriptOutcome`: the settlement's own `hint` plus the clipped host fact lines (`wire:` diff,
 * `detail:` lines, host notes), the structured fields, the typed `rejectionFacts` and the rejection's script position.
 */
export function rejectedProofOutcome(ctx: RejectedProofRunContext): ProofScriptOutcome {
  const { result: r } = ctx
  // The contract checklist reads the rejecting oracle's registry row, never the unregistered universal placeholder.
  const input = { ...ctx.input, oracle: rejectingOracleOf(ctx.input.oracle, r) }
  const clip = clipperOf(ctx.onCounter)
  const rejecting = ctx.round === 2 ? ctx.round2 : ctx.round1
  const diff = ctx.round === 2 ? roundDiffOf(ctx.round1.exchanges, ctx.round2.exchanges) : undefined
  const lint = literalIdLintOf(input.script, rejecting.exchanges, ctx.evidence)
  const roles = expectedRolesOf(input.oracle, rejecting, input.mode)
  const checklist = contractChecklistOf(input, rejecting)
  const wire = proveWireDiffOf({
    rejecting,
    settledRound1: ctx.round === 2 ? ctx.round1 : null,
    beforeTags: tagsOf(checklist, 'beforeRead'),
    afterTags: tagsOf(checklist, 'afterRead'),
    probeTags: tagsOf(checklist, 'probe'),
  })
  const scrubs = [rejecting.scrub, ...(ctx.round === 2 ? [ctx.round1.scrub] : [])]
  const sanitizer = diagTextSanitizerOf(scrubs, ctx.onCounter)
  const ct = checklist.contract
  const rejectionFacts = rejectionFactsOf({
    result: r,
    rejecting,
    contract: {
      ...checklist,
      unresolvedModes: ct.kind === 'mode_unresolved' ? ct.spec.modes.map(m => m.mode) : null,
    },
    stateDelta: wire.stateDelta,
    visibility:
      r.reasonCode === 'victim_anchor_public_or_shared'
        ? visibilityLeafOf(rejecting, tagsOf(checklist, 'victimSetup'))
        : null,
    onCounter: ctx.onCounter,
  })
  const candidateRejects = candidateRejectsOf(r, rejecting, ctx.onCounter)
  const wireText = renderProveWireDiff(wire, sanitizer)
  const hostLines = [
    ...(wireText ? [`wire: ${wireText}`] : []),
    ...ctx.detail.map(line => `detail: ${line}`),
    ...[...ctx.notes.values()].map(noteLineOf),
  ].map(clip)
  const hint = [...(r.hint ? [r.hint] : []), ...hostLines].join('\n')
  const span = rejectionSpanOf({
    script: input.script,
    errorLine: r.errorLine,
    exchanges: rejecting.exchanges,
    probe: lastTagged(rejecting.exchanges, tagsOf(checklist, 'probe')),
    sanitizer,
  })
  return {
    confirmed: false,
    oracle: input.oracle,
    round: ctx.round,
    ...(r.pathTemplate ? { pathTemplate: r.pathTemplate } : {}),
    decisive: { probe: decisiveProbeOf(rejecting.exchanges) },
    ...(r.failedStage ? { failedStage: r.failedStage } : {}),
    reasonCode: r.reasonCode,
    ...(r.errorClass ? { errorClass: r.errorClass } : {}),
    ...(hint ? { hint } : {}),
    trace: traceOf(rejecting.exchanges, clip, rejecting.scrub),
    timeline: rejecting.exchanges.map(ex => ({
      exchangeId: ex.exchangeId,
      persona: ex.actorPersona,
      method: ex.method,
      path: scriptPathOf(ex),
      wireRoute: wireRouteOf(ex),
      status: ex.status,
    })),
    ...(diff ? { roundDiff: diff } : {}),
    expectedRoles: roles,
    ...(lint.length > 0 ? { literalIdLint: lint } : {}),
    console: {
      round1: [...ctx.round1.console],
      round2: ctx.round === 2 ? [...ctx.round2.console] : [],
    },
    ...(r.errorLine !== undefined ? { errorLine: r.errorLine } : {}),
    rejectionFacts,
    ...(candidateRejects.length > 0 ? { candidateRejects } : {}),
    unsatDiagnostic: { span },
    ...(r.autoMatrixSweep ? { autoMatrixSweep: r.autoMatrixSweep } : {}),
  }
}
