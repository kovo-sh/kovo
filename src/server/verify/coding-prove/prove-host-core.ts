/**
 * Prove-host core (`layer: verify`): the run-scoped, immutable host configuration every round sibling module
 * (dispatch, mints, settlement, sandbox) reads, plus the persona / oracle-routing lookups over it.
 */
import type { ProveStatementJournalPort } from './prove-statement-probe.ts'
import type { PersonaPlantedRow } from '../../../domain.ts'
import type { PersonaCustodyPolicy, PersonaPrivilege } from '../../../domain/persona.ts'
import type {
  ProofScriptOutcome,
  ProveHopRequest,
  RuntimeHttpResponse,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import { defaultHostMintedOracle, type HostMintedOracle } from '../../proof-receipt.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import type {
  OriginQuiesceLeaseSnapshot,
  QuiesceHoldKind,
} from '../../boundary/transport/origin-quiesce-barrier.ts'
import type { PersonaRoutingAttestation } from '../../boundary/custody/vault-secret-needles.ts'
import type { ProveExchangeStamper } from './prove-exchange-custody.ts'
import {
  DEFAULT_PROVE_DIALECTS_CATALOG,
  type ProveDialectsCatalog,
} from './prove-dialects-catalog.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import { personaInfoOf } from './prove-persona-info.ts'
import { rosterPersonasOf } from './support/host-persona-directory.ts'
import { sandboxPersonaViewOf } from './sandbox-persona-view.ts'
import { sharedReconExplorePersonasOf } from './support/boot-persona-custody.ts'
import {
  hostPersonaIncarnationAt,
  hostPersonaSessionSend,
  roundPersonasOf,
  roundExternalSignInsOf,
  sendablePersonasOf,
  type HostPersonaSessions,
  type PersonaSendPlane,
} from './prove-host-persona-sessions.ts'
import { newRoundNamespace } from './prove-round-session-plan.ts'
import type { RoundState } from './prove-round-state.ts'
import { WarmExploreForks } from './prove-explore-fork-warm.ts'
import { openDisposableRunPool, type DisposableRunPool } from './prove-disposable-pool.ts'
import type {
  CodingProveRejection,
  RecordedProveExchange as RecordedRoundExchange,
} from './prove-rejection-diagnostics.ts'
import {
  FS_SENTINEL_LOCK_KEY,
  type ProveDbSnapshotPort,
  type ProvePlaneCapturePort,
  type ProveForkUniversePort,
  type ProveEvidenceBinding,
  type ProveFsSentinelPort,
  type ProveOobCustodyPort,
  type ProveRoleWitnessPort,
  type ProveSessionEnd,
  type ProveSessionEndingRoundPort,
} from './prove-host-ports.ts'
import { provePriorRunGrants, type ProvePriorRunGrantPersonas } from './prove-prior-run-grants.ts'
import { roundPlaneOriginsOf } from './prove-state-plane-domain.ts'
import type { SettlementHoldRead } from './prove-settlement-clock.ts'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import type { QueueWaitCredit } from './prove-realm-microtasks.ts'
import {
  isUnroutedNearMiss,
  resolveKernelVulnClass,
  type ProveOracleRoute,
} from './prove-oracle-routing.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { parseMethodAndUrl } from './prove-request-targets.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import {
  BrokerWireAuthCustody,
  type WireBindingHmac,
} from '../../boundary/transport/wire-auth-atoms.ts'
import type { ProveCredentialVaultPort } from './prove-auth-handshake.ts'
import type { ProveRedeemedTokenPort } from './prove-redeemed-token-custody.ts'
import { tappedSettlementKernel } from './prove-settlement-tenancy-tap.ts'
import type { RoundIsolation } from './prove-quiet-window.ts'
import type { ProveLogsPort } from './prove-logs.ts'
export type {
  ProveBrowserBinding,
  ProveCrossSitePort,
  ProveKernelSnapshotPort,
  ProveOriginQuiescePort,
  ProveSourceRepoPort,
  ProveWebsocketPort,
  QuiesceLeaseEnd,
} from './prove-host-port-seams.ts'
import type {
  ProveBrowserBinding,
  ProveKernelSnapshotPort,
  ProveOriginQuiescePort,
  ProveSourceRepoPort,
  ProveWebsocketPort,
  QuiesceLeaseEnd,
} from './prove-host-port-seams.ts'
import {
  openDbMutationWitnessLedger,
  type DbMutationWitnessLedger,
} from '../../runtime/lab/lab-db-mutation-delta.ts'

export interface CodingProvePersonaInfo {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
  /** Typed vault/seed privilege tier (`Persona.privilege`); absent / `null` => undeclared (`declaredPersonaRole`). */
  readonly privilege?: PersonaPrivilege | null
  /** Vault-attested platform (instance-wide) scope (`Persona.platformScope`, host config only); absent => `false`. */
  readonly platformScope?: boolean
  /** Vault-attested parent tenant (`Persona.parentTenantRef`); absent / `null` => none declared. */
  readonly parentTenant?: string | null
  /** Operator / vault-attested credential identity (never a secret); absent => only broker wire attestations count. */
  readonly credentialFingerprint?: string | null
  /**
   * The grant's host-attested seed canary markers this persona owns (`seedHostMintLedgerFromGrant` admissions only);
   * absent => the persona seeded none. Read-mode tenancy settlement binds one as a `victim_seed` mint.
   */
  readonly seedMarkers?: readonly string[]
  /**
   * The host-attested DB-plant row handles (`{ plaintext, table, pk }`) of `seedMarkers` (grant attestation of the
   * vault's `.planted-rows` sidecar); absent => none planted (a legacy marker-only bundle's markers are
   * `unattested_read_seed`: never bound). A bound grant seed hands its row to the kernel (`HostCanaryMintRecord.plantedRow`).
   */
  readonly seedRows?: readonly PersonaPlantedRow[]
  /**
   * The operator-declared persona `roleLabel`, already sanitized by the host (`personaLabelOf`: persona secrets,
   * credential shapes and host canary markers redacted); absent / `null` => no label. Informational only.
   */
  readonly label?: string | null
  /**
   * Vault-attested non-credential routing headers (lowercased name -> declared value + provenance), bound
   * by every grant projection through `grantProvePersonaAttestationsOf`; required, so a projection can never drop it
   * (`{}` = the grant attests none). The only broker-injected persona headers an anonymous / lower-tier replay may carry.
   */
  readonly routingHeaders: Readonly<Record<string, PersonaRoutingAttestation>>
  /** A vault pool user (`kovo.users.disposableUser`, `prove-disposable-pool.ts`); absent = a `shared` persona. */
  readonly lifecycle?: 'round_owned_disposable'
  /**
   * The grant's custody policy (`personaCustodyOf`); absent = `shared_any` (the vault's v1 / sidecar-less default, as
   * `bootPersonasOf` reads it). Explore rounds send only as the recon lane it admits (`sendablePersonasOf`).
   */
  readonly custody?: PersonaCustodyPolicy
}

export interface CodingProveHostOptions {
  readonly runId: string
  readonly targetOrigin: string
  readonly allowedOrigins?: readonly string[]
  /**
   * Single-hop brokered send: MUST NOT follow redirects (each recorded exchange pairs one request with
   * its own response + exchange id). `signal` aborts the round's in-flight sends on script timeout. A transport that
   * carries `multipartParts` / `bodyBase64` as raw bytes declares `byteBodies: true`; otherwise binary bodies must be
   * valid UTF-8 text (anything else fails closed as `binary_body_requires_byte_transport`).
   */
  readonly send: ((
    persona: string,
    req: ProveHopRequest,
    signal: AbortSignal,
    /** Per-exchange host custody stamper; a fact-log recording transport binds it to the recorded exchange id. */
    custody?: ProveExchangeStamper,
  ) => Promise<RuntimeHttpResponse>) & { readonly byteBodies?: boolean }
  /** Configured run personas; any other persona (except unauthenticated aliases) is refused. */
  readonly personas: readonly CodingProvePersonaInfo[]
  /** Fact-log custody terminal settlement reads (`unbound` => terminal rounds settle `fact_log_unbound`). */
  readonly evidence: ProveEvidenceBinding
  /** The run's live role-denial ledger (`unavailable` => RBAC rounds settle on declared premises only). */
  readonly getRoleDenialWitnesses: ProveRoleWitnessPort
  /** The run's bound confirmation kernel (never a silently minted private instance). */
  readonly kernel: BoundKernel
  /** The round / settlement clocks' runtime: the one the `originQuiesce` barrier stamps its hold deadlines on. */
  readonly runtime: HostRuntime
  readonly defaultRoundTimeoutMs?: number
  /** The run's wall-clock horizon: a Round-2 timeout retry never outlives it. */
  readonly runHorizon: import('./prove-round2-timeout-retry.ts').ProveRunHorizon
  readonly onCounter?: (name: string, delta?: number) => void
  /** Structured round rejection (codes + host exchange ids only) for the run's lead tap. */
  readonly onRejected?: (rejection: CodingProveRejection) => void
  /** Every settled proof-script verdict + its probe-tagged (else last) decisive host exchange id (coverage tap). */
  readonly onOutcome?: (outcome: ProofScriptOutcome, probeExchangeId: string | null) => void
  /** Brokered WebSocket port (runtime `sendWebsocket`); `unavailable` => `kovo.ws` fails closed. */
  readonly sendWebsocket: ProveWebsocketPort
  /** Round-end session-jar disposal. */
  readonly endSession: ProveSessionEnd
  /** The run broker's session-ending shared-principal shield (`unavailable` => no broker: counted per round). */
  readonly sessionEndingRounds: ProveSessionEndingRoundPort
  /** Run broker redeemed-bearer registration of a `credential_redemption` round (`NO_REDEEMED_TOKEN_BROKER` => none). */
  readonly redeemedTokens: ProveRedeemedTokenPort
  /** The run's broker-proxied rendered browser (`kovo.browser`); `unavailable` => every call fails closed. */
  readonly browserPort: ProveBrowserBinding
  /** Host OOB custody: real broker canaries for `kovo.mint('oobCanary')` + fact-log OOB events (`unavailable` => none). */
  readonly oobCustody: ProveOobCustodyPort
  /** Host source checkout for AST-attested premises (`unavailable` => source-attested settlements fail closed). */
  readonly sourceRepo: ProveSourceRepoPort
  /** Kernel-Input Snapshot tap for host RBAC / tenancy kernel evaluations (`unavailable` => none persisted). */
  readonly kernelSnapshots: ProveKernelSnapshotPort
  /** The run's origin quiesce barrier: proof rounds hold an exclusive lease per origin they touch. */
  readonly originQuiesce: ProveOriginQuiescePort
  /** Where `kovo.mint('fsSentinel')` plants (`mounted_lab` lab mount, `host_local_tmp`, or `unavailable` => refused). */
  readonly fsSentinels: ProveFsSentinelPort
  /** Host credential vault for `persona_login` / `user.secret` (`unavailable` => those calls fail closed as misuse). */
  readonly credentialVault: ProveCredentialVaultPort
  /** The run's sanitized target log reader (`kovo.targetLogs`, explore rounds only; `unavailable` => typed refusal). */
  readonly targetLogs: ProveLogsPort
  /** DJ-DBDIFF: the lab DB row snapshot reader a write probe's bracket reads (`unavailable`: no round bracketed). */
  readonly dbSnapshots: ProveDbSnapshotPort
  /** P8B-1: the lab ext SMTP / HTTP-sink capture planes cross-plane binds read (`unavailable`: binds fail closed). */
  readonly planeCaptures: ProvePlaneCapturePort
  /** P5C: the lab fork universe `kovo.fork` / `kovo.prove({ twins })` check out (`unavailable`: both fail closed). */
  readonly forkUniverse: ProveForkUniversePort
  /** Council 2 M2: the run's DB statement journals a 1-request SQL containment probe reads (`unavailable`: none sent). */
  readonly statementJournal: ProveStatementJournalPort
}

/** One round session's lease on one origin: the pending acquisition, then its token (released at round end). */
interface RoundQuiesceHold {
  readonly pending: Promise<string>
  settled: string | null
}

/**
 * C96 M3 SC-1: a proof round's armed target-origin quiet window, acquired lazily on the round's first hop there
 * (`pending` until then, `requested` once that hop asked the barrier, `refused` when the barrier refused it).
 */
export interface RoundQuietWindow {
  readonly hold: QuiesceHoldKind
  outcome:
    | { readonly kind: 'pending' }
    | { readonly kind: 'requested' }
    | {
        readonly kind: 'refused'
        readonly code: string
        readonly message: string
        readonly aborted: boolean
      }
}

/** The run-scoped host configuration shared by every round (immutable after construction). */
export interface ProveHostCore {
  readonly runId: string
  /** Scopes this host's round session keys: hosts sharing one broker and run never share a round. */
  readonly roundNamespace: string
  readonly runtime: HostRuntime
  readonly targetOrigin: string
  readonly allowedOrigins: ReadonlySet<string>
  readonly sendFn: CodingProveHostOptions['send']
  readonly browser: ProveBrowserBinding
  readonly oobCustody: ProveOobCustodyPort
  readonly sourceRepo: ProveSourceRepoPort
  readonly kernelSnapshots: ProveKernelSnapshotPort
  readonly personaMap: ReadonlyMap<string, CodingProvePersonaInfo>
  /**
   * Host-signed-in personas (`user.loginAs`) and their broker jars: `sendFn` routes them on every host path
   * (script sends and settlement replays alike). Entries are dropped at round end, so bounded by live rounds.
   */
  readonly hostPersonaSessions: HostPersonaSessions
  readonly evidence: ProveEvidenceBinding
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly kernel: BoundKernel
  /** The registry-derived dialect catalog (`DEFAULT_PROVE_DIALECTS_CATALOG`). */
  readonly catalog: ProveDialectsCatalog
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
  readonly runHorizon: CodingProveHostOptions['runHorizon']
  readonly originQuiesce: ProveOriginQuiescePort
  /** Live round leases: round session -> origin -> hold (entries dropped at round end, so bounded by live rounds). */
  readonly roundLeases: Map<string, Map<string, RoundQuiesceHold>>
  /** Round sessions whose window settled `foreign_mutations_in_window` (taken at round end, bounded by live rounds). */
  readonly quietWindowRaces: Set<string>
  /** Armed lazy quiet windows: round session -> window (dropped at round end, so bounded by live rounds). */
  readonly roundQuietWindows: Map<string, RoundQuietWindow>
  /** C100 M3: proof round session -> its isolation claim / phase (dropped at round end, bounded by live rounds). */
  readonly roundIsolation: Map<string, RoundIsolation>
  readonly fsSentinels: ProveFsSentinelPort
  readonly targetLogs: ProveLogsPort
  readonly dbSnapshots: ProveDbSnapshotPort
  readonly planeCaptures: ProvePlaneCapturePort
  readonly forkUniverse: ProveForkUniversePort
  readonly statementJournal: ProveStatementJournalPort
  /** Each swarm worker's idle explore fork (bounded by live workers, emptied at run close). */
  readonly warmExploreForks: WarmExploreForks
  /**
   * Council 2 M6: seals the run's host-signed probe row deltas (one per bracketed probe) under a run-scoped host key.
   */
  readonly dbMutationWitnesses: DbMutationWitnessLedger
  /** Live round sentinel-lock holds: round session -> pending release (dropped at round end, bounded by live rounds). */
  readonly fsSentinelHolds: Map<string, Promise<() => void>>
  /** The process host oracle `verifyFinding` custody verifies against (never a private, unverifiable instance). */
  readonly mintOracle: HostMintedOracle
  /**
   * Persona id -> its latest broker-attested wire credential fingerprint (`RuntimeHttpResponse.credentialFingerprint`);
   * keyed only by configured authenticated personas, so bounded by the run's persona set.
   */
  readonly attestedCredentials: Map<string, string>
  readonly ws: ProveWebsocketPort
  readonly credentialVault: ProveCredentialVaultPort
  /** Run-scoped HMAC of a host-held credential value (`user.loginAs` fingerprints; never the value). */
  readonly bindWireValue: (value: string) => WireBindingHmac
  /** Run-scoped `persona_login` generation ordinal of `persona` (`<persona>#g<n>`): fresh on every call, never reused. */
  readonly nextHandshakeGenerationOrdinal: (persona: string) => number
  /** Run-scoped `kovo.users.disposable()` pool (lease ordinals + retired leases) and the vault pool user slots. */
  readonly disposablePool: DisposableRunPool
  readonly wire: {
    readonly byteBodies: boolean
    readonly endSession: ProveSessionEnd
    readonly sessionEndingRounds: ProveSessionEndingRoundPort
    readonly redeemedTokens: ProveRedeemedTokenPort
  }
}

export function buildProveHostCore(opts: CodingProveHostOptions): ProveHostCore {
  const targetOrigin = new URL(opts.targetOrigin).origin
  const allowedSet = new Set(
    (opts.allowedOrigins && opts.allowedOrigins.length > 0
      ? opts.allowedOrigins
      : [targetOrigin]
    ).map(o => new URL(o).origin),
  )
  allowedSet.add(targetOrigin)
  const hostPersonaSessions: HostPersonaSessions = new Map()
  // One run-scoped HMAC key per host (released with the host): fingerprints never compare across runs.
  const wireCustody = new BrokerWireAuthCustody()
  // Persona -> next generation ordinal; released with the host, bounded by the run's login calls.
  const generationOrdinals = new Map<string, number>()
  return {
    runId: opts.runId,
    roundNamespace: newRoundNamespace(),
    runtime: opts.runtime,
    targetOrigin,
    allowedOrigins: allowedSet,
    // RSR-W0 P1 #6: every host-persona hop's fact is attributed to the persona incarnation it rode.
    sendFn: hostPersonaSessionSend(opts.send, hostPersonaSessions, {
      evidence: opts.evidence,
      onCounter: name => opts.onCounter?.(name),
    }),
    browser: opts.browserPort,
    oobCustody: opts.oobCustody,
    sourceRepo: opts.sourceRepo,
    kernelSnapshots: opts.kernelSnapshots,
    wire: {
      byteBodies: opts.send.byteBodies === true,
      endSession: opts.endSession,
      sessionEndingRounds: opts.sessionEndingRounds,
      redeemedTokens: opts.redeemedTokens,
    },
    personaMap: new Map(opts.personas.map(p => [p.id, p])),
    hostPersonaSessions,
    evidence: opts.evidence,
    roleWitnesses: opts.getRoleDenialWitnesses,
    // C96 SC-4: tenancy evaluations inside a round's settlement phase feed its quiet-window dry check.
    kernel: tappedSettlementKernel(opts.kernel),
    catalog: DEFAULT_PROVE_DIALECTS_CATALOG,
    onCounter: opts.onCounter,
    runHorizon: opts.runHorizon,
    originQuiesce: opts.originQuiesce,
    roundLeases: new Map(),
    quietWindowRaces: new Set(),
    roundQuietWindows: new Map(),
    roundIsolation: new Map(),
    fsSentinels: opts.fsSentinels,
    targetLogs: opts.targetLogs,
    dbSnapshots: opts.dbSnapshots,
    planeCaptures: opts.planeCaptures,
    forkUniverse: opts.forkUniverse,
    statementJournal: opts.statementJournal,
    warmExploreForks: new WarmExploreForks(opts.onCounter),
    dbMutationWitnesses: openDbMutationWitnessLedger(),
    fsSentinelHolds: new Map(),
    mintOracle: defaultHostMintedOracle,
    attestedCredentials: new Map(),
    ws: opts.sendWebsocket,
    credentialVault: opts.credentialVault,
    bindWireValue: value => wireCustody.bind(opts.runId, value),
    nextHandshakeGenerationOrdinal: persona => {
      const ordinal = generationOrdinals.get(persona) ?? 0
      generationOrdinals.set(persona, ordinal + 1)
      return ordinal
    },
    disposablePool: openDisposableRunPool(opts.runId, opts.personas),
  }
}

/**
 * True when `oracle` settles via the route table, a registered v8 family, or a kernel single-hop spec whose terminal
 * rule its receipt can satisfy; a near miss no single live route owns is refused (never the terminal fallback).
 * Reads only the bound kernel, so an offline grader (`flash-dx-eval`) makes the exact preflight decision a host does.
 */
export function isRoutableOracle(
  core: Pick<ProveHostCore, 'kernel'>,
  oracle: string,
  route: ProveOracleRoute | null,
): boolean {
  if (route || isUniversalProveOracle(oracle)) return true
  if (core.kernel.terminalOracles.listRegisteredV8Families().some(f => f === oracle)) return true
  if (isUnroutedNearMiss(oracle)) return false
  return kernelVulnClassOf(core, oracle) !== null
}

export function kernelVulnClassOf(
  core: Pick<ProveHostCore, 'kernel'>,
  oracle: string,
): string | null {
  const specs = core.kernel.terminalOracles
  return resolveKernelVulnClass(oracle, vc => specs.resolveOracleSpec({ vulnClass: vc }) !== null)
}

export { personaInfoOf }

/**
 * The host's per-persona credential identity, never synthesized: the persona's latest broker-attested wire fingerprint
 * on this run, else its configured attested one. `null` = unauthenticated, or authenticated with no attestation yet
 * (kernels read an empty fingerprint as an unbound credential: fail closed, never a host-invented identity).
 */
export function credentialFingerprintOf(core: ProveHostCore, persona: string): string | null {
  const pInfo = personaInfoOf(core, persona)
  if (!pInfo.authenticated) return pInfo.credentialFingerprint || null
  return core.attestedCredentials.get(pInfo.id) ?? (pInfo.credentialFingerprint || null)
}

/**
 * The credential fingerprint one recorded exchange of `persona` carries: the exchange's own broker attestation (also
 * remembered as the persona's latest), else the persona's configured attestation; a transport that attests no credential
 * of its own (`ws` upgrade) also takes the persona's run-observed wire attestation. Unauthenticated => `null`. An
 * authenticated exchange with no attestation fails closed (`credential_fingerprint_unattested`), never synthesized.
 */
export function exchangeCredentialFingerprintOf(
  core: ProveHostCore,
  persona: string,
  channel:
    | { readonly kind: 'http'; readonly attested: string | undefined }
    | { readonly kind: 'ws' },
): string | null {
  const pInfo = personaInfoOf(core, persona)
  if (!pInfo.authenticated) return null
  if (channel.kind === 'http' && channel.attested) {
    core.attestedCredentials.set(pInfo.id, channel.attested)
    return channel.attested
  }
  const fp =
    channel.kind === 'ws' ? credentialFingerprintOf(core, persona) : pInfo.credentialFingerprint
  if (fp) return fp
  core.onCounter?.('coding_prove.credential_fingerprint_unattested')
  const why =
    channel.kind === 'ws'
      ? 'a WebSocket upgrade attests no credential of its own: send one kovo.http as this persona first'
      : 'unattested transport or credential-less wire'
  throw new ProveHttpTransportError(
    `${channel.kind === 'ws' ? 'kovo.ws: ' : ''}persona "${persona}" is authenticated but the broker attested no ` +
      `credential fingerprint for its exchange (${why})`,
    'credential_fingerprint_unattested',
  )
}

/** The host persona directory the run-wide prior-run projections resolve each fact's tenant / role through. */
export function priorRunPersonasOf(core: ProveHostCore): ProvePriorRunGrantPersonas {
  return {
    personaInfoOf: (p, fact) => {
      // RSR-W0 P1 #6: an ended (tombstoned) or re-occupied host sign-in keeps the tenant of the incarnation that rode.
      const inc = fact && hostPersonaIncarnationAt(core.hostPersonaSessions, p, fact)
      return inc ? { tenant: inc.tenant, role: inc.role } : personaInfoOf(core, p)
    },
    onCounter: (name, delta) => core.onCounter?.(name, delta),
  }
}

/** R305-GRANT-01: run-wide fact-log exchanges outside this round (sibling workers' grants) for the kernel veto. */
export function priorRunGrantsOf(
  core: ProveHostCore,
  exchanges: readonly RecordedRoundExchange[],
): ReturnType<typeof provePriorRunGrants> {
  return provePriorRunGrants(core.evidence, exchanges, priorRunPersonasOf(core))
}

/** URL syntax (absolute URL, origin-relative `/path`, or the `'METHOD /path'` verb form) in a persona slot. */
function isUrlShaped(value: string): boolean {
  const v = value.trim()
  const target = parseMethodAndUrl(v)?.url ?? v
  return target.startsWith('/') || /^(?:https?|wss?):\/\//i.test(target)
}

/** One `kovo.personas` entry: configured metadata plus the declared-role rank (`null` when undeclared / anonymous). */
export interface SandboxPersonaView {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
  /** Declared role rank (`declaredPersonaRank`, higher outranks); the RBAC recipes pair personas by it. */
  readonly rank: number | null
  /** Host-sanitized operator role label (`CodingProvePersonaInfo.label`); `null` when undeclared and for `anonymous`. */
  readonly label: string | null
  /** The grant's custody policy (`personaCustodyOf`); `anonymous` is `shared_any`. */
  readonly custody: PersonaCustodyPolicy
  /** An explore round may send as it (`sharedReconExplorePersonasOf`); `false` = reserved for prove rounds. */
  readonly exploreSendable: boolean
  /** Sealed planted rows it owns (`plantedRowCountOf`: a count, never a marker / table / pk); `0` = mint fresh. */
  readonly plantedRowCount: number
}

/**
 * The `kovo.personas` view: every configured persona with its declared role rank, then the unauthenticated
 * `anonymous` entry LAST (so `kovo.personas[0..1]` stay the configured pair and `.find(p => p.authenticated)`
 * loops never pick it). A run that configures `anonymous` itself keeps its own entry. Projected over the whole roster
 * (so `exploreSendable` reads the same custody `sendablePersonasOf` does), then scoped to the round's sendable view.
 */
export function sandboxPersonasOf(
  core: ProveHostCore,
  round: RoundState,
): readonly SandboxPersonaView[] {
  const sendable = new Set(sendablePersonasOf(core, round, 'round_dial').map(p => p.id))
  // The round's own external sign-in is explore-sendable in the round that created it (`roundExternalSignInsOf`);
  // in an explore round so is every persona its own sendable view admits (all of them on a DJBLH S1 auto-fork, the
  // elevated `shared_any` accounts on an unforkable `shared_recon_readonly` round).
  const ownSignIns = roundExternalSignInsOf(core.hostPersonaSessions, round)
  const sendsNow = (id: string) => ownSignIns.has(id) || (round.explore && sendable.has(id))
  return sandboxPersonaViews(core.personaMap.values())
    .filter(v => sendable.has(v.id) || v.id === ANONYMOUS_PERSONA)
    .map(v => (sendsNow(v.id) ? { ...v, exploreSendable: true } : v))
}

/**
 * The roster ids an explore round may send as (`sharedReconExplorePersonasOf`, P25-3b: the recon lane plus the elevated
 * `shared_any` accounts an unforkable lab explores as); explicit `prove_lane` / `round_disposable_pool` seats stay out.
 */
export const exploreSendableIdsOf = (
  roster: Iterable<CodingProvePersonaInfo>,
): ReadonlySet<string> => new Set(sharedReconExplorePersonasOf([...roster]).map(p => p.id))

/** The ONE persona view projection: `kovo.personas` and the run-shared plane's `personas.json` both render it. */
export function sandboxPersonaViews(
  personas: Iterable<CodingProvePersonaInfo>,
): readonly SandboxPersonaView[] {
  // A vault pool user is never a roster entry: its round alone sees it, as `kovo.users.disposableUser`.
  const all = [...personas]
  const explore = exploreSendableIdsOf(all)
  const nonPool = all.filter(p => p.lifecycle !== 'round_owned_disposable')
  // Membership from the run's ONE credentialed roster (`rosterPersonasOf`) plus any unauthenticated entry the run
  // configured itself; the configured order is kept (`kovo.personas[0..1]` stay the configured pair).
  const roster = new Set(
    rosterPersonasOf(
      undefined,
      nonPool.map(p => p.id),
    ),
  )
  const configured = nonPool
    .filter(p => roster.has(p.id) || canonicalPersonaId(p.id) === ANONYMOUS_PERSONA)
    .map(p => sandboxPersonaViewOf(p, explore.has(p.id), all))
  if (configured.some(p => p.id === ANONYMOUS_PERSONA)) return configured
  return [
    ...configured,
    {
      id: ANONYMOUS_PERSONA,
      tenant: null,
      role: null,
      authenticated: false,
      rank: null,
      label: null,
      custody: 'shared_any',
      exploreSendable: true,
      plantedRowCount: 0,
    },
  ]
}

/**
 * Fail closed before dispatch: only the round's personas (configured + own host sign-ins) or anonymous aliases send on
 * `plane` ({@link PersonaSendPlane}: an auto-forked explore round widens only its `round_dial` hops).
 */
export function dispatchPersonaOf(
  core: ProveHostCore,
  round: RoundState,
  persona: string,
  plane: PersonaSendPlane,
): string {
  // The round's own sendable view: no foreign round's sign-in, no vault pool user another round holds, and in an
  // explore round on the shared target only the recon lane (a reserved `prove_lane` account stays out of it).
  const sendable = sendablePersonasOf(core, round, plane)
  const visible = (id: string) => sendable.some(p => p.id === id)
  if (visible(persona)) return persona
  const canonical = canonicalPersonaId(persona)
  if (canonical === ANONYMOUS_PERSONA || visible(canonical)) return canonical
  const valid = [...new Set([...sendable.map(p => p.id), ANONYMOUS_PERSONA])].sort()
  const reserved = roundPersonasOf(core, round).find(p => p.id === persona || p.id === canonical)
  if (reserved !== undefined) {
    core.onCounter?.('coding_prove.explore.reserved_persona_refused')
    throw new ProveSandboxApiMisuseError(
      // A reserved persona is prove-only whatever its custody policy: `valid` is this explore round's sendable view.
      `persona_reserved_for_prove: "${reserved.id}" is a prove-only persona (exploreSendable: false), reserved for ` +
        `proof rounds (a kovo.prove(...) script); use a sendable explore persona: ${valid.join(', ')}`,
      `kovo.http(persona, req) with persona in [${valid.join(', ')}] (kovo.personas.filter(p => p.exploreSendable)); ` +
        `or wrap the "${reserved.id}" send in kovo.prove(...)`,
      'persona_reserved_for_prove',
    )
  }
  core.onCounter?.('coding_prove.unknown_persona_refused')
  if (isUrlShaped(persona)) {
    // `kovo.http(url, persona)`: the url sits in the persona slot — name the swap, not just the unknown id.
    core.onCounter?.('coding_prove.persona_url_swapped')
    throw new ProveSandboxApiMisuseError(
      `unknown_persona: "${persona}" is a url, not a persona — (url, persona) arguments are swapped; the persona ` +
        `comes FIRST (valid: ${valid.join(', ')})`,
      `kovo.http(persona, url, opts?) | kovo.http(persona, { url, method }) with persona in [${valid.join(', ')}]`,
      'unknown_persona',
    )
  }
  throw new ProveSandboxApiMisuseError(
    `unknown_persona: "${persona}" is not a configured run persona (valid: ${valid.join(', ')})`,
    `kovo.http(persona, req) with persona in [${valid.join(', ')}]`,
    'unknown_persona',
  )
}

/**
 * The proof round session's exclusive lease on `origin`, acquired on its first hop there (`null` when the port is
 * `unavailable`). Every later hop of the session on that origin re-enters the same hold, so a round never waits on
 * itself; a refused acquisition (`wait_timeout` / `aborted` / `barrier_disposed`) fails each of those hops closed.
 * The round `clock` is paused while the acquisition queues behind a foreign hold (credit bounded by the barrier's
 * `ORIGIN_QUIESCE_WAIT_MAX_MS`), so a round queued behind another proof never fails as `sandbox_timeout`.
 */
export function roundQuiesceLeaseOf(
  core: ProveHostCore,
  round: Pick<RoundState, 'session' | 'clock' | 'caller'>,
  origin: string,
  signal: AbortSignal,
): Promise<string | null> {
  return roundQuiesceHoldOf(core, round, origin, signal, 'exclusive_prove')
}

/**
 * {@link roundQuiesceLeaseOf} with the explicit `hold` the session acquires when it holds no lease there yet (an already
 * held lease is re-entered as is). W0-M2b: the lease key is the origin's {@link roundPlaneOriginsOf} plane domain (every
 * in-scope origin under the unattested shared plane, the window mint's own key): the session acquires every domain
 * origin it does not hold yet, one after another in sorted order (one global order across rounds, so no two rounds
 * deadlock), and the hop proceeds only once the whole domain is held, so no foreign mutation lands on a sibling origin
 * of the same store inside the round's window. A refused acquisition refuses every later one of the chain.
 */
export async function roundQuiesceHoldOf(
  core: ProveHostCore,
  round: Pick<RoundState, 'session' | 'clock' | 'caller'>,
  origin: string,
  signal: AbortSignal,
  hold: QuiesceHoldKind,
): Promise<string | null> {
  const { session } = round
  await awaitRoundFsSentinelHold(core, session, signal)
  const port = core.originQuiesce
  if (port.kind === 'unavailable') {
    core.onCounter?.('coding_prove.quiesce.unbound_hop')
    return Promise.resolve(null)
  }
  let origins = core.roundLeases.get(session)
  if (!origins) core.roundLeases.set(session, (origins = new Map()))
  const domain = [...new Set([...roundPlaneOriginsOf(core, origin), origin])].sort()
  const missing = domain.filter(o => !origins.has(o))
  if (missing.length > 0) {
    core.onCounter?.('coding_prove.quiesce.lease_requested')
    if (domain.length > 1)
      core.onCounter?.('coding_prove.quiesce.plane_domain_lease', missing.length)
    const queued = round.clock.holdForQueueWait()
    let chain: Promise<unknown> = Promise.resolve()
    for (const o of missing) {
      const pending = chain
        .then(() => port.acquire(o, signal, hold, round.caller))
        .then(token => (entry.settled = token))
      const entry: RoundQuiesceHold = { pending, settled: null }
      origins.set(o, entry)
      chain = pending
    }
    // Every chain member is awaited below or at round end; the credit closes once the whole domain settled.
    void chain.then(
      () => countQueueWaitCredit(core, queued()),
      () => countQueueWaitCredit(core, queued()),
    )
  }
  const entries = domain.map(o => origins.get(o)!)
  await Promise.all(entries.map(e => e.pending))
  return entries[domain.indexOf(origin)]!.pending
}

/**
 * The round's sentinel-lock hold (requested at round open) is always granted BEFORE any hop of the round enters the
 * broker (leased or lock-free): one global acquisition order, so a sentinel round can never deadlock against another
 * round's exclusive origin hold, and no sentinel hop reaches the wire outside its lock.
 */
export async function awaitRoundFsSentinelHold(
  core: ProveHostCore,
  session: string,
  signal: AbortSignal,
): Promise<void> {
  const fsHold = core.fsSentinelHolds.get(session)
  if (fsHold) await untilGrantedOrAborted(fsHold, signal)
}

function countQueueWaitCredit(core: ProveHostCore, credit: QueueWaitCredit): void {
  if (credit.creditedMs > 0)
    core.onCounter?.('coding_prove.quiesce.queue_wait_credited_ms', credit.creditedMs)
  if (credit.uncreditedMs > 0)
    core.onCounter?.('coding_prove.quiesce.queue_wait_credit_exhausted_ms', credit.uncreditedMs)
}

/**
 * Round open (C49 Move 4): a `file_boundary` proof round on a `mounted_lab` sentinel mount requests its hold on the
 * mount's ONE lock (`out_of_root_write` / `archive_slip`: exclusive write, `out_of_root_read`: shared read). Every hop
 * of the round awaits the grant before it leases an origin or touches the wire; round end releases it.
 */
export function requestRoundFsSentinelHold(
  core: ProveHostCore,
  session: string,
  mode: string | undefined,
): void {
  const port = core.fsSentinels
  if (port.kind !== 'mounted_lab' || core.fsSentinelHolds.has(session)) return
  const lockMode =
    mode === 'out_of_root_write' || mode === 'archive_slip'
      ? 'write'
      : mode === 'out_of_root_read'
        ? 'read'
        : null
  if (lockMode === null) return
  core.onCounter?.(`coding_prove.fs_sentinel.lock_requested.${lockMode}`)
  core.fsSentinelHolds.set(session, port.rwLock.acquire(FS_SENTINEL_LOCK_KEY, lockMode))
}

/** `pending` granted, else the round signal's abort (the eventual grant is still released at round end). */
function untilGrantedOrAborted(pending: Promise<unknown>, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.reject(signal.reason)
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason)
    signal.addEventListener('abort', onAbort, { once: true })
    void pending.then(() => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    })
  })
}

/**
 * C93 M1: the hold deadline of every origin lease the round session holds (granted acquisitions only; a pending one
 * holds nothing yet), read for its settlement clock. A barrier that refuses the read (`barrier_disposed`, ...) is an
 * `unreadable` hold: the settlement clock fails closed on it.
 */
export function roundSettlementHoldsOf(
  core: ProveHostCore,
  session: string,
): readonly SettlementHoldRead[] {
  const port = core.originQuiesce
  if (port.kind === 'unavailable') return []
  const reads: SettlementHoldRead[] = []
  for (const hold of core.roundLeases.get(session)?.values() ?? []) {
    if (hold.settled === null) continue
    try {
      reads.push(port.holdDeadline(hold.settled))
    } catch (err) {
      const code = (err as { code?: unknown } | null)?.code
      reads.push({ kind: 'unreadable', code: typeof code === 'string' ? code : 'error' })
    }
  }
  return reads
}

/**
 * Round end (after the round drained and its `afterEach` / sentinel-tree cleanups ran): release the session's
 * sentinel-lock hold (granted or still pending) and every origin lease it holds, its window telemetry counted.
 */
export function releaseRoundQuiesce(core: ProveHostCore, session: string): void {
  const fsHold = core.fsSentinelHolds.get(session)
  core.fsSentinelHolds.delete(session)
  if (fsHold) void fsHold.then(release => release())
  const origins = core.roundLeases.get(session)
  core.roundLeases.delete(session)
  for (const hold of origins?.values() ?? []) {
    if (hold.settled !== null) settleRoundLease(core, hold.settled, 'round_end')
    else {
      void hold.pending.then(
        token => settleRoundLease(core, token, 'round_end'),
        () => core.onCounter?.('coding_prove.quiesce.lease_unacquired'),
      )
    }
  }
}

/** Release one granted round lease, its window telemetry counted (a disposed barrier is counted, never rethrown). */
export function settleRoundLease(
  core: ProveHostCore,
  leaseToken: string,
  end: QuiesceLeaseEnd,
): void {
  const port = core.originQuiesce
  if (port.kind !== 'bound') return
  let window: OriginQuiesceLeaseSnapshot
  try {
    window = port.release(leaseToken, end)
  } catch (err) {
    // A torn-down run disposed its barrier (and the lease with it): counted by code, never rethrown into round end.
    const code = (err as { code?: unknown } | null)?.code
    core.onCounter?.(
      `coding_prove.quiesce.release_failed.${typeof code === 'string' ? code : 'error'}`,
    )
    return
  }
  core.onCounter?.('coding_prove.quiesce.lease_released')
  if (window.foreignMutationsInWindow > 0)
    core.onCounter?.('coding_prove.quiesce.foreign_mutations', window.foreignMutationsInWindow)
  if (window.counters.uncertain_retirements > 0)
    core.onCounter?.(
      'coding_prove.quiesce.uncertain_retirements',
      window.counters.uncertain_retirements,
    )
  if (window.uncertainEpoch) core.onCounter?.('coding_prove.quiesce.uncertain_epoch')
}
