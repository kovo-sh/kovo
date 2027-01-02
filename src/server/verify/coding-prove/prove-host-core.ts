/**
 * Prove-host core (`layer: verify`): the run-scoped, immutable host configuration every round sibling module
 * (dispatch, mints, settlement, sandbox) reads, plus the persona / oracle-routing lookups over it.
 */
import type { ProveStatementJournalPort } from './prove-statement-probe.ts'
import type { PersonaPlantedRow } from '../../../domain.ts'
import type { AccountStanding } from '../../runtime/lab/account-standing.ts'
import type { PersonaCustodyPolicy, PersonaPrivilege } from '../../../domain/persona.ts'
import type {
  ProofScriptOutcome,
  ProveHopRequest,
  RuntimeHttpResponse,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import {
  defaultHostMintedOracle,
  type HostMintedOracle,
} from '../../kernel/support/host-mint-oracle.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import type { NonceRecipient } from './prove-handle-subst.ts'
import type {
  NoOriginTurn,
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
import { exploreReconPersonasOf } from './support/boot-persona-custody.ts'
import {
  hostPersonaSessionSend,
  hostPersonaSessionWs,
  roundPersonasOf,
  roundExternalSignInsOf,
  sendablePersonasOf,
  type HostPersonaSessions,
  type PersonaSendPlane,
} from './prove-host-persona-sessions.ts'
import { newRoundNamespace } from './prove-round-session-plan.ts'
import type { MadeUpTwinReport } from './choreography/round-choreography-state.ts'
import { RunLedger } from './choreography/run-ledger.ts'
import type { RoundState } from './prove-round-state.ts'
import { openDisposableRunPool, type DisposableRunPool } from './prove-disposable-pool.ts'
import type {
  CodingProveRejection,
  RecordedProveExchange as RecordedRoundExchange,
} from './prove-rejection-diagnostics.ts'
import type {
  ProveDbSnapshotPort,
  ProvePlaneCapturePort,
  ProveForkUniversePort,
  ProveEvidenceBinding,
  ProveFsSentinelPort,
  ProveOobCustodyPort,
  ProveForkRoleWitnessPort,
  ProveRoleWitnessPort,
  ProveSessionEnd,
  ProveSessionEndingRoundPort,
} from './prove-host-ports.ts'
import { provePriorRunGrants } from './prove-prior-run-grants.ts'
import { priorRunPersonasOf } from './prove-prior-run-personas.ts'
import type { GuestEntryPage } from '../../core/http/guest-entry-page.ts'
import { err, ok, type Result } from '../../core/fx/result.ts'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { settlesOnWebhookRule, type ProveOracleRoute } from './prove-oracle-routing.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { runExploreCustodyOf, type ExploreRoundCustody } from './prove-fork-universe.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { parseMethodAndUrl } from './prove-request-targets.ts'
import { noAnswer, type NoAnswer } from './prove-transport-error.ts'
import {
  BrokerWireAuthCustody,
  type WireBindingHmac,
} from '../../boundary/transport/wire-auth-atoms.ts'
import type { ProveCredentialVaultPort } from './prove-auth-handshake.ts'
import type { ProveRedeemedTokenPort } from './prove-redeemed-token-custody.ts'
import { tappedSettlementKernel } from './prove-settlement-tenancy-tap.ts'
import type { RoundIsolation } from './prove-quiet-window.ts'
import type { AttestedOutOfRootReadback } from './out-of-root-readback.ts'
import type { ProveLogsPort } from './prove-logs.ts'
export type {
  ProveBrowserBinding,
  ProveCrossSitePort,
  ProveDeclaredRoutesPort,
  ProveKernelSnapshotPort,
  ProveOriginQuiescePort,
  ProveSourceRepoPort,
  ProveWebsocketPort,
  QuiesceLeaseEnd,
} from './prove-host-port-seams.ts'
import type {
  ProveBrowserBinding,
  ProveDeclaredRoutesPort,
  ProveKernelSnapshotPort,
  ProveOriginQuiescePort,
  ProveSourceRepoPort,
  ProveWebsocketPort,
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
   * `unattested_read_seed`: never bound). The kernel reads a custody row only as the binding ledger's sealed `planted_row_custody`.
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
  /**
   * The grant's custody policy (`personaCustodyOf`); absent = `shared_any` (the vault's v1 / sidecar-less default, as
   * `bootPersonasOf` reads it). Explore rounds send only as the recon lane it admits (`sendablePersonasOf`).
   */
  readonly custody?: PersonaCustodyPolicy
  /**
   * The account's name on the login the operator configured, never a secret; absent => it has no password sign-in, or the
   * projection names none (only a retest's does, to guess for a second account: `retest-sign-in-limit.ts`).
   */
  readonly passwordSignIn?: PersonaSignInName
}

/** An account's name on one login. Two accounts share a login when `loginUrl` is the same. */
export interface PersonaSignInName {
  readonly name: string
  readonly loginUrl: string
}

export interface CodingProveHostOptions {
  readonly runId: string
  readonly targetOrigin: string
  readonly allowedOrigins?: readonly string[]
  /** The project's own addresses outside that scope (`uncoveredOriginsOf`): a refusal there says so; absent = none known. */
  readonly uncoveredOrigins?: readonly string[]
  /** The pages the run's sign-ins passed while still signed out (`vaultGuestEntryPages`); absent = no sign-in was captured. */
  readonly guestEntryPages?: () => readonly GuestEntryPage[]
  /**
   * Single-hop brokered send: MUST NOT follow redirects (each recorded exchange pairs one request with
   * its own response + exchange id). `signal` aborts the round's in-flight sends on script timeout. The transport puts
   * `multipartParts` / `bodyBase64` on the wire as raw bytes.
   */
  readonly send: (
    persona: string,
    req: ProveHopRequest,
    signal: AbortSignal,
    /** Per-exchange host custody stamper; a fact-log recording transport binds it to the recorded exchange id. */
    custody?: ProveExchangeStamper,
  ) => Promise<RuntimeHttpResponse>
  /** Configured run personas; any other persona (except unauthenticated aliases) is refused. */
  readonly personas: readonly CodingProvePersonaInfo[]
  readonly accountStanding: AccountStanding
  /** Fact-log custody terminal settlement reads (`unbound` => terminal rounds settle `fact_log_unbound`). */
  readonly evidence: ProveEvidenceBinding
  /** The run's live role-denial ledger (`unavailable` => RBAC rounds settle on declared premises only). */
  readonly getRoleDenialWitnesses: ProveRoleWitnessPort
  /** The role-denial ledger of a proof round's own fork (`prove-auto-fork.ts` opens it). */
  readonly forkRoleWitnesses: ProveForkRoleWitnessPort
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
  /** Whether a made-up read left a claim on a page unjudged (`prepared-arm-settlement.ts`), for the run log. */
  readonly onMadeUpTwin?: (report: MadeUpTwinReport) => void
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
  /** Host source checkout for AST-attested premises. */
  readonly sourceRepo: ProveSourceRepoPort
  /** The run's declared routes, whose words the anonymous read kernel takes as static (`unavailable` => none). */
  readonly declaredRoutes: ProveDeclaredRoutesPort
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

/** What the barrier has said so far to a round that asked for a hold. A fault of ours on the way leaves it `asked`. */
export type RoundHoldState =
  | { readonly kind: 'asked' }
  | { readonly kind: 'held'; readonly leaseToken: string }
  | { readonly kind: 'refused'; readonly why: NoOriginTurn }

/** One round session's hold on one barrier lane (`roundPlaneLanesOf`), given back at round end. */
export interface RoundQuiesceHold {
  /** The barrier's answer; it only rejects on a fault of ours. */
  readonly pending: Promise<Result<string, NoOriginTurn>>
  state: RoundHoldState
  /** The lab fork whose own lane it holds; `null`: a target origin's lane. */
  readonly forkId: string | null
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
        readonly why: NoOriginTurn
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
  /** The project's own addresses that the run does not cover: only the text of a refusal reads them (`uncoveredNote`). */
  readonly uncoveredOrigins: ReadonlySet<string>
  /** Where a signed-out visitor may get a cookie, as the run's sign-ins saw it; read live, since a persona may sign in mid-run. */
  readonly guestEntryPages: () => readonly GuestEntryPage[]
  readonly sendFn: CodingProveHostOptions['send']
  readonly browser: ProveBrowserBinding
  readonly oobCustody: ProveOobCustodyPort
  readonly sourceRepo: ProveSourceRepoPort
  readonly declaredRoutes: ProveDeclaredRoutesPort
  readonly kernelSnapshots: ProveKernelSnapshotPort
  readonly personaMap: ReadonlyMap<string, CodingProvePersonaInfo>
  /** Who belongs to which organisation since the set-up. It may only refuse a claim; `incomplete` changes nothing. */
  readonly accountStanding: AccountStanding
  /**
   * Host-signed-in personas (`user.loginAs`) and their broker jars: `sendFn` routes them on every host path
   * (script sends and settlement replays alike). Entries are dropped at round end, so bounded by live rounds.
   */
  readonly hostPersonaSessions: HostPersonaSessions
  readonly evidence: ProveEvidenceBinding
  /** The live target's role witnesses; a round reads its own universe's (`roundRoleWitnessesOf`). */
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly forkRoleWitnesses: ProveForkRoleWitnessPort
  readonly kernel: BoundKernel
  /** The registry-derived dialect catalog (`DEFAULT_PROVE_DIALECTS_CATALOG`). */
  readonly catalog: ProveDialectsCatalog
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
  readonly onMadeUpTwin: CodingProveHostOptions['onMadeUpTwin']
  readonly runHorizon: CodingProveHostOptions['runHorizon']
  readonly originQuiesce: ProveOriginQuiescePort
  /** Live round leases: round session -> origin -> hold (entries dropped at round end, so bounded by live rounds). */
  readonly roundLeases: Map<string, Map<string, RoundQuiesceHold>>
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
  /** Persisted receipt id of this run -> the out-of-root readbacks it confirmed (`recordConfirmedReceipt`). */
  readonly outOfRootReadbacks: Map<string, readonly AttestedOutOfRootReadback[]>
  readonly ws: ProveWebsocketPort
  readonly credentialVault: ProveCredentialVaultPort
  /** Run-scoped HMAC of a host-held credential value (`user.loginAs` fingerprints; never the value). */
  readonly bindWireValue: (value: string) => WireBindingHmac
  /** The run's round session and `persona_login` generation ordinals: fresh on every call, never reused. */
  readonly runLedger: RunLedger
  /** Run-scoped `kovo.users.disposable()` pool: lease ordinals and retired leases. */
  readonly disposablePool: DisposableRunPool
  readonly wire: {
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
  const hopCustody = {
    evidence: opts.evidence,
    onCounter: (name: string) => opts.onCounter?.(name),
  }
  // One run-scoped HMAC key per host (released with the host): fingerprints never compare across runs.
  const wireCustody = new BrokerWireAuthCustody()
  return {
    runId: opts.runId,
    roundNamespace: newRoundNamespace(),
    runtime: opts.runtime,
    targetOrigin,
    allowedOrigins: allowedSet,
    uncoveredOrigins: new Set(opts.uncoveredOrigins),
    guestEntryPages: opts.guestEntryPages ?? (() => []),
    // RSR-W0 P1 #6: every host-persona hop's fact is attributed to the persona incarnation it rode.
    sendFn: hostPersonaSessionSend(opts.send, hostPersonaSessions, hopCustody),
    browser: opts.browserPort,
    oobCustody: opts.oobCustody,
    sourceRepo: opts.sourceRepo,
    declaredRoutes: opts.declaredRoutes,
    kernelSnapshots: opts.kernelSnapshots,
    wire: {
      endSession: opts.endSession,
      sessionEndingRounds: opts.sessionEndingRounds,
      redeemedTokens: opts.redeemedTokens,
    },
    personaMap: new Map(opts.personas.map(p => [p.id, p])),
    accountStanding: opts.accountStanding,
    hostPersonaSessions,
    evidence: opts.evidence,
    roleWitnesses: opts.getRoleDenialWitnesses,
    forkRoleWitnesses: opts.forkRoleWitnesses,
    // Kernel evaluations inside a round's settlement phase are recorded for that round alone.
    kernel: tappedSettlementKernel(opts.kernel),
    catalog: DEFAULT_PROVE_DIALECTS_CATALOG,
    onCounter: opts.onCounter,
    onMadeUpTwin: opts.onMadeUpTwin,
    runHorizon: opts.runHorizon,
    originQuiesce: opts.originQuiesce,
    roundLeases: new Map(),
    roundQuietWindows: new Map(),
    roundIsolation: new Map(),
    fsSentinels: opts.fsSentinels,
    targetLogs: opts.targetLogs,
    dbSnapshots: opts.dbSnapshots,
    planeCaptures: opts.planeCaptures,
    forkUniverse: opts.forkUniverse,
    statementJournal: opts.statementJournal,
    dbMutationWitnesses: openDbMutationWitnessLedger(),
    fsSentinelHolds: new Map(),
    mintOracle: defaultHostMintedOracle,
    attestedCredentials: new Map(),
    outOfRootReadbacks: new Map(),
    ws: hostPersonaSessionWs(opts.sendWebsocket, hostPersonaSessions, hopCustody),
    credentialVault: opts.credentialVault,
    bindWireValue: value => wireCustody.bind(opts.runId, value),
    runLedger: new RunLedger(),
    disposablePool: openDisposableRunPool(),
  }
}

/**
 * True when `oracle` settles via the route table (a near miss through the one route owning its class) or a registered v8
 * family, or is the kernel's inbound `webhook` rule; every other name is refused, never the terminal fallback.
 * Reads only the bound kernel, so an offline grader (`flash-dx-eval`) makes the exact preflight decision a host does.
 */
export function isRoutableOracle(
  core: Pick<ProveHostCore, 'kernel'>,
  oracle: string,
  route: ProveOracleRoute | null,
): boolean {
  if (route || isUniversalProveOracle(oracle) || settlesOnWebhookRule(oracle)) return true
  return core.kernel.terminalOracles.listRegisteredV8Families().some(f => f === oracle)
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

/** `persona` as the recipient of host-substituted text (`kovo.jar()` hops name their jar instead). */
export function nonceRecipientOf(core: ProveHostCore, persona: string): NonceRecipient {
  return personaInfoOf(core, persona).authenticated
    ? { kind: 'persona', persona, credentialFingerprint: credentialFingerprintOf(core, persona) }
    : { kind: 'anonymous' }
}

/**
 * The credential fingerprint one recorded exchange of `persona` carries: the exchange's own broker attestation (also
 * remembered as the persona's latest), else the persona's configured attestation; a `ws` upgrade its broker port
 * attested nothing for also takes the persona's run-observed wire attestation. Unauthenticated => `null`. An
 * authenticated exchange with no attestation fails closed (`credential_fingerprint_unattested`), never synthesized.
 */
export function exchangeCredentialFingerprintOf(
  core: ProveHostCore,
  persona: string,
  channel: { readonly kind: 'http' | 'ws'; readonly attested: string | undefined },
): Result<string | null, NoAnswer> {
  const pInfo = personaInfoOf(core, persona)
  if (!pInfo.authenticated) return ok(null)
  if (channel.attested) {
    core.attestedCredentials.set(pInfo.id, channel.attested)
    return ok(channel.attested)
  }
  const fp =
    channel.kind === 'ws' ? credentialFingerprintOf(core, persona) : pInfo.credentialFingerprint
  if (fp) return ok(fp)
  core.onCounter?.('coding_prove.credential_fingerprint_unattested')
  const why =
    channel.kind === 'ws'
      ? 'the upgrade carried no credential the broker could attest: send one user.fetch as this persona first'
      : 'unattested transport or credential-less wire'
  return err(
    noAnswer(
      `${channel.kind === 'ws' ? 'kovo.ws: ' : ''}persona "${persona}" is authenticated but the broker attested no ` +
        `credential fingerprint for its exchange (${why})`,
      'credential_fingerprint_unattested',
    ),
  )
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
  /** An explore round may send as it ({@link exploreSendsAs}); `false` = reserved for prove rounds. */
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
  // recon lane on an unforkable `shared_recon_readonly` round).
  const ownSignIns = roundExternalSignInsOf(core.hostPersonaSessions, round)
  const sendsNow = (id: string) => ownSignIns.has(id) || (round.explore && sendable.has(id))
  return sandboxPersonaViews(core.personaMap.values(), runExploreCustodyOf(core).custody)
    .filter(v => sendable.has(v.id) || v.id === ANONYMOUS_PERSONA)
    .map(v => (sendsNow(v.id) ? { ...v, exploreSendable: true } : v))
}

/**
 * Whether an explore round under `custody` may send as a roster id: any persona on its own disposable `S_0` fork; on the
 * shared target only the recon lane the boot crawls as (`exploreReconPersonasOf`: explicit `prove_lane` /
 * `round_disposable_pool` seats stay out).
 */
export function exploreSendsAs(
  roster: Iterable<Parameters<typeof exploreReconPersonasOf>[0][number]>,
  custody: ExploreRoundCustody['custody'],
): (id: string) => boolean {
  switch (custody) {
    case 'isolated_fork_explore':
      return () => true
    case 'shared_recon_readonly': {
      const lane = new Set(exploreReconPersonasOf([...roster]).map(p => p.id))
      return id => lane.has(id)
    }
    default:
      return assertNever(custody, 'ExploreRoundCustody')
  }
}

/** The ONE persona view projection: `kovo.personas` and the run-shared plane's `personas.json` both render it. */
export function sandboxPersonaViews(
  personas: Iterable<CodingProvePersonaInfo>,
  custody: ExploreRoundCustody['custody'],
): readonly SandboxPersonaView[] {
  const all = [...personas]
  const explores = exploreSendsAs(all, custody)
  // Membership from the run's ONE credentialed roster (`rosterPersonasOf`) plus any unauthenticated entry the run
  // configured itself; the configured order is kept (`kovo.personas[0..1]` stay the configured pair).
  const roster = new Set(
    rosterPersonasOf(
      undefined,
      all.map(p => p.id),
    ),
  )
  const configured = all
    .filter(p => roster.has(p.id) || canonicalPersonaId(p.id) === ANONYMOUS_PERSONA)
    .map(p => sandboxPersonaViewOf(p, explores(p.id), all))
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
  // The round's own sendable view: no foreign round's sign-in, and in an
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
    // On a forkable lab every persona is explore-sendable, but only on the round's fork: this hop left it.
    const forkable = runExploreCustodyOf(core).exploreSendableAll
    const why = forkable
      ? 'explores only on a copy of the target, and this request reaches the live one: it is reserved for'
      : 'is a prove-only persona (exploreSendable: false), reserved for'
    const listed = forkable ? '' : ' (kovo.personas.filter(p => p.exploreSendable))'
    throw new ProveSandboxApiMisuseError(
      // A reserved persona is prove-only whatever its custody policy: `valid` is this explore round's sendable view.
      `persona_reserved_for_prove: "${reserved.id}" ${why} ` +
        `proof rounds (a kovo.probe(...) script); use a sendable explore persona: ${valid.join(', ')}`,
      `kovo.user(id).fetch(url, init) with id in [${valid.join(', ')}]${listed}; ` +
        `or send as "${reserved.id}" inside kovo.probe(...)`,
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
      `kovo.user(id).fetch(url, init) with id in [${valid.join(', ')}]`,
      'unknown_persona',
    )
  }
  throw new ProveSandboxApiMisuseError(
    `unknown_persona: "${persona}" is not a configured run persona (valid: ${valid.join(', ')})`,
    `kovo.user(id).fetch(url, init) with id in [${valid.join(', ')}]`,
    'unknown_persona',
  )
}
