/**
 * One prove round's mutable state (`layer: verify`): mint ledgers, recorded exchanges, deferred cleanups,
 * and the pure helpers that read it (custody mints, secret blanking / scrubbing, round results).
 */
import {
  roundProbeAnchorOf,
  type RoundProbeAdjudication,
  type RoundProbeSource,
  type RoundScriptPhase,
} from './prove-round-probe.ts'
import type {
  ProofScriptErrorClass,
  ProofScriptInput,
  ProofScriptOutcomeAdt,
  BrowserCspTelemetry,
  RuntimeBrowserAttestedCallback,
  RuntimeBrowserBindingAttachment,
  RuntimeBrowserPriorNonceCalls,
  RuntimeBrowserDocumentLoad,
  RuntimeBrowserHydration,
  RuntimeBrowserNonceDom,
  RuntimeBrowserShortAlias,
  RuntimeRoundCaller,
  ProofNavigatedTarget,
} from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { newDbBracketLedger, type DbBracketLedger } from './prove-db-bracket-ledger.ts'
import type { HostDeltaMint } from '../../kernel/causal/delta-witness.ts'
import type { CausalPrimitiveMiss } from '../../kernel/causal/evaluator-helpers.ts'
import type { TenancyCanaryVerdict } from '../../kernel/index.ts'
import type { KernelCitations } from '../../kernel/support/kernel-citations.ts'
import type { KernelHandleCollision, ObligationUnsat } from '../../kernel/primitives/index.ts'
import type { HostMintedBooleanPair } from '../../kernel/support/boolean-pair.ts'
import type { HostMintedExpressionChallenge } from '../../core/receipts/receipt-records.ts'
import type { HostMintedBooleanPairChallenge } from '../../kernel/support/boolean-parity-core.ts'
import type { HostMintedOracle } from '../../kernel/support/host-mint-oracle.ts'
import type { ExchangeId } from '../../../shared/brands.ts'
import type { ChainEdgeIntent, ChainValueHandle, ChainValueSource } from './prove-chain-types.ts'
import {
  newSharedRoundForkLedger,
  type HopDial,
  type RoundForkLedger,
} from './prove-fork-round-ledger.ts'
import type { ProveCustodyMint } from './prove-exchange-custody.ts'
import type { HostMintedWebhookKey } from '../../core/receipts/receipt-records.ts'
import type { ProveRoundBindings } from './prove-explicit-bindings.ts'
import type { ProveMintKind as CatalogProveMintKind } from './prove-dialects-catalog.ts'
import type { ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'
import type { ProveCallRecord, UniversalSettlement } from './prove-sealed-round-facts.ts'
import { newRoundPhaseLedger, type RoundPhaseLedger } from './prove-phase-ledger.ts'
import type { EarlierRound } from './prove-own-earlier-round.ts'
import type { BracketedPostRead } from './prove-post-read-bracket.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import type { HostOnlyVaultAtom } from '../../boundary/transport/broker-types.ts'
import type { ReadbackReplyBody } from '../../boundary/transport/canary-broker-types.ts'
import { roundReadbackJarSessionKey } from '../../broker-session-isolation.ts'
import type { RuntimeHostOmitCredentialAtom } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { ProveOobMint } from './prove-host-ports.ts'
import type { WebauthnMintRecord } from './prove-webauthn-mint.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { machineCode } from './settlement-result.ts'
import { type NonceEgressLedger, wireSwapMint } from './prove-handle-subst.ts'
import type { ProveConsoleBuffer } from './prove-console.ts'
import type { ProveRoundClock } from './prove-realm-microtasks.ts'
import { newRoundOrderClock, type RoundOrderClock } from './prove-host-order.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import {
  newRoundChoreographyState,
  type RoundChoreographyState,
} from './choreography/round-choreography-state.ts'
import { ExploreStateError } from './prove-explore-state.ts'
import { ProveSandboxApiMisuseError, type ProveScriptNote } from './prove-sandbox-api.ts'
import type { BooleanOperandsMintRecord } from './prove-byte-parity.ts'
import type { RoundSettlementIntent } from './choreography/control-arm-builders.ts'
import type { RoundRetryAfterPolicy } from './prove-rate-limit-probe.ts'
import { newRoundForgedSessions, type RoundForgedSessions } from './prove-forge-session-ledger.ts'
import { type CodingProveWsInput, ProveWsRequestError } from './prove-ws-external.ts'
import type { SecretPlaceholderCustody } from './prove-secret-placeholders.ts'
import type { SettleSeriesRecord } from './prove-settle-poll.ts'
import type { RegisteredRejectCode } from '../leads/reject-codes/types.ts'
import type {
  RejectedTacticLoop,
  RolePremiseGapFacts,
  RolePremisePeerPivot,
  RoundRejectFacts,
} from './prove-reject-facts-types.ts'

export type { RolePremiseGapFacts, RolePremisePeerPivot, RoundRejectFacts }

/**
 * Every `kovo.mint(kind)` name the host admits: the catalog kinds plus the composite `booleanOperands` mint, the
 * `browser_exec` sink nonce (`browserExecNonce`, settled from host-recorded browser attestations) and the
 * isolated-persona `passwordCanary`, the `field_scope_rls` owner-canary permutation `membershipDecoy`
 * and the host-custodied second-factor code `stepUpFactor` (held in the round's secret custody, never in `mints`), and the
 * inline `webhookKey` a forged delivery is signed with, and the `webauthnKeypair` passkey whose private key stays here.
 */
export type ProveMintKind =
  | CatalogProveMintKind
  | 'booleanOperands'
  | 'browserExecNonce'
  | 'passwordCanary'
  | 'membershipDecoy'
  | 'stepUpFactor'
  | 'webhookKey'
  | 'webauthnKeypair'

/**
 * Ledger-only mint kinds: the per-arm plaintexts of a composite mint. They live in `RoundState.mints` (so handle
 * substitution, blanking and scrubbing cover them) but are never a `kovo.mint(kind)` argument.
 */
export type RoundLedgerMintKind =
  | 'mathBenign'
  | 'mathTwin'
  | 'booleanBase'
  | 'booleanTrue'
  | 'booleanFalse'
  | 'booleanOperandA'
  | 'booleanOperandEqual'
  | 'booleanOperandUnequal'

/**
 * The `kovo.bindFromHop` mint kind: a target-produced chain value held under an opaque handle (substituted on egress,
 * scrubbed from views). Neither a `kovo.mint(kind)` argument nor a composite-mint component.
 */
type ChainValueMintKind = 'chainValue'

/**
 * One `kovo.bindFromHop` chain value: its opaque handle, the hop exchange that produced it (whose response answered it,
 * or after which a sealed SMTP / webhook delivery carried it) and where the host read it.
 */
export interface ChainValueRecord {
  readonly handle: ChainValueHandle
  readonly producer: ExchangeId
  readonly source: ChainValueSource
}

/**
 * The round's proof chain (`prove-chain-ledger.ts`): undeclared, or declared with its hops (exchange ids in host order),
 * its bound chain values (plaintexts live in `mints` as kind `chainValue`) and the edges later hops carried forward.
 */
export type RoundChainState =
  | { readonly kind: 'undeclared' }
  | {
      readonly kind: 'declared'
      readonly hops: ExchangeId[]
      readonly values: ChainValueRecord[]
      readonly edges: ChainEdgeIntent[]
    }

interface MintEntry {
  readonly handle: string
  readonly kind: ProveMintKind | RoundLedgerMintKind | ChainValueMintKind
  readonly plaintext: string
  /** What an `oobCanary` callback URL serves whoever fetches it; absent: another kind of mint. */
  readonly reply?: ReadbackReplyBody
}

/** One host-minted `browser_exec` sink nonce (its plaintext also sits in `mints` under `handle`). */
export interface BrowserExecNonceMintRecord {
  readonly handle: string
  /** Run the nonce was minted for (the kernel rejects a sink nonce of another run). */
  readonly runId: string
  readonly nonce: string
  readonly mintedAtMs: number
}

/**
 * Provenance of the first host-verified C-8 binding callback of a navigation whose executing context the host read,
 * straight from the attestor's `(frameUrl, runtimeOrigin)` tuple: `frameOrigin` is the invoking Playwright frame's
 * host-read `self.origin` and `attestedAtMs` that callback's host clock. Never derived from the page URL or the frame
 * URL (a redirect, a foreign iframe or an opaque-origin document would otherwise borrow the target origin).
 */
export interface BrowserAttestedCallback {
  readonly frameOrigin: string
  readonly attestedAtMs: number
  /** The same callback's host-read invoking frame URL (`''` when the frame exposed none): names the executing page. */
  readonly frameUrl: string
}

/**
 * Host-attested C-8 execution snapshot of one browser navigation that armed the isolated
 * attestation binding with `attestationNonce`.
 */
export interface BrowserAttestationRecord {
  readonly navigationId: string
  /**
   * Every (handle-resolved) URL the navigation loaded, in order, fragments included: the start URL the host drove, then
   * each document Chromium committed. All of them are delivery evidence for `carriesNonceOf`.
   */
  readonly committedUrls: readonly [string, ...string[]]
  /**
   * The page's own current URL when an isolated visit ended. Page script can rewrite it, so it is never delivery evidence.
   * `null` for a live page, whose committed URLs already name every document.
   */
  readonly finalPageUrl: string | null
  /** `visit` = one navigation with no driven steps (start URL + page-reported final URL); `session` = stepped. */
  readonly entry: 'visit' | 'session'
  /** Host-observed: the armed nonce plaintext sat in live rendered markup (a tag / raw-text element), not escaped text. */
  readonly renderedMarkupCarriesNonce: boolean
  /** The host read only part of the rendered markup: a nonce it did not find there may sit in the unread rest. */
  readonly renderedMarkupTruncated: boolean
  /** Where the visit's whole rendered DOM held the armed nonce; absent = no isolated visit read it. Hint text only. */
  readonly nonceDom?: RuntimeBrowserNonceDom
  /** The visit's CSP violations, relayed; absent = never watched. Hint text only. */
  readonly csp?: BrowserCspTelemetry
  /** Host-resolved: a `fill` / `selectOption` step value of the navigation carried the armed nonce plaintext. */
  readonly stepsCarryNonce: boolean
  readonly persona: string
  /** Settlement slot of the navigation (`probe`, `control`, ...); `null` = untagged. */
  readonly roleTag: string | null
  readonly attestationNonce: string
  /** Host install receipt of the attestation binding on the visit's page: a `failed` one proves no silence. */
  readonly binding: RuntimeBrowserBindingAttachment
  /** The verified callback's frame provenance; `null` = no verified callback (or its provenance is absent). */
  readonly callback: BrowserAttestedCallback | null
  /** Host-counted binding callbacks that carried the armed nonce from an admitted frame (relayed verbatim). */
  readonly callbackCount: number
  /**
   * EVERY verified callback's `(frameUrl, runtimeOrigin)` tuple in arrival order, as the attestor recorded it
   * (`callbackCount > callbacks.length` = tuples the attestor ceiling dropped). Absent = never recorded: the
   * `browser_exec` kernel then rejects the probe's executing context fail-closed.
   */
  readonly callbacks?: readonly RuntimeBrowserAttestedCallback[]
  /** The visit's WireTap top-level document load; `null` = the port recorded none, absent = never recorded. */
  readonly documentLoad?: RuntimeBrowserDocumentLoad | null
  /**
   * The visit's host-observed hydration outcome; `null` = the port reported none (no isolated visit), absent = never
   * recorded. A silent binding on a `budget_exhausted` visit was never observed settled: the settlement fails closed.
   */
  readonly hydration?: RuntimeBrowserHydration | null
  /** Host-counted rejected binding calls (wrong / missing nonce, foreign or opaque frame), relayed verbatim. */
  readonly rejectedAttempts: number
  /** Whether the visit's C-8 short alias was installed, relayed. */
  readonly shortAlias: RuntimeBrowserShortAlias
  /** Calls presenting another armed nonce of the run, by settled-nonce ledger standing (relayed verbatim). */
  readonly priorNonceCalls: RuntimeBrowserPriorNonceCalls
  readonly startedAtMs: number
  readonly endedAtMs: number
  /** `exchanges.length` when the navigation started: only these exchanges completed before it. */
  readonly priorExchangeCount: number
}

/** The URLs that name the pages a navigation showed: what it committed, then what the page itself reported last. */
export const navigatedUrlsOf = (
  rec: Pick<BrowserAttestationRecord, 'committedUrls' | 'finalPageUrl'>,
): readonly [string, ...string[]] =>
  rec.finalPageUrl === null ? rec.committedUrls : [...rec.committedUrls, rec.finalPageUrl]

/** A round-owned websocket closed deterministically when the round is disposed. */
export interface RoundSocketHandle {
  close(): void
}

export interface MathMintRecord {
  readonly id: string
  readonly exprHandle: string
  readonly benignHandle: string
  readonly expr: string
  readonly factors: readonly [string, string]
  readonly expected: string
  readonly benignLiteral: string
  readonly openDelim: string
  readonly closeDelim: string
  /** Caller `{a}` / `{b}` operand-slot syntax (`null`: delimited infix); a host-minted sibling reuses it. */
  readonly template: string | null
  /** The host-stamped operands and `operator`; a host-minted sibling reuses the operator. */
  readonly challenge: HostMintedExpressionChallenge
}

export interface BooleanMintRecord {
  readonly challengeId: string
  readonly baseHandle: string
  readonly trueHandle: string
  readonly falseHandle: string
  readonly pair: HostMintedBooleanPair
  readonly challenge: HostMintedBooleanPairChallenge
}

/** A round's `kovo.ws` ordinal (its last minted id's) and planned inputs and dials by exchange id (the anonymous control's plan). */
export interface RoundWsLedger {
  ordinal: number
  readonly inputs: Map<string, { readonly input: CodingProveWsInput; readonly dial: HopDial }>
}

export interface RoundState {
  /** `0` = explore round: isolated ephemeral mint oracle, zero custody stamps, per-hop route-family leases. */
  readonly round: 0 | 1 | 2
  readonly explore: boolean
  /** Proof rounds: the process host oracle `verifyFinding` checks; explore: a private, unverifiable instance. */
  readonly oracle: HostMintedOracle
  readonly mints: Map<string, MintEntry>
  readonly canaries: ProveCanaryMint[]
  readonly mathChallenges: MathMintRecord[]
  readonly booleanPairs: BooleanMintRecord[]
  readonly booleanOperands: BooleanOperandsMintRecord[]
  /**
   * The round's transcript; while a universal candidate settles, that candidate's view of it. Only
   * `choreography.transcript` fills this slot or appends to it (`choreography/transcript-overlay.ts`).
   */
  exchanges: RecordedRoundExchange[]
  /** What the host's own sends remember about the round (its arm demands, CSRF warm-ups, candidate controls). */
  readonly choreography: RoundChoreographyState
  /** The tag-free probe this round's settlement adjudicated last (`adjudicateRoundProbe`; `null`: none). */
  probeAdjudication: RoundProbeAdjudication | null
  /** Whether the script may still send; the round runner ends it before the host settles (a sub-round copies it). */
  scriptPhase: RoundScriptPhase
  readonly deferred: Array<() => unknown>
  /** Real broker OOB canaries minted this proof round (explore rounds mint none). */
  readonly oobMints: ProveOobMint[]
  seq: number
  /** The round's ONE causal clock (`prove-host-order.ts`), shared by reference with every sub-round. */
  readonly hostClock: RoundOrderClock
  /** Subscribers of the round jar's rotations (`onRoundJarRotated`), shared with every sub-round: one session, one jar. */
  readonly jarRotationListeners: Set<(origin: string) => void>
  /** Every secret placeholder registry the round opened (`bindRoundSecretCustody`), shared with every sub-round. */
  readonly secretCustody: SecretPlaceholderCustody[]
  /** The round's `kovo.ws` conversations, shared with every sub-round: they mint ids under the one round session. */
  readonly wsLedger: RoundWsLedger
  /** Script signal: aborted on timeout or when the script phase ends; NEVER re-armed (host phases own theirs). */
  readonly signal: AbortSignal
  /** The round's ONE deadline (script phase, cleanups, realm microtask drains), paused while queued for a lease. */
  readonly clock: ProveRoundClock
  /** Host notes, surfaced on non-confirmed verdicts. */
  readonly notes: Map<string, ProveScriptNote>
  /** Buffered, bounded sandbox `console.*` output (never host stdout / stderr). */
  readonly console: ProveConsoleBuffer
  /** Round-isolated transport jar key: a round's `Set-Cookie` rides only that round's later sends. */
  readonly session: string
  /**
   * The round's ONE per-persona transport session resolver (`prove-host-sandbox.ts` `roundPersonaSessions`): script
   * hops and host replays (`prepareExchange`) of one persona key the same session, whichever sends first. A plain
   * round returns `session` for every persona; a session-ending round keys each persona once, on its first send.
   */
  readonly personaSessionOf: (persona: string) => string
  /** C93 M1: the round's host-stamped caller; every hop and origin lease of the round is attributed to it. */
  readonly caller: RuntimeRoundCaller
  /** The round's settlement slot and param bindings (round-scoped). */
  readonly bindings: ProveRoundBindings
  /** Host-attested C-8 browser navigations of the round (`browser_exec` settlement input). */
  readonly browserAttestations: BrowserAttestationRecord[]
  /** Host-minted `browser_exec` sink nonces of the round. */
  readonly browserExecNonces: BrowserExecNonceMintRecord[]
  /** Every hand-over of those nonces, recorded before the text left the host. */
  readonly nonceEgress: NonceEgressLedger
  /** Host-minted inline webhook keys of the round (each key is its own handle: the script signs with it). */
  readonly webhookKeys: HostMintedWebhookKey[]
  /** Passkeys of the round (never in `mints`: a host control that blanks mints keeps the credential it replays). */
  readonly webauthnMints: WebauthnMintRecord[]
  /**
   * Typed-state-delta host mint ledger keyed by mint handle: only mints whose every wire code point was drawn
   * uniformly from the declared alphabet (`canaryDeltaMintOf`), so the kernel never credits fixed punctuation.
   */
  readonly deltaMints: Map<string, HostDeltaMint>
  /** Websockets the round still holds open; `closeRoundSockets` disposes them. */
  readonly openWsSockets: Set<RoundSocketHandle>
  /** `kovo.chain` / `kovo.hop` / `kovo.bindFromHop` proof-chain ledger (round-scoped). */
  chain: RoundChainState
  /** The sessions the host forged this round and the keys it signed them with (`kovo.forgeSession`). */
  readonly forgedSessions: RoundForgedSessions
  /** Completed `kovo.probe` calls of the round (`prove-fork-blocks.ts`): the universal set settlement's witnesses. */
  readonly proveCalls: ProveCallRecord[]
  /** The phases of the round's proof and what its probe is anchored on (`prove-phase-ledger.ts`; never a sub-round's). */
  readonly phases: RoundPhaseLedger
  /** Every finished `kovo.settle` series of the round, in host order (`runRoundSettlePoll` seals each). */
  readonly settleSeries: SettleSeriesRecord[]
  /** What the round settles, from its declared oracle + resolved mode (the only input to host pre-probe arms). */
  readonly settlementIntent: RoundSettlementIntent
  /** Broker Retry-After policy of every hop of the round (`raw_429`: a rate-limit route's proof round). */
  readonly retryAfter: RoundRetryAfterPolicy
  /** The round's own lab DB brackets (`prove-db-bracket-ledger.ts`; never a sub-round's). */
  readonly dbRowSnapshots: DbBracketLedger
  /** The round's `POST` readbacks its fork's databases show to be reads (`prove-post-read-bracket.ts`; never a sub-round's). */
  readonly postReads: BracketedPostRead[]
  /**
   * P5C: the round's `kovo.fork` / race twin ledger (`prove-fork-universe.ts`): where new hops dial and which
   * recorded exchanges dialed a fork. A ledger only: the fork port itself is `ProveHostCore.forkUniverse`.
   */
  readonly fork: RoundForkLedger
  /** What the host did with the round's own pre-probe `observe` (`prove-read-observe.ts`). */
  preProbeObserve: PreProbeObserve
  /** Whether the DB write bracket may leave its third-tenant peer replay out (`prove-db-peer-deferral.ts`). */
  bracketPeer: BracketPeerCustody
  /** Ms every `kovo.control` exit lists the drop dir (`0`: none); a settlement whose control watch fell short raises it. */
  asyncFsControlHoldMs: number
  /** The finished attempts of the same proof, oldest first (the round runner fills it; an explore round has none). */
  earlierRounds: readonly EarlierRound[]
  /** Which vault credentials the round's session reads present (`prove-vault-atom-isolation.ts`). */
  vaultAtomReads: VaultAtomReads
  /** What the running universal settlement pass falls back to at the phase deadline (`null`: no pass is running). */
  standingSettlement: StandingSettlement | null
}

/** One persona's session read: every hop of the round that sends it presents the isolated credential alone. */
export interface VaultAtomRead {
  readonly persona: string
  readonly method: string
  readonly path: string
}

/**
 * The round's session reads carry the whole login, or (`reads` only) exactly one vault credential of it, or the whole
 * login beside host copies that carry a part of it (`temporal_subset`).
 */
export type VaultAtomReads =
  | { readonly kind: 'whole_login' }
  | LoneVaultAtomReads
  | TemporalSubsetReads
export interface LoneVaultAtomReads {
  readonly kind: 'lone_atom'
  readonly atom: HostOnlyVaultAtom
  readonly reads: readonly VaultAtomRead[]
}

/**
 * A temporal revocation re-proof (`prove-temporal-ablation.ts`): the script's own hops present the whole login, and the
 * host sends copies of the effect read and of the replay with only the credentials the replay was shown to need.
 */
export interface TemporalSubsetReads {
  readonly kind: 'temporal_subset'
  /** The credentials those copies carry. */
  readonly atoms: readonly RuntimeHostOmitCredentialAtom[]
  /** The login's other credentials, which they leave out. */
  readonly omit: readonly RuntimeHostOmitCredentialAtom[]
  /** `atoms` when it is one vault credential, which the broker can present alone; else `null`. */
  readonly lone: HostOnlyVaultAtom | null
  /**
   * The script's effect read before the revocation: the `nth` (from 0) request of its persona, method and path. Reads
   * that differ in their query alone share those three.
   */
  readonly effect: VaultAtomRead & { readonly nth: number }
}

/** How many requests of `sent`'s persona, method and path the round sent before it. */
export const readOrdinalOf = (
  exchanges: readonly RecordedRoundExchange[],
  sent: RecordedRoundExchange,
): number =>
  exchanges.filter(
    e =>
      e.seq < sent.seq &&
      e.actorPersona === sent.actorPersona &&
      e.method === sent.method &&
      e.path === sent.path,
  ).length

/** The settlement tag of the host's copy of the effect read before the revocation. */
export const SUBSET_BASELINE_ROLE = 'credentialSubsetBefore'

/** The session and custody of a hop as `persona` that carries `reads.atoms` alone, `without` one of them when given. */
export function temporalSubsetHopOf(
  state: Pick<RoundState, 'personaSessionOf'>,
  persona: string,
  reads: Pick<TemporalSubsetReads, 'lone' | 'omit'>,
  without: RuntimeHostOmitCredentialAtom | null,
): Pick<PreparedExchange, 'sessionKey' | 'hostCookieCustody' | 'disableAutoReauth'> {
  const own = state.personaSessionOf(persona)
  if (reads.lone !== null && without === null)
    return {
      ...{ sessionKey: own, disableAutoReauth: true },
      hostCookieCustody: { kind: 'vault_atom', atom: reads.lone },
    }
  const omit = without === null ? reads.omit : [...reads.omit, without]
  return {
    ...{ sessionKey: roundReadbackJarSessionKey(own), disableAutoReauth: true },
    hostCookieCustody: { kind: 'omit_atoms', omit, frozenForkFromJarId: own },
  }
}

/**
 * The host's copy of the effect read `sent` before the revocation, as a hop to send next (`null`: the round isolates no
 * subset, `sent` is another request or was not served, or the copy is already recorded).
 */
export function temporalSubsetBaselineOf(
  state: Pick<RoundState, 'exchanges' | 'personaSessionOf' | 'vaultAtomReads'>,
  sent: PreparedExchange,
  answer: RecordedRoundExchange,
): PreparedExchange | null {
  const reads = state.vaultAtomReads
  if (reads.kind !== 'temporal_subset') return null
  const { persona, method, path, nth } = reads.effect
  if (answer.actorPersona !== persona || answer.method !== method || answer.path !== path)
    return null
  if (answer.status < 200 || answer.status > 299) return null
  if (state.exchanges.some(e => e.roleTag === SUBSET_BASELINE_ROLE)) return null
  if (readOrdinalOf(state.exchanges, answer) !== nth) return null
  return {
    ...sent,
    ...temporalSubsetHopOf(state, persona, reads, null),
    rawReq: { ...sent.rawReq, role: SUBSET_BASELINE_ROLE },
    hopRole: SUBSET_BASELINE_ROLE,
  }
}

/** The credential custody of one prepared hop: the lone atom on a named read, `none` on every other hop. */
export function hopVaultAtomOf(
  { vaultAtomReads: v }: Pick<RoundState, 'vaultAtomReads'>,
  hop: VaultAtomRead,
): PreparedExchange['hostCookieCustody'] {
  const named =
    v.kind === 'lone_atom' &&
    v.reads.some(r => r.persona === hop.persona && r.method === hop.method && r.path === hop.path)
  return named ? { kind: 'vault_atom', atom: v.atom } : { kind: 'none' }
}

/**
 * The round's settlement over the candidates the kernel already judged, every other one rejected as `ended` (the
 * deadline's own rejection); `null` when none of them confirmed (`ended` is then the round's result).
 */
export type StandingSettlement = (
  ended: RoundExecutionResult,
) => Promise<RoundExecutionResult | null>

/**
 * The pre-probe `observe` of a round's differential: `unsent` by the host so far, `sent` by a host-run phase, or
 * `ablated` for the round (the proof is being replayed without it). A readback the script sent itself stays `unsent`.
 */
export type PreProbeObserve = 'unsent' | 'sent' | 'ablated'

/**
 * The DB write bracket's peer replay in this round: `deferrable` (the bracket decides), `deferred` (left out),
 * `deferred_creditable` (left out, and the bracket lacked nothing else to be judged), or `required` (the proof is being replayed with it).
 */
export type BracketPeerCustody = 'deferrable' | 'deferred' | 'deferred_creditable' | 'required'

/** Fresh, empty round-scoped clock and browser-exec / websocket / proof-chain ledgers (spread into every new `RoundState`). */
export const newRoundExecLedgers = (): Pick<
  RoundState,
  | 'choreography'
  | 'hostClock'
  | 'probeAdjudication'
  | 'scriptPhase'
  | 'jarRotationListeners'
  | 'secretCustody'
  | 'wsLedger'
  | 'browserAttestations'
  | 'browserExecNonces'
  | 'nonceEgress'
  | 'webhookKeys'
  | 'webauthnMints'
  | 'deltaMints'
  | 'openWsSockets'
  | 'chain'
  | 'forgedSessions'
  | 'proveCalls'
  | 'phases'
  | 'settleSeries'
  | 'dbRowSnapshots'
  | 'postReads'
  | 'fork'
  | 'preProbeObserve'
  | 'bracketPeer'
  | 'asyncFsControlHoldMs'
  | 'vaultAtomReads'
  | 'standingSettlement'
  | 'earlierRounds'
> => ({
  choreography: newRoundChoreographyState(),
  hostClock: newRoundOrderClock(),
  probeAdjudication: null,
  scriptPhase: { kind: 'open' },
  jarRotationListeners: new Set(),
  secretCustody: [],
  wsLedger: { ordinal: 0, inputs: new Map() },
  browserAttestations: [],
  browserExecNonces: [],
  nonceEgress: { releases: [], breaches: [] },
  webhookKeys: [],
  webauthnMints: [],
  deltaMints: new Map(),
  openWsSockets: new Set(),
  chain: { kind: 'undeclared' },
  forgedSessions: newRoundForgedSessions(),
  proveCalls: [],
  phases: newRoundPhaseLedger(),
  settleSeries: [],
  dbRowSnapshots: newDbBracketLedger(),
  postReads: [],
  fork: newSharedRoundForkLedger(),
  preProbeObserve: 'unsent',
  bracketPeer: 'deferrable',
  asyncFsControlHoldMs: 0,
  vaultAtomReads: { kind: 'whole_login' },
  standingSettlement: null,
  earlierRounds: [],
})

/** The ledgers a sub-round never shares silently: each caller names its own copy (or its parent's). */
type SubRoundLedgers = Pick<
  RoundState,
  'exchanges' | 'canaries' | 'bindings' | 'browserAttestations'
>

/**
 * THE sub-round constructor: `parent` under its `own` ledgers. The causal clock, jar-rotation listeners, secret
 * custody and WebSocket ledger are the parent's objects, so the copy shares them; `seq` is a plain number that several
 * channels increment in place, so it is bridged to the parent's (a copied value would mint colliding `seq` / `x<seq>`
 * ids). Its transcript is its own, so it opens with no adjudicated probe, no phases, no choreography and its own DB brackets (a
 * parent's bracket or settlement never answers for a hop the sub-round sent, nor the reverse).
 */
export function subRoundOf(
  parent: RoundState,
  own: SubRoundLedgers,
  onCounter: (name: string) => void,
): RoundState {
  const sub: RoundState = {
    ...parent,
    ...own,
    probeAdjudication: null,
    phases: newRoundPhaseLedger(),
    choreography: {
      ...newRoundChoreographyState(),
      // The target's limiter is one for both: what the parent measured, a sub-round replays without waiting.
      measuredLimits: parent.choreography.measuredLimits,
    },
    dbRowSnapshots: newDbBracketLedger(),
    postReads: [],
  }
  Object.defineProperty(sub, 'seq', {
    get: () => parent.seq,
    set: (v: number) => {
      parent.seq = v
    },
    enumerable: true,
  })
  onCounter('coding_prove.host_clock.sub_round_shared')
  return sub
}

/**
 * Close every socket the round still holds and empty the set. Every close is attempted; close failures are
 * rethrown together afterwards (never swallowed).
 */
export function closeRoundSockets(state: Pick<RoundState, 'openWsSockets'>): void {
  const failures: unknown[] = []
  for (const socket of state.openWsSockets) {
    try {
      socket.close()
    } catch (err) {
      failures.push(err)
    }
  }
  state.openWsSockets.clear()
  if (failures.length > 0) throw new AggregateError(failures, 'round websocket close failed')
}

/**
 * c85 W0: the closed 4-arm prove outcome bound to the reject registry: `confirmed` carries its host-minted receipt id,
 * `rejected` a `RegisteredRejectCode` + `RejectWitness`. Replaces the flat `ProofScriptOutcome` at W3-DEL-a.
 */
export type RegisteredProofScriptOutcome = ProofScriptOutcomeAdt<RegisteredRejectCode>

/**
 * C93 M4: a rejected RBAC round's peer pivot whose equal-rank peer owns the round's host-bound owner canary. The proof
 * driver re-proves it as a FRESH 2-round tenancy proof with `route` / `mode` fixed for both rounds (never re-judged).
 */
export interface PeerTenancyRetarget {
  readonly route: string
  readonly mode: RolePremisePeerPivot['mode']
  readonly peerOwner: string
}

export interface RoundExecutionResult {
  readonly confirmed: boolean
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly errorClass?: ProofScriptErrorClass | undefined
  /** Set only by `settlementTransportRejection`: the transport's own code of the failed settlement send. */
  readonly sendCode?: string | undefined
  readonly hint?: string | undefined
  /** The settlement's closed typed witness family (`prove-reject-facts-types.ts`); absent: none attached yet. */
  readonly facts?: RoundRejectFacts | undefined
  /** Set only on a rejected round: why the host's tactic loop stopped (diagnostics only, never a verdict input). */
  readonly tacticLoop?: RejectedTacticLoop | undefined
  /** C74 M2: the kernel verdict's typed exchange citation (read by the rejection facts / detail, never parsed from `hint`). */
  readonly citations?: KernelCitations | undefined
  /** P48: the kernel's handle-veto collision telemetry (read by the rejection detail; never a verdict input). */
  readonly handleCollision?: KernelHandleCollision | undefined
  /** C85-W1-K1: the kernel's frozen typed UNSAT diff of the obligation a reject rests on (the rejection facts' witness). */
  readonly obligationUnsat?: ObligationUnsat<string> | undefined
  /** The kernel's typed causal primitive miss a reject rests on when no obligation leaf reports it. */
  readonly primitiveMiss?: CausalPrimitiveMiss | undefined
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
  /** `browser_csrf` rejections only: the cross-site request the round judged (a confirmation's receipt holds its own). */
  readonly navigatedTarget?: ProofNavigatedTarget | undefined
  /** A `query_differential` `true_arm_error` only: how the target answered the mutated input (`mutatedInputOf`). */
  readonly mutatedInput?: 'refused' | 'undecided' | undefined
  readonly errorLine?: number | undefined
  /** C93 M4: set only by `retargetPeerTenancy` on a rejected RBAC round (the driver launches a fresh tenancy proof). */
  readonly peerRetarget?: PeerTenancyRetarget | undefined
  /**
   * Set only by `withVaultAtomCandidates` on a rejected round 1: the lone-credential reads the driver re-proves as
   * fresh 2-round proofs, in order.
   */
  readonly vaultAtomCandidates?: readonly LoneVaultAtomReads[] | undefined
  /**
   * Set only on a rejected temporal revocation round 1: the credentials its replay needed, a proper part of the login.
   * The driver re-proves the round with host copies that carry them alone.
   */
  readonly temporalSubsetCandidate?: TemporalSubsetReads | undefined
  /**
   * The universal (`kovo-run --prove` without `<oracle>`) set settlement's typed witness: the one settled oracle, the
   * confirming `{ oracle, citedExchangeIds }` of an ambiguous round, or the rejected candidates; absent: declared oracle.
   */
  readonly witness?: UniversalSettlement | undefined
}

/** Structured reason of a typed host error raised inside a round (`undefined` for plain script errors). */
export function hostReasonCodeOf(err: unknown): string | undefined {
  if (err instanceof ProveHttpTransportError || err instanceof ProveSandboxApiMisuseError) {
    return err.reasonCode
  }
  if (err instanceof ProveWsRequestError) return `ws_${err.code}`
  if (err instanceof ExploreStateError) return err.reasonCode
  return undefined
}

const BOOLEAN_ARM_OF = {
  booleanBase: 'baseline',
  booleanTrue: 'true',
  booleanFalse: 'false',
} as const

/** The custody-bearing host mints (boolean arms, arithmetic challenges, webhook keys) a dispatched request carries. */
export function custodyMintsOf(
  state: RoundState,
  handles: ReadonlySet<string>,
): ProveCustodyMint[] {
  const out: ProveCustodyMint[] = []
  for (const handle of handles) {
    const kind = state.mints.get(handle)?.kind
    if (kind === 'mathChallenge') {
      const mc = state.mathChallenges.find(m => m.exprHandle === handle)
      if (mc) out.push({ kind: 'expression', challenge: mc.challenge })
    } else if (kind === 'webhookKey') {
      const minted = state.webhookKeys.find(k => k.key === handle)
      if (minted) out.push({ kind: 'webhook_key', challenge: minted })
    } else if (kind === 'booleanBase' || kind === 'booleanTrue' || kind === 'booleanFalse') {
      const bp = state.booleanPairs.find(b =>
        [b.baseHandle, b.trueHandle, b.falseHandle].includes(handle),
      )
      if (bp) out.push({ kind: 'boolean', arm: BOOLEAN_ARM_OF[kind], challenge: bp.challenge })
    }
  }
  return out
}

/**
 * `body` with every host-minted plaintext (canaries, arms, challenges) replaced by an empty string. Chain values are
 * target-produced, not host secrets: a host-built control replays them verbatim (blanking one would retarget it).
 */
export function blankMintedSecrets(
  body: string | undefined,
  state: RoundState,
  keep?: string,
): string | undefined {
  if (body === undefined) return undefined
  const secrets = [...state.mints.values()]
    .filter(m => m.kind !== 'chainValue')
    .map(m => m.plaintext)
    .filter(p => p.length >= 4 && p !== keep)
  return secrets.reduce((out, secret) => wireSwapMint(out, secret, ''), body)
}

/**
 * A host-minted round exchange id. One prove host and one run fact log serve every proof call of a run, and every
 * round restarts its `seq` at 0, so the id is scoped by the round's run-unique session (`r1:7@<host>`, `explore:3@<host>`), never by
 * the round number alone: two proof calls at the same round never mint the same fact-log id.
 */
export function hostMintedExchangeId(runId: string, state: RoundState, local: string): string {
  return `${runId}:${state.session}:${local}`
}

/** Blank every host-minted secret from a control body except the `keep` plaintexts (owner id, mutation canary). */
export function blankSecretsExcept(
  body: string | undefined,
  state: RoundState,
  keep: readonly string[],
): string | undefined {
  const kept = new Set(keep)
  const mints = new Map([...state.mints].filter(([, m]) => !kept.has(m.plaintext)))
  return blankMintedSecrets(body, { ...state, mints })
}

export function scrubMintedSecretsFromBody(
  body: unknown,
  state: Pick<RoundState, 'mints' | 'mathChallenges'>,
): string {
  if (typeof body !== 'string') return ''
  let out = body
  for (const entry of state.mints.values()) {
    if (entry.plaintext.length >= 4) out = wireSwapMint(out, entry.plaintext, entry.handle)
  }
  for (const mc of state.mathChallenges) {
    if (mc.expected.length >= 4 && out.includes(mc.expected)) {
      out = out.split(mc.expected).join(`[MINT_RESULT:${mc.id}]`)
    }
    if (out.includes(mc.expr)) {
      out = out.split(mc.expr).join(mc.exprHandle)
    }
  }
  return out
}

/** A tenancy kernel verdict as a round result (rejections carry the kernel's machine code + reason). */
export function tenancyVerdictResult(
  verdict: TenancyCanaryVerdict,
  probePath: string,
  exchanges: readonly RecordedRoundExchange[],
): RoundExecutionResult {
  const pathTemplate = normalizePathTemplate(probePath)
  if (!verdict.confirmed) {
    const code = machineCode('tenancy_canary_rejected', verdict.rejectedBy)
    return {
      confirmed: false,
      pathTemplate,
      failedStage: code,
      reasonCode: code,
      hint: verdict.reason,
      ...(verdict.citations ? { citations: verdict.citations } : {}),
      ...(verdict.handleCollision ? { handleCollision: verdict.handleCollision } : {}),
      ...(verdict.obligationUnsat ? { obligationUnsat: verdict.obligationUnsat } : {}),
    }
  }
  return {
    confirmed: verdict.confirmed,
    pathTemplate,
    reasonCode: machineCode('kernel_confirmed', verdict.reason),
    receipt: {
      oracle: verdict.oracleId,
      mode: verdict.mode,
      operationKey: verdict.operationKey,
      evidence: verdict.evidence,
      exchangeIds: exchanges.map(e => e.exchangeId),
    },
  }
}

/**
 * RACE-ENDPOINT-ATTRIBUTION: the exchange a round's finding is attributed to: the round's probe anchor (its `probe`
 * slot, a phase block's included, else a tag-free settlement's adjudicated probe: `prove-round-probe.ts`), else the
 * first `parallel` race arm (the raced operation, never its `afterRead` readback), else a disclosure's first `exposure`
 * arm when it was served (never the anonymous control the host replays after it), else the last recorded exchange.
 * Several `probe` tags attribute it to none (`undefined`).
 */
export function roundProbeOf<
  E extends { readonly exchangeId: string; readonly roleTag?: string; readonly status?: number },
>(round: RoundProbeSource<E>): E | undefined {
  const anchor = roundProbeAnchorOf(round)
  if (anchor.kind === 'ambiguous') return undefined
  if (anchor.kind !== 'none') return anchor.exchange
  const raced = round.exchanges.find(e => e.roleTag === 'parallel')
  if (raced !== undefined) return raced
  // The settlement judges the first exposure: a later one never stands in for a refused first.
  const exposure = round.exchanges.find(e => e.roleTag === 'exposure')
  if (exposure !== undefined && outcomeIsOk(foldStatus(exposure.status))) return exposure
  return round.exchanges.at(-1)
}

export function inferPathTemplate(
  input: ProofScriptInput,
  round: RoundProbeSource<RecordedRoundExchange>,
): string | undefined {
  const raw = input.targetPath ?? roundProbeOf(round)?.path
  return raw ? normalizePathTemplate(raw) : undefined
}
