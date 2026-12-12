/**
 * Prove-host core (`layer: verify`): the run-scoped, immutable host configuration every round sibling module
 * (dispatch, mints, settlement, sandbox) reads, plus the persona / oracle-routing lookups over it.
 */
import type {
  ProofScriptOutcome,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../../core/ports/kovo-scan-runtime.ts'
import type {
  BoundKernel,
  IntraTenantRbacInput,
  IntraTenantRbacVerdict,
} from '../../kernel/index.ts'
import { defaultHostMintedOracle, type HostMintedOracle } from '../../proof-receipt.ts'
import type { OriginQuiesceLeaseSnapshot } from '../../boundary/transport/origin-quiesce-barrier.ts'
import type { ProveExchangeStamper } from './prove-exchange-custody.ts'
import {
  DEFAULT_PROVE_DIALECTS_CATALOG,
  type ProveDialectsCatalog,
} from './prove-dialects-catalog.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import { declaredPersonaRank } from './prove-persona-privilege.ts'
import type {
  CodingProveRejection,
  RecordedProveExchange as RecordedRoundExchange,
} from './prove-rejection-diagnostics.ts'
import {
  FS_SENTINEL_LOCK_KEY,
  type ProveEvidenceBinding,
  type ProveFsSentinelPort,
  type ProveOobCustodyPort,
  type ProveRoleWitnessPort,
  type ProveSessionEnd,
} from './prove-host-ports.ts'
import { provePriorRunGrants } from './prove-prior-run-grants.ts'
import type { ProveBrowserPort } from './prove-browser.ts'
import type { ProveCorsReadPort } from './prove-cors-browser-witness.ts'
import type { ProveRoundQuiesceOf } from './prove-round-quiesce.ts'
import type { ProveRoundClock, QueueWaitCredit } from './prove-realm-microtasks.ts'
import { resolveKernelVulnClass, type ProveOracleRoute } from './prove-oracle-routing.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import type { CodingProveWsSend } from './prove-ws-external.ts'

export interface CodingProvePersonaInfo {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
  /** Operator / vault-attested credential identity (never a secret); absent => only broker wire attestations count. */
  readonly credentialFingerprint?: string | null
  /**
   * The grant's host-attested seed canary markers this persona owns (`seedHostMintLedgerFromGrant` admissions only);
   * absent => the persona seeded none. Read-mode tenancy settlement binds one as a `victim_seed` mint.
   */
  readonly seedMarkers?: readonly string[]
  /**
   * The operator-declared persona `roleLabel`, already sanitized by the host (`personaLabelOf`: persona secrets,
   * credential shapes and host canary markers redacted); absent / `null` => no label. Informational only.
   */
  readonly label?: string | null
}

/** One host-verified source guard anchor (`kovo-run --prove --guard-anchor <relPath:line> --guard-scope <scope>`). */
export type ProveGuardAnchorVerdict =
  | {
      readonly verified: true
      readonly file: string
      readonly line: number
      readonly symbol: string
      readonly requiredRole: string
      readonly guardPattern: string
    }
  | { readonly verified: false; readonly reason: string }

/**
 * Auto-resolution of an operation's white-box route guard (no `--guard-anchor`): the policy model's verified premise
 * site, re-verified by the same AST verifier (`verify`), so it binds only a guard with a resolved deny-exit body.
 */
export type ProveGuardAnchorResolution =
  | {
      readonly kind: 'resolved'
      /** The `relPath:line` anchor the verifier accepted. */
      readonly anchor: string
      readonly verdict: Extract<ProveGuardAnchorVerdict, { verified: true }>
    }
  | { readonly kind: 'unresolved'; readonly reason: string }

/**
 * Source guard-anchor verifier the RBAC settlement binds `--guard-anchor` / `kovo.bind({ guardAnchor })` through, and
 * auto-resolves the probe operation's verified route guard with when neither names one (injected: `verify` never
 * imports the `discovery` AST verifier). `unavailable` (no mounted source repo) fails every anchored round closed.
 */
/**
 * The run's white-box source checkout for host AST witnesses (e.g. the signed-URL mint handler): `mounted` reads under
 * `repoRoot`; `unavailable` (black-box run, no lab workspace) fails every source-attested settlement closed.
 */
export type ProveSourceRepoPort =
  | { readonly kind: 'mounted'; readonly repoRoot: string }
  | { readonly kind: 'unavailable'; readonly reason: string }

export type ProveGuardAnchorPort =
  | {
      readonly kind: 'mounted'
      readonly verify: (input: {
        readonly anchor: string
        readonly operationKey: string
        readonly scope: 'target' | 'sibling'
      }) => ProveGuardAnchorVerdict
      readonly resolve: (input: { readonly operationKey: string }) => ProveGuardAnchorResolution
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * The run's broker-proxied rendered browser (`kovo.browser`); `unavailable` => every call fails closed. A round opens it
 * `forRound` on the round's own quiesce admission (required), so no page subrequest of a round enters the broker on a
 * foreign per-hop lease and parks behind the round's exclusive origin hold.
 */
export type ProveBrowserBinding =
  | {
      readonly kind: 'bound'
      readonly forRound: (quiesceOf: ProveRoundQuiesceOf) => ProveBrowserPort
      /** Persona-scoped real Chromium cross-origin read (`header_contract` CORS browser witness). */
      readonly crossOriginRead: ProveCorsReadPort
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** The run's brokered WebSocket port (`kovo.ws`); `unavailable` => every call fails closed. */
export type ProveWebsocketPort =
  | { readonly kind: 'bound'; readonly send: CodingProveWsSend }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * Kernel-Input Snapshot tap on every host RBAC kernel evaluation (`bound`: the run's KIS store, so the lead tap's
 * `premise_gap` admission replays the rejected round's exact kernel input); `unavailable` => no snapshot is kept.
 */
export type ProveKernelSnapshotPort =
  | {
      readonly kind: 'bound'
      readonly onRbacKernel: (input: IntraTenantRbacInput, verdict: IntraTenantRbacVerdict) => void
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * C47-MWPI W1-S3a: the run's ONE origin quiesce barrier as the prove host sees it. A proof round's first hop on an
 * origin `acquire`s an `EXCLUSIVE_PROVE` lease (waiting out foreign in-flight mutations, so concurrent rounds on one
 * origin serialize); every later hop of that round on the origin carries the token (`RuntimeHttpRequest.leaseToken`)
 * and re-enters the hold. `release` (round end) first retires the lease's own hops still in flight — a round that
 * timed out / aborted past its drain grace — as an uncertain epoch (`retireUncertainEpoch`), then closes the window.
 * Explore hops never lease here: the transport admits each on its own per-hop barrier lease. `unavailable` => proof
 * rounds run unleased (counted per hop); the fact-log quiesce proof still gates settlement.
 */
export type ProveOriginQuiescePort =
  | {
      readonly kind: 'bound'
      readonly acquire: (origin: string, signal: AbortSignal) => Promise<string>
      readonly release: (leaseToken: string) => OriginQuiesceLeaseSnapshot
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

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
    req: RuntimeHttpRequest,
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
  readonly defaultRoundTimeoutMs?: number
  readonly onCounter?: (name: string, delta?: number) => void
  /** Structured round rejection (codes + host exchange ids only) for the run's lead tap. */
  readonly onRejected?: (rejection: CodingProveRejection) => void
  /** Every settled proof-script verdict + its probe-tagged (else last) decisive host exchange id (coverage tap). */
  readonly onOutcome?: (outcome: ProofScriptOutcome, probeExchangeId: string | null) => void
  /** Brokered WebSocket port (runtime `sendWebsocket`); `unavailable` => `kovo.ws` fails closed. */
  readonly sendWebsocket: ProveWebsocketPort
  /** Round-end session-jar disposal (`NO_SESSION_JARS` when the transport owns every jar). */
  readonly endSession: ProveSessionEnd
  /** The run's broker-proxied rendered browser (`kovo.browser`); `unavailable` => every call fails closed. */
  readonly browserPort: ProveBrowserBinding
  /** Host OOB custody: real broker canaries for `kovo.mint('oobCanary')` + fact-log OOB events (`unavailable` => none). */
  readonly oobCustody: ProveOobCustodyPort
  /** Host source guard-anchor verifier (`mounted` over the run's repo) for `--guard-anchor` RBAC premises. */
  readonly guardAnchors: ProveGuardAnchorPort
  /** Host source checkout for AST-attested premises (`unavailable` => source-attested settlements fail closed). */
  readonly sourceRepo: ProveSourceRepoPort
  /** Kernel-Input Snapshot tap for host RBAC kernel evaluations (`unavailable` => none persisted). */
  readonly kernelSnapshots: ProveKernelSnapshotPort
  /** The run's origin quiesce barrier: proof rounds hold an exclusive lease per origin they touch. */
  readonly originQuiesce: ProveOriginQuiescePort
  /** Where `kovo.mint('fsSentinel')` plants (`mounted_lab` lab mount, `host_local_tmp`, or `unavailable` => refused). */
  readonly fsSentinels: ProveFsSentinelPort
}

/** One round session's lease on one origin: the pending acquisition, then its token (released at round end). */
interface RoundQuiesceHold {
  readonly pending: Promise<string>
  settled: string | null
}

/** The run-scoped host configuration shared by every round (immutable after construction). */
export interface ProveHostCore {
  readonly runId: string
  readonly targetOrigin: string
  readonly allowedOrigins: ReadonlySet<string>
  readonly sendFn: CodingProveHostOptions['send']
  readonly browser: ProveBrowserBinding
  readonly oobCustody: ProveOobCustodyPort
  readonly guardAnchors: ProveGuardAnchorPort
  readonly sourceRepo: ProveSourceRepoPort
  readonly kernelSnapshots: ProveKernelSnapshotPort
  readonly personaMap: ReadonlyMap<string, CodingProvePersonaInfo>
  readonly evidence: ProveEvidenceBinding
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly kernel: BoundKernel
  /** The registry-derived dialect catalog (`DEFAULT_PROVE_DIALECTS_CATALOG`). */
  readonly catalog: ProveDialectsCatalog
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
  readonly originQuiesce: ProveOriginQuiescePort
  /** Live round leases: round session -> origin -> hold (entries dropped at round end, so bounded by live rounds). */
  readonly roundLeases: Map<string, Map<string, RoundQuiesceHold>>
  /** Round sessions whose window settled `foreign_mutations_in_window` (taken at round end, bounded by live rounds). */
  readonly quietWindowRaces: Set<string>
  readonly fsSentinels: ProveFsSentinelPort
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
  readonly wire: {
    readonly byteBodies: boolean
    readonly endSession: ProveSessionEnd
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
  return {
    runId: opts.runId,
    targetOrigin,
    allowedOrigins: allowedSet,
    sendFn: opts.send,
    browser: opts.browserPort,
    oobCustody: opts.oobCustody,
    guardAnchors: opts.guardAnchors,
    sourceRepo: opts.sourceRepo,
    kernelSnapshots: opts.kernelSnapshots,
    wire: { byteBodies: opts.send.byteBodies === true, endSession: opts.endSession },
    personaMap: new Map(opts.personas.map(p => [p.id, p])),
    evidence: opts.evidence,
    roleWitnesses: opts.getRoleDenialWitnesses,
    kernel: opts.kernel,
    catalog: DEFAULT_PROVE_DIALECTS_CATALOG,
    onCounter: opts.onCounter,
    originQuiesce: opts.originQuiesce,
    roundLeases: new Map(),
    quietWindowRaces: new Set(),
    fsSentinels: opts.fsSentinels,
    fsSentinelHolds: new Map(),
    mintOracle: defaultHostMintedOracle,
    attestedCredentials: new Map(),
    ws: opts.sendWebsocket,
  }
}

/** True when `oracle` settles via the route table, a registered v8 family, or a kernel single-hop spec. */
export function isRoutableOracle(
  core: ProveHostCore,
  oracle: string,
  route: ProveOracleRoute | null,
): boolean {
  if (route) return true
  if (core.kernel.terminalOracles.listRegisteredV8Families().some(f => f === oracle)) return true
  return kernelVulnClassOf(core, oracle) !== null
}

export function kernelVulnClassOf(core: ProveHostCore, oracle: string): string | null {
  const specs = core.kernel.terminalOracles
  return resolveKernelVulnClass(oracle, vc => specs.resolveOracleSpec({ vulnClass: vc }) !== null)
}

/**
 * Configured persona metadata. Unconfigured ids are never treated as authenticated: an unauthenticated
 * alias or unknown id classifies as unauthenticated with no tenant/role (no label inference).
 */
export function personaInfoOf(core: ProveHostCore, persona: string): CodingProvePersonaInfo {
  const known = core.personaMap.get(persona) ?? core.personaMap.get(canonicalPersonaId(persona))
  if (known) return known
  return { id: persona, tenant: null, role: null, authenticated: false }
}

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

/** R305-GRANT-01: run-wide fact-log exchanges outside this round (sibling workers' grants) for the kernel veto. */
export function priorRunGrantsOf(
  core: ProveHostCore,
  exchanges: readonly RecordedRoundExchange[],
): ReturnType<typeof provePriorRunGrants> {
  return provePriorRunGrants(core.evidence, exchanges, {
    personaInfoOf: p => personaInfoOf(core, p),
    credentialFingerprintOf: p => credentialFingerprintOf(core, p),
  })
}

/** URL syntax (absolute URL, origin-relative `/path`, or the `'METHOD /path'` verb form) in a persona slot. */
function isUrlShaped(value: string): boolean {
  const v = value.trim()
  const target = v.split(/\s+/).at(-1) ?? v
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
}

/**
 * The `kovo.personas` view: every configured persona with its declared role rank, then the unauthenticated
 * `anonymous` entry LAST (so `kovo.personas[0..1]` stay the configured pair and `.find(p => p.authenticated)`
 * loops never pick it). A run that configures `anonymous` itself keeps its own entry.
 */
export function sandboxPersonasOf(core: ProveHostCore): readonly SandboxPersonaView[] {
  return sandboxPersonaViews(core.personaMap.values())
}

/** The ONE persona view projection: `kovo.personas` and the run-shared plane's `personas.json` both render it. */
export function sandboxPersonaViews(
  personas: Iterable<CodingProvePersonaInfo>,
): readonly SandboxPersonaView[] {
  const configured = [...personas].map(p => {
    return {
      id: p.id,
      tenant: p.tenant,
      role: p.role,
      authenticated: p.authenticated,
      rank: declaredPersonaRank(p),
      label: p.label ?? null,
    }
  })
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
    },
  ]
}

/** Fail closed before dispatch: only configured personas or unauthenticated aliases go on the wire. */
export function dispatchPersonaOf(core: ProveHostCore, persona: string): string {
  if (core.personaMap.has(persona)) return persona
  const canonical = canonicalPersonaId(persona)
  if (canonical === ANONYMOUS_PERSONA || core.personaMap.has(canonical)) return canonical
  core.onCounter?.('coding_prove.unknown_persona_refused')
  const valid = [...new Set([...core.personaMap.keys(), ANONYMOUS_PERSONA])].sort()
  if (isUrlShaped(persona)) {
    // `kovo.get(url, persona)`: the url sits in the persona slot — name the swap, not just the unknown id.
    core.onCounter?.('coding_prove.persona_url_swapped')
    throw new ProveSandboxApiMisuseError(
      `unknown_persona: "${persona}" is a url, not a persona — (url, persona) arguments are swapped; the persona ` +
        `comes FIRST (valid: ${valid.join(', ')})`,
      `kovo.get(persona, url, opts?) | kovo.http(persona, { url, method }) with persona in [${valid.join(', ')}]`,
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
export async function roundQuiesceLeaseOf(
  core: ProveHostCore,
  round: { readonly session: string; readonly clock: ProveRoundClock },
  origin: string,
  signal: AbortSignal,
): Promise<string | null> {
  const { session } = round
  // The round's sentinel-lock hold (requested at round open) is always taken BEFORE any origin lease: one global
  // acquisition order, so a sentinel round can never deadlock against another round's exclusive origin hold.
  const fsHold = core.fsSentinelHolds.get(session)
  if (fsHold) await untilGrantedOrAborted(fsHold, signal)
  const port = core.originQuiesce
  if (port.kind === 'unavailable') {
    core.onCounter?.('coding_prove.quiesce.unbound_hop')
    return Promise.resolve(null)
  }
  let origins = core.roundLeases.get(session)
  if (!origins) core.roundLeases.set(session, (origins = new Map()))
  const existing = origins.get(origin)
  if (existing) return existing.pending
  core.onCounter?.('coding_prove.quiesce.lease_requested')
  const queued = round.clock.holdForQueueWait()
  const pending = port
    .acquire(origin, signal)
    .finally(() => countQueueWaitCredit(core, queued()))
    .then(token => (hold.settled = token))
  const hold: RoundQuiesceHold = { pending, settled: null }
  origins.set(origin, hold)
  return pending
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
 * Round end (after the round drained and its `kovo.defer` / sentinel-tree cleanups ran): release the session's
 * sentinel-lock hold (granted or still pending) and every origin lease it holds, its window telemetry counted.
 */
export function releaseRoundQuiesce(core: ProveHostCore, session: string): void {
  const fsHold = core.fsSentinelHolds.get(session)
  core.fsSentinelHolds.delete(session)
  if (fsHold) void fsHold.then(release => release())
  const origins = core.roundLeases.get(session)
  core.roundLeases.delete(session)
  for (const hold of origins?.values() ?? []) {
    if (hold.settled !== null) settleRoundLease(core, hold.settled)
    else {
      void hold.pending.then(
        token => settleRoundLease(core, token),
        () => core.onCounter?.('coding_prove.quiesce.lease_unacquired'),
      )
    }
  }
}

function settleRoundLease(core: ProveHostCore, leaseToken: string): void {
  const port = core.originQuiesce
  if (port.kind !== 'bound') return
  let window: OriginQuiesceLeaseSnapshot
  try {
    window = port.release(leaseToken)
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
