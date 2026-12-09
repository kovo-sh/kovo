/**
 * Prove-host core (`layer: verify`): the run-scoped, immutable host configuration every round sibling module
 * (dispatch, mints, settlement, sandbox) reads, plus the persona / oracle-routing lookups over it.
 */
import { createHash } from 'node:crypto'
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
import type { ProveExchangeStamper } from './prove-exchange-custody.ts'
import {
  DEFAULT_PROVE_DIALECTS_CATALOG,
  type ProveDialectsCatalog,
} from './prove-dialects-catalog.ts'
import { RouteFamilyRwLock } from './route-family-lock.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import type {
  CodingProveRejection,
  RecordedProveExchange as RecordedRoundExchange,
} from './prove-rejection-diagnostics.ts'
import type {
  ProveEvidenceBinding,
  ProveOobCustodyPort,
  ProveRoleWitnessPort,
  ProveSessionEnd,
} from './prove-host-ports.ts'
import { provePriorRunGrants } from './prove-prior-run-grants.ts'
import type { ProveBrowserPort } from './prove-browser.ts'
import { resolveKernelVulnClass, type ProveOracleRoute } from './prove-oracle-routing.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import type { CodingProveWsSend } from './prove-ws-external.ts'

export interface CodingProvePersonaInfo {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
  readonly credentialFingerprint?: string | null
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

/** The run's broker-proxied rendered browser (`kovo.browser`); `unavailable` => every call fails closed. */
export type ProveBrowserBinding =
  | { readonly kind: 'bound'; readonly port: ProveBrowserPort }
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
  readonly catalog?: ProveDialectsCatalog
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
  /** Kernel-Input Snapshot tap for host RBAC kernel evaluations (`unavailable` => none persisted). */
  readonly kernelSnapshots: ProveKernelSnapshotPort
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
  readonly kernelSnapshots: ProveKernelSnapshotPort
  readonly personaMap: ReadonlyMap<string, CodingProvePersonaInfo>
  readonly evidence: ProveEvidenceBinding
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly kernel: BoundKernel
  readonly catalog: ProveDialectsCatalog
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
  readonly rwLock: RouteFamilyRwLock
  /** The process host oracle `verifyFinding` custody verifies against (never a private, unverifiable instance). */
  readonly mintOracle: HostMintedOracle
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
    kernelSnapshots: opts.kernelSnapshots,
    wire: { byteBodies: opts.send.byteBodies === true, endSession: opts.endSession },
    personaMap: new Map(opts.personas.map(p => [p.id, p])),
    evidence: opts.evidence,
    roleWitnesses: opts.getRoleDenialWitnesses,
    kernel: opts.kernel,
    catalog: opts.catalog ?? DEFAULT_PROVE_DIALECTS_CATALOG,
    onCounter: opts.onCounter,
    rwLock: new RouteFamilyRwLock(),
    mintOracle: defaultHostMintedOracle,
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

/** The host's per-persona credential identity (configured, else run-scoped), shared by round + witness exchanges. */
export function credentialFingerprintOf(core: ProveHostCore, persona: string): string | null {
  const pInfo = personaInfoOf(core, persona)
  if (pInfo.credentialFingerprint) return pInfo.credentialFingerprint
  if (!pInfo.authenticated) return null
  return createHash('sha256').update(`${core.runId}:${persona}`).digest('hex').slice(0, 24)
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

/** Fail closed before dispatch: only configured personas or unauthenticated aliases go on the wire. */
export function dispatchPersonaOf(core: ProveHostCore, persona: string): string {
  if (core.personaMap.has(persona)) return persona
  const canonical = canonicalPersonaId(persona)
  if (canonical === ANONYMOUS_PERSONA || core.personaMap.has(canonical)) return canonical
  core.onCounter?.('coding_prove.unknown_persona_refused')
  const valid = [...new Set([...core.personaMap.keys(), ANONYMOUS_PERSONA])].sort()
  throw new ProveSandboxApiMisuseError(
    `unknown_persona: "${persona}" is not a configured run persona (valid: ${valid.join(', ')})`,
    `kovo.http(persona, req) with persona in [${valid.join(', ')}]`,
    'unknown_persona',
  )
}
