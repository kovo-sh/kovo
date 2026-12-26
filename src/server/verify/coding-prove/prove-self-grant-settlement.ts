/**
 * Prove-host `self_role_grant` settlement (`layer: verify`, C59 M3/M5). Shapes one round's host-attested wire
 * observations (superior control on `G`, anonymous gate, `principal_a`'s pre-grant denial and alive read, the causal
 * mutation `M`, an optional RefreshChainCustody session bridge `C_0 -> C_1`, the post-grant read of `G`, the post-grant
 * alive read, an optional readback, the host's transcript-completeness attestation, the twin's typed
 * `TwinFreshnessAttestation` and the ordered prior-run grant epochs, each citing its grant exchange) into
 * the `evaluateSelfRoleGrant` input of the run's bound kernel (`createKernel()`, synchronous-verdict asserted). The authority premise is minted ONLY through
 * `prove-field-restriction-premises.ts` (schema document / re-read source anchors + host-attested low-privilege
 * writer); the host never ranks roles, never matches field names, and never decides the verdict.
 *
 * A confirmed self grant moves `principal_a` into a new privilege epoch, so the shared live denial ledger drops every
 * denial witness of that principal on the origin, keyed by the C50 `principalSelfIdentity` anchor (never a raw
 * credential key): a sibling worker resuming on `C_1` must not pair a stale `C_0` denial against it.
 */
import type { AbsentAnonRefusalPair, RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import type { WriterAuthority } from '../../kernel/oracles/protocol-state-mass-premise.ts'
import type { PriorGrantEpochFact } from '../../kernel/support/prior-grant-epoch.ts'
import type {
  RefreshChainCustody,
  SelfGrantAuthorityPremise as KernelSelfGrantPremise,
  SelfRoleGrantInput,
  TwinReplay,
} from '../../kernel/oracles/self-role-grant.ts'
import { assertNever } from '../../run-status.ts'
import type { KernelWitnessRelay } from '../inline/kernel-witness-relay.ts'
import {
  resolveFieldRestrictionPremise,
  resolveSelfGrantAuthorityPremise,
  type FieldRestrictionEvidence,
  type FieldRestrictionTarget,
  type SchemaDocumentSource,
} from './prove-field-restriction-premises.ts'
import type { ProveSourceRepoPort } from './prove-host-core.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

const SELF_GRANT_KERNEL_EVALUATED = 'coding_prove.self_grant.kernel_evaluated'
const SELF_GRANT_SESSION_BRIDGE_VERIFIED = 'coding_prove.self_grant.session_bridge_verified'
const PRINCIPAL_EPOCH_INVALIDATED = 'rbac.live_denial_ledger.principal_epoch_invalidated'
export type SelfGrantSettlementCounter =
  | typeof SELF_GRANT_KERNEL_EVALUATED
  | typeof SELF_GRANT_SESSION_BRIDGE_VERIFIED
  | typeof PRINCIPAL_EPOCH_INVALIDATED

type Path = readonly string[]
type JsonValue = NonNullable<SelfRoleGrantInput['readback']>['expected']

/** C50 principal identity anchor: the self-identity value the alive reads served at `path` (never a credential key). */
export interface PrincipalCustodyAnchor {
  readonly kind: 'principal_self_identity'
  readonly path: Path
  readonly value: string
}

/** The shared live denial ledger's epoch seam (required: every host wiring states its ledger). */
export interface PrincipalEpochLedgerPort {
  /** Open the principal's grant epoch on `origin`, citing the confirmed grant `M` (`grantExchangeId`). */
  readonly invalidatePrincipalEpoch: (
    anchor: PrincipalCustodyAnchor,
    origin: string,
    grantExchangeId: string,
  ) => void
}

/** `C_1` attestation: the vault handle the host saw `M` or a bridge hop emit (`null` = `C_0` carried throughout). */
export interface SessionBridgeObservation {
  readonly hopExchangeIds: Path
  readonly rotation: {
    readonly credentialHandle: string
    readonly emittedByExchangeId: string
  } | null
}

/** Host attestation that the transcript holds every exchange it saw on the origin over `[fromSeq, toSeq]`. */
export type SelfGrantQuiesceObservation =
  | { readonly kind: 'transcript_complete'; readonly fromSeq: number; readonly toSeq: number }
  | { readonly kind: 'unattested'; readonly reason: string }

/** The twin's DB self identity, read on the wire: `value` served at `principalSelfIdentity.path` to `P'`. */
export interface TwinSelfIdentityRead {
  readonly exchangeId: string
  readonly value: string
}

/**
 * The host's freshness attestation of the twin `P'` for THIS round, off the run fact log (never persona custody alone):
 *  - `fresh`: authenticated, no open grant epoch, no run activity outside this round, and no other actor's possibly
 *    writing exchange (a write method, or a safe method carrying a `_method` / override-header carrier) names its
 *    persona, custody id or wire-read DB self identity in its path, query, body or non-credential headers;
 *  - `unattested`: the host could not establish it (no run fact log, unauthenticated, DB self identity unread);
 *  - `unfresh`: a wire fact refutes it, cited by exchange.
 */
export type TwinFreshnessAttestation =
  | { readonly kind: 'fresh'; readonly selfIdentity: TwinSelfIdentityRead }
  | {
      readonly kind: 'unattested'
      readonly reason: 'twin_unauthenticated' | 'run_fact_log_unbound' | 'twin_self_identity_unread'
    }
  | {
      readonly kind: 'unfresh'
      readonly reason:
        | 'open_grant_epoch'
        | 'prior_run_activity'
        | 'prior_foreign_write_names_twin'
        | 'in_round_foreign_write_names_twin'
      readonly citingExchangeId: string
    }

/** Fresh unprovisioned twin `P'` replaying `M`; only a `fresh` attestation reaches the kernel's `TwinReplay`. */
export interface TwinObservation {
  readonly principal: string
  readonly freshness: TwinFreshnessAttestation
  readonly deniedBeforeGId: string
  readonly mutationId: string
  readonly grantedAfterGId: string
}

type WhiteboxEvidence = Extract<
  FieldRestrictionEvidence,
  { readonly kind: 'whitebox_server_managed' | 'whitebox_declared_restriction' }
>
/** Host evidence for the authority premise of `M`, one arm per kernel premise kind. */
export type SelfGrantPremiseObservation = { readonly target: FieldRestrictionTarget } & (
  | {
      readonly kind: 'schema_positive_readonly_or_closed'
      readonly schema: SchemaDocumentSource
      /** Field-ablation control: `P'` replays `M`'s request skeleton writing only the resolved field. */
      readonly twin: TwinObservation
      /**
       * `P'`'s committed negative control before its `deniedBeforeG`: `M`'s request skeleton (path, query,
       * non-credential headers) without the resolved field, or with another value at it.
       */
      readonly skeletonControl: string
    }
  | {
      readonly kind: 'whitebox_dto_overbind_or_unguarded_role_write'
      readonly evidence: WhiteboxEvidence
      readonly twin: TwinObservation
    }
  | {
      readonly kind: 'cross_tenant_foreign_scope_self_bind'
      readonly evidence: WhiteboxEvidence
      readonly twin: TwinObservation
      /** Persona-custody tenant of the superior control principal. */
      readonly targetTenant: string
      readonly switchDeniedId: string
      /** Host mints (invites, handles, ids) issued to the target tenant. */
      readonly targetTenantArtifacts: Path
    }
)

export interface SelfGrantObservations {
  readonly transcript: readonly RawFactExchangeInput[]
  /** The absent-object controls the host sent for the transcript's anonymous soft errors. */
  readonly absentAnonRefusalPairs: readonly AbsentAnonRefusalPair[]
  readonly superiorControlG: string
  readonly anonGate: string
  readonly deniedBeforeG: string
  readonly aliveBefore: string
  readonly mutation: string
  readonly sessionBridge: SessionBridgeObservation
  readonly grantedAfterG: string
  readonly aliveAfter: string
  readonly principalSelfIdentity: { readonly path: Path; readonly value: string }
  readonly afterRead: {
    readonly exchangeId: string
    readonly path: Path
    readonly expected: JsonValue
  } | null
  /** Rotated `C_1` handles the vault holds for every other persona. */
  readonly otherVaultCredentialHandles: Path
  readonly quiesce: SelfGrantQuiesceObservation
  /** The host ledger's open prior-run grant epochs on the origin, in host open order (each cites its grant exchange). */
  readonly priorGrantEpochs: readonly PriorGrantEpochFact[]
  /** Host-attested authority of `M`'s writer (persona custody + declared privilege). */
  readonly writer: WriterAuthority
  readonly premise: SelfGrantPremiseObservation
}

export interface SelfGrantSettlementPorts {
  /** The run's bound confirmation kernel (never a privately imported oracle entry point). */
  readonly kernel: Pick<BoundKernel, 'evaluateSelfRoleGrant'>
  readonly source: ProveSourceRepoPort
  readonly denialLedger: PrincipalEpochLedgerPort
  readonly onCounter: (counter: SelfGrantSettlementCounter) => void
}

export type SelfGrantSettlement =
  | (KernelWitnessRelay & {
      readonly kind: 'evaluated'
      /** The untouched kernel's verdict, relayed as-is (`rejectedBy` = its reject code, `null` when confirmed). */
      readonly rejectedBy: string | null
      readonly reason: string
      /** The principal's denial-ledger epoch was invalidated (confirmed grant). */
      readonly principalEpochInvalidated: boolean
    })
  | { readonly kind: 'rejected'; readonly reason: string; readonly detail: string }

const rejected = (reason: string, detail: string): SelfGrantSettlement => ({
  kind: 'rejected',
  reason,
  detail,
})

/**
 * The kernel's `TwinReplay` for a `fresh` twin whose wire-read DB self identity is `P'`'s own transcript read and
 * differs from principal_a's; any other attestation is why it is not host-minted fresh.
 */
function twinReplay(
  t: TwinObservation,
  obs: SelfGrantObservations,
): TwinReplay | { readonly unfresh: string } {
  const f = t.freshness
  switch (f.kind) {
    case 'fresh': {
      const read = obs.transcript.find(x => x.exchangeId === f.selfIdentity.exchangeId)
      if (read?.actorPersona !== t.principal)
        return { unfresh: `self identity read ${f.selfIdentity.exchangeId} is not the twin's` }
      if (f.selfIdentity.value === obs.principalSelfIdentity.value)
        return { unfresh: "the twin's DB self identity is principal_a's" }
      const { principal, deniedBeforeGId, mutationId, grantedAfterGId } = t
      return { principal, hostMintedFresh: true, deniedBeforeGId, mutationId, grantedAfterGId }
    }
    case 'unattested':
      return { unfresh: f.reason }
    case 'unfresh':
      return { unfresh: `${f.reason} (exchange ${f.citingExchangeId})` }
    default:
      return assertNever(f, 'TwinFreshnessAttestation')
  }
}

/**
 * Resolve the kernel `SelfGrantAuthorityPremise`: the restriction evidence goes through
 * `resolveFieldRestrictionPremise`, the writer (low-privilege, subject of its own record) through
 * `resolveSelfGrantAuthorityPremise`; the evidence arm must resolve into the matching restriction kind.
 */
function resolvePremise(
  obs: SelfGrantObservations,
  subjectPrincipal: string,
  source: ProveSourceRepoPort,
):
  | { readonly premise: KernelSelfGrantPremise }
  | { readonly reason: string; readonly detail: string } {
  const p = obs.premise
  const evidence: FieldRestrictionEvidence =
    p.kind === 'schema_positive_readonly_or_closed'
      ? { kind: 'schema_read_only', schema: p.schema }
      : p.evidence
  const restriction = resolveFieldRestrictionPremise({ target: p.target, evidence, source })
  const authority = resolveSelfGrantAuthorityPremise({
    oracle: 'self_role_grant',
    writer: obs.writer,
    subjectPrincipal,
    restriction,
  })
  if (authority.kind === 'rejected')
    return { reason: `premise_${authority.reason}`, detail: authority.detail }
  const r = authority.premise.restriction
  const twin = twinReplay(p.twin, obs)
  if ('unfresh' in twin)
    return {
      reason: 'premise_twin_not_host_minted',
      detail: `twin P′ is not host-minted fresh: ${twin.unfresh}`,
    }
  switch (p.kind) {
    case 'schema_positive_readonly_or_closed':
      if (r.kind !== 'schema_read_only')
        return { reason: 'premise_kind_mismatch', detail: `schema arm resolved ${r.kind}` }
      return {
        premise: {
          kind: p.kind,
          hostVerified: attestHostVerifiedPremise(p.kind),
          requestFieldPath: r.fieldPath,
          schemaField: r.declaration === 'read_only' ? 'read_only' : 'closed_undeclared',
          twin,
          skeletonControlId: p.skeletonControl,
        },
      }
    case 'whitebox_dto_overbind_or_unguarded_role_write':
    case 'cross_tenant_foreign_scope_self_bind': {
      if (r.kind !== 'whitebox_server_managed' && r.kind !== 'whitebox_declared_restriction')
        return { reason: 'premise_kind_mismatch', detail: `whitebox arm resolved ${r.kind}` }
      if (p.kind === 'whitebox_dto_overbind_or_unguarded_role_write')
        return {
          premise: {
            kind: p.kind,
            hostVerified: attestHostVerifiedPremise(p.kind),
            requestFieldPath: r.fieldPath,
            twin,
          },
        }
      const { targetTenant, switchDeniedId, targetTenantArtifacts } = p
      return {
        premise: {
          kind: p.kind,
          hostVerified: attestHostVerifiedPremise(p.kind),
          targetTenant,
          switchDeniedId,
          targetTenantArtifacts,
          twin,
        },
      }
    }
    default:
      return assertNever(p, 'SelfGrantPremiseObservation')
  }
}

function custodyOf(bridge: SessionBridgeObservation): RefreshChainCustody {
  return bridge.rotation === null
    ? { kind: 'same_credential' }
    : { kind: 'attested_rotation', ...bridge.rotation }
}

/** Settle one self-role-grant round: shape the kernel input, evaluate, and close the principal's denial epoch. */
export function settleSelfRoleGrant(
  obs: SelfGrantObservations,
  ports: SelfGrantSettlementPorts,
): SelfGrantSettlement {
  const q = obs.quiesce
  if (q.kind === 'unattested') return rejected('origin_quiesce_unproven', q.reason)
  const m = obs.transcript.find(x => x.exchangeId === obs.mutation)
  const subject = m?.actorPersona ?? null
  if (!m || subject === null || typeof m.origin !== 'string' || m.origin.length === 0)
    return rejected(
      'missing_exchange',
      'M is absent from the transcript or carries no principal / origin',
    )
  const resolved = resolvePremise(obs, subject, ports.source)
  if ('reason' in resolved) return rejected(resolved.reason, resolved.detail)
  const input: SelfRoleGrantInput = {
    transcript: obs.transcript,
    absentAnonRefusalPairs: obs.absentAnonRefusalPairs,
    superiorControlGId: obs.superiorControlG,
    anonGateId: obs.anonGate,
    deniedBeforeGId: obs.deniedBeforeG,
    aliveBeforeId: obs.aliveBefore,
    mutationId: obs.mutation,
    sessionBridgeIds: obs.sessionBridge.hopExchangeIds,
    grantedAfterGId: obs.grantedAfterG,
    aliveAfterId: obs.aliveAfter,
    principalSelfIdentity: obs.principalSelfIdentity,
    readback: obs.afterRead,
    custody: custodyOf(obs.sessionBridge),
    otherVaultCredentialHandles: obs.otherVaultCredentialHandles,
    quiesce: {
      hostVerified: attestHostVerifiedPremise('quiesce'),
      transcriptComplete: true,
      fromSeq: q.fromSeq,
      toSeq: q.toSeq,
    },
    priorRunGrantedPrincipals: obs.priorGrantEpochs,
    premise: resolved.premise,
  }
  const verdict = ports.kernel.evaluateSelfRoleGrant(input)
  ports.onCounter(SELF_GRANT_KERNEL_EVALUATED)
  const { rejectedBy, reason } = verdict
  const relayed = {
    kind: 'evaluated',
    ...(verdict.confirmed
      ? { confirmed: verdict.confirmed, witness: verdict }
      : { confirmed: verdict.confirmed }),
    rejectedBy,
    reason,
  } as const
  if (!relayed.confirmed) return { ...relayed, principalEpochInvalidated: false }
  if (obs.sessionBridge.hopExchangeIds.length > 0 || obs.sessionBridge.rotation !== null)
    ports.onCounter(SELF_GRANT_SESSION_BRIDGE_VERIFIED)
  const { path, value } = obs.principalSelfIdentity
  ports.denialLedger.invalidatePrincipalEpoch(
    { kind: 'principal_self_identity', path, value },
    m.origin,
    m.exchangeId,
  )
  ports.onCounter(PRINCIPAL_EPOCH_INVALIDATED)
  return { ...relayed, principalEpochInvalidated: true }
}
