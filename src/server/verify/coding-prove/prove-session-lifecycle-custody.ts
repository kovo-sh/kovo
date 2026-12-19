/**
 * Host-side session-lifecycle custody seal (`layer: verify`): a `credential_redemption` round's redeemed token leaf is
 * sealed to ONE `(run, round, origin)` before the kernel request is shaped.
 *
 * The redeemed secret is served at `secretLeafPath` by the actor's `leakWrite`, presented by the credential-free
 * `redeem` / `wrongSecretControl` / `ownRedeem` twins, and the minted credentials are replayed by `probe` / `ownProbe`.
 * The kernel judges that chain over the arms it is given; it cannot see whether an arm came from another proof round,
 * was never recorded into this run's host fact log, or ran against another origin. Each of those breaks the chain's
 * causality (a leaf served on origin A and redeemed on origin B, or a token leaked in round 1 and redeemed in round 2,
 * is not one same-run exploit), so every chain arm must be:
 *  - `run`: recorded by this host's transport into THIS run's fact log (`ProveEvidenceBinding` `recorded`, its
 *    `recordedIds`); an unbound fact log seals nothing;
 *  - `round`: one of the settling round's own recorded exchanges;
 *  - `origin`: on the origin the leaf was served from (the `leakWrite` arm's origin).
 * Anything else is a typed `unsealed` breach the settlement names as a custody gap (fail closed, never a kernel miss).
 */
import { assertNever } from '../../run-status.ts'
import type { ProveEvidenceBinding } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** The `(run, round, origin)` one redeemed token leaf is sealed to. */
export interface SessionLifecycleSeal {
  readonly runId: string
  readonly round: number
  readonly origin: string
}

/** Which seal component a chain arm breaks. */
export type SessionLifecycleBreach = 'cross_run' | 'cross_round' | 'cross_origin'

/** The redeemed token leaf path, sealed to its `(run, round, origin)`, or the first arm that breaks the seal. */
export type RedeemedTokenLeafCustody =
  | { readonly kind: 'sealed'; readonly redeemedTokenLeafPath: readonly string[] }
  | {
      readonly kind: 'unsealed'
      readonly breach: SessionLifecycleBreach
      readonly role: string
      readonly seal: SessionLifecycleSeal
    }

/** The run + round facts the seal is judged against (host custody, never script-supplied). */
export interface SessionLifecycleRunCustody {
  readonly runId: string
  readonly round: number
  readonly evidence: ProveEvidenceBinding
  readonly roundExchanges: readonly RecordedProveExchange[]
}

/** One role-tagged chain arm of the redemption round. */
export interface RedemptionChainArm {
  readonly role: string
  readonly exchange: RecordedProveExchange
}

function recordedInRun(evidence: ProveEvidenceBinding, exchangeId: string): boolean {
  switch (evidence.kind) {
    case 'recorded':
      return evidence.recordedIds.has(exchangeId)
    case 'unbound':
      return false
    default:
      return assertNever(evidence, 'ProveEvidenceBinding')
  }
}

function breachOf(
  run: SessionLifecycleRunCustody,
  seal: SessionLifecycleSeal,
  { exchange }: RedemptionChainArm,
): SessionLifecycleBreach | null {
  if (!recordedInRun(run.evidence, exchange.exchangeId)) return 'cross_run'
  if (!run.roundExchanges.includes(exchange)) return 'cross_round'
  if (exchange.origin !== seal.origin) return 'cross_origin'
  return null
}

/**
 * Seal `leafPath` (the `credential_redemption` `secretLeafPath`) to the run, the settling round and the `leakWrite`
 * arm's origin; `unsealed` names the first chain arm (in `chain` order) that breaks it.
 */
export function sealRedeemedTokenLeafPath(
  run: SessionLifecycleRunCustody,
  leakWrite: RecordedProveExchange,
  chain: readonly RedemptionChainArm[],
  leafPath: readonly string[],
): RedeemedTokenLeafCustody {
  const seal: SessionLifecycleSeal = {
    runId: run.runId,
    round: run.round,
    origin: leakWrite.origin,
  }
  for (const arm of chain) {
    const breach = breachOf(run, seal, arm)
    if (breach !== null) return { kind: 'unsealed', breach, role: arm.role, seal }
  }
  return { kind: 'sealed', redeemedTokenLeafPath: leafPath }
}

/** Settlement hint of an unsealed redemption chain (origins and ids only, never values). */
export function unsealedRedemptionGap(
  custody: Extract<RedeemedTokenLeafCustody, { kind: 'unsealed' }>,
): string {
  const { breach, role, seal } = custody
  switch (breach) {
    case 'cross_run':
      return (
        `credential_redemption arm '${role}' is not recorded in run ${seal.runId}'s host fact log: send every ` +
        'redemption step through user.fetch / kovo.http in this run'
      )
    case 'cross_round':
      return (
        `credential_redemption arm '${role}' is not an exchange of proof round ${seal.round}: leak, redeem and ` +
        'replay the token in ONE round'
      )
    case 'cross_origin':
      return (
        `credential_redemption arm '${role}' left the leaked token's origin ${seal.origin}: the redeemed token ` +
        'leaf is sealed to the origin that served it'
      )
    default:
      return assertNever(breach, 'SessionLifecycleBreach')
  }
}
