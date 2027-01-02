/**
 * The cross-site request of a `csrf_bypass` proof, recognised before it is sent (`layer: verify`). A page on another site
 * makes the browser send the user's cookies and nothing else of the sign-in, so the host leaves out of this one request the
 * headers it adds to every other request of the user (`RuntimeHostCookieCustody` `cookies_alone`). An app that insists on
 * such a header then refuses the request, as it refuses the real one. What the script wrote is sent as it is: the kernel
 * judges that.
 *
 * It is the probe of a round that claims `csrf_bypass`, and it names another origin as its sender. A round claims that by
 * the oracle it declares, or, when it declares none, by the rule its settlement reads (`protocol-round-claim.ts`) over what
 * is known when the probe leaves. A probe that names no other sender is no cross-site request, and the kernel refuses it
 * for that, so it goes out whole.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { headerCI } from '../../core/http/header-read.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { assertNever } from '../../run-status.ts'
import type { PreProbeHop } from './choreography/control-arm-builders.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { armCustodyOf, protocolStateSubOracleNamed } from './prove-protocol-state-contracts.ts'
import { effectiveProveArgs } from './prove-round-params.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveCallRecord } from './prove-sealed-round-facts.ts'
import { claimsForgedRequest } from './protocol-round-claim.ts'

/** What a proof round declares about its claim: `by_facts` for a universal round, which names no oracle. */
export type DeclaredProofClaim = 'csrf_bypass' | 'by_facts' | 'other'

export function declaredProofClaimOf(input: {
  readonly oracle?: string | undefined
  readonly mode?: string | undefined
}): DeclaredProofClaim {
  const { oracle, mode } = input
  if (oracle === undefined) return 'other'
  if (isUniversalProveOracle(oracle)) return 'by_facts'
  const named = (name: string) => protocolStateSubOracleNamed(name.trim().toLowerCase())
  return (named(oracle) ?? named(mode ?? '')) === 'csrf_bypass' ? 'csrf_bypass' : 'other'
}

interface RunningProof {
  readonly claim: DeclaredProofClaim
  readonly witness: ProveCallRecord['witness']
}
const runningProof = new AsyncLocalStorage<RunningProof>()

/** Run the phases of one `kovo.probe` call, its requests included, under what the round and the call declared. */
export const withRunningProof = <T>(proof: RunningProof, phases: () => Promise<T>): Promise<T> =>
  runningProof.run(proof, phases)

/** A hop about to be sent, as far as its claim is read from it. */
interface PendingHop
  extends
    Pick<PreProbeHop, 'persona' | 'method' | 'query' | 'resolvedUrl' | 'role' | 'usedHandles'>,
    Pick<PreparedExchange, 'rawReq' | 'resolvedBody' | 'resolvedHeaders'> {}

function claimsCsrf(
  state: Pick<RoundState, 'bindings' | 'exchanges' | 'mints'>,
  { claim, witness }: RunningProof,
  hop: PendingHop,
): boolean {
  switch (claim) {
    case 'csrf_bypass':
      return true
    case 'other':
      return false
    case 'by_facts':
      return (
        witness.kind === 'declared' &&
        witness.of === 'protocol_state' &&
        claimsForgedRequest(
          {
            paramNames: new Set(Object.keys(effectiveProveArgs(state.bindings))),
            boundSlots: new Set(state.exchanges.flatMap(e => e.roleTag ?? [])),
            mints: state.mints,
          },
          {
            actorPersona: hop.persona,
            pathAndQuery: `${hop.resolvedUrl.pathname}${hop.resolvedUrl.search}`,
            requestHeaders: hop.resolvedHeaders,
            requestBody: hop.resolvedBody,
            usedHandles: [...hop.usedHandles],
            hasForgedJws: hop.rawReq.authMutation !== undefined,
            isRead: decodeProtocolRequest({
              origin: hop.resolvedUrl.origin,
              method: hop.method,
              path: hop.resolvedUrl.pathname,
              query: hop.query,
              headers: hop.resolvedHeaders,
              body: hop.resolvedBody,
            }).isReadOperation,
          },
        )
      )
    default:
      return assertNever(claim, 'DeclaredProofClaim')
  }
}

/** Whether `hop` is the request its proof says another site's page makes the user's browser send. */
export function isCrossSiteProbe(
  state: Pick<RoundState, 'bindings' | 'exchanges' | 'mints'>,
  hop: PendingHop,
): boolean {
  const proof = runningProof.getStore()
  if (proof === undefined || hop.role !== 'probe') return false
  const sender = headerCI(hop.resolvedHeaders, 'origin').trim()
  if (sender === '' || sender === hop.resolvedUrl.origin) return false
  return claimsCsrf(state, proof, hop)
}

/**
 * Why the kernel takes `probe` for another operation than `control` although the script sent both alike (`null`: no such
 * reason): it compares the credentials of the two, and the host left a header of the sign-in out of the probe alone.
 */
export function leftOutHeadersGapOf(
  core: ProveHostCore,
  control: RecordedProveExchange | undefined,
  probe: RecordedProveExchange | undefined,
): string | null {
  const hostAdded = (ex: RecordedProveExchange | undefined): readonly string[] =>
    (ex && armCustodyOf(core, ex).fact?.wireCredentialProvenance?.vaultHeaderNames) ?? []
  const sent = new Set(hostAdded(probe))
  const leftOut = hostAdded(control).filter(name => !sent.has(name))
  if (probe === undefined || leftOut.length === 0) return null
  return (
    `The host signs this user in with a cookie and with ${leftOut.join(', ')}. A page on another site cannot add that ` +
    'header, so the probe went out without it, and this check cannot compare it with a control that carries it. Prove ' +
    'this with a user who signs in with the cookie alone'
  )
}
