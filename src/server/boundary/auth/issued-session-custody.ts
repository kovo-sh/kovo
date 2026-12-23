/**
 * The session headers one browser sign-in keeps: its candidates per origin (`issued-session-headers.ts`), each proven by
 * replay (`issued-session-header-proof.ts`) against what the project's other accounts were issued.
 */
import { accountOf, sharedHeaderNames, type SignInPeers } from './issued-header-peers.ts'
import { proveSessionHeaders, type UnprovenReason } from './issued-session-header-proof.ts'
import type { SessionHeaderCandidates } from './issued-session-headers.ts'

type ProofInput = Parameters<typeof proveSessionHeaders>[0]

interface SettledSessionHeaders {
  /** The proven headers per origin; an origin that proved none is absent. */
  readonly proven: ReadonlyMap<string, ReadonlyMap<string, string>>
  /** Names per origin shown to be tenant context, for {@link SignInPeers.withdraw}. */
  readonly context: ReadonlyMap<string, ReadonlySet<string>>
  /** Why an origin proved none. */
  readonly unproven: ReadonlyMap<string, UnprovenReason>
}

/**
 * Prove every origin's candidates. The returned `settle` reads the peers once more: call it with no `await` before the
 * session is written, so of two concurrent sign-ins the one that finishes last always sees the other's headers.
 */
export async function proveIssuedSessionHeaders(
  input: Pick<ProofInput, 'deps' | 'identifier' | 'scope' | 'signal' | 'tenantId'> & {
    readonly persona: string
    readonly candidates: ReadonlyMap<string, SessionHeaderCandidates>
    readonly peers: SignInPeers
    readonly verifyUrl: URL | null
  },
): Promise<() => SettledSessionHeaders> {
  const { persona, candidates: byOrigin, peers, verifyUrl, ...shared } = input
  const proofs: Array<
    readonly [string, SessionHeaderCandidates, Awaited<ReturnType<typeof proveSessionHeaders>>]
  > = []
  for (const [origin, candidates] of byOrigin) {
    const proof = await proveSessionHeaders({
      ...shared,
      candidates,
      peers: peers.issuedOn(origin),
      verifyUrl: verifyUrl?.origin === origin ? verifyUrl.href : null,
    })
    proofs.push([origin, candidates, proof])
  }
  return () => {
    const proven = new Map<string, ReadonlyMap<string, string>>()
    const context = new Map<string, ReadonlySet<string>>()
    const unproven = new Map<string, UnprovenReason>()
    for (const [origin, candidates, proof] of proofs) {
      const own = { account: accountOf(input.identifier), headers: candidates.headers }
      const names = new Set([...proof.context, ...sharedHeaderNames(own, peers.issuedOn(origin))])
      context.set(origin, names)
      const kept = new Map(
        proof.kind === 'proven' ? [...proof.headers].filter(([name]) => !names.has(name)) : [],
      )
      if (kept.size > 0) proven.set(origin, kept)
      else unproven.set(origin, proof.kind === 'proven' ? 'tenant_context' : proof.reason)
      const refused = [...candidates.headers.keys()].filter(name => !kept.has(name))
      if (refused.length === 0) continue
      console.info(
        JSON.stringify({
          type: 'auth.session_headers.unproven',
          persona,
          origin,
          names: refused,
          tenantContext: refused.filter(name => names.has(name)),
          reason: proof.kind === 'proven' ? 'not_necessary' : proof.reason,
        }),
      )
    }
    return { proven, context, unproven }
  }
}
