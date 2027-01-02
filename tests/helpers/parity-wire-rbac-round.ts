/**
 * The one sealing of a parity-corpus `wireRbacPins` round as the AuthZ wire RBAC core's input, shared by
 * `tests/kernel-wire-rbac-core.test.ts` and the clean-twin seeds (`scripts/lib/clean-twin-corpus-wire-rbac-seeds.mts`).
 */
import type {
  WireRbacHop,
  WireRbacRound,
} from '../../scripts/lib/clean-twin-mutators-r305-bi-wire-rbac-binding.mts'
import type { StateUniverse } from '../../src/server/kernel/authz/types.ts'
import type {
  WireRbacClaim,
  WireRbacInput,
  WireRbacVerdict,
} from '../../src/server/kernel/authz/wire-rbac-core.ts'
import type { HostCanary } from '../../src/server/kernel/causal/db-row-diff-types.ts'
import { sealLiveEvidenceView } from '../../src/server/kernel/evidence-view/seal.ts'
import { foldRequestHeaders } from '../../src/server/kernel/support/object-address-planes.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../../src/shared/brands.ts'
import { assertNever } from '../../src/shared/run-status.ts'

/** The canary every pinned round plants. */
export const WIRE_RBAC_MARKER = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary

/** One pinned round of a corpus case's `wireRbacPins`. */
export interface WireRbacPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly claim: WireRbacClaim['kind']
  readonly expected: string
  readonly hops: readonly WireRbacHop[]
}

/** A pinned hop with the response headers it was answered with, beside its JSON `Content-Type`. */
export interface AnsweredWireRbacHop extends WireRbacHop {
  readonly answered?: Readonly<Record<string, string>>
}

/** The round sealed on one hermetic fork, as the kernel input, and the ref of each hop id. */
export function wireRbacInputOf(
  round: Omit<WireRbacRound, 'hops'> & { readonly hops: readonly AnsweredWireRbacHop[] },
): {
  readonly input: WireRbacInput
  readonly ref: (id: string) => AttestedExchangeRef
} {
  const { hops } = round
  const headersOf = (h: WireRbacHop): Record<string, string> => ({
    accept: 'application/json',
    ...(h.who === null ? {} : { authorization: `Bearer tok-${h.who}` }),
    ...(h.body === null ? {} : { 'content-type': 'application/json' }),
    ...h.headers,
  })
  const view = sealLiveEvidenceView(
    hops.map((h, i) => {
      const text = JSON.stringify(h.json)
      return {
        exchangeId: h.id,
        epoch: { id: 'round' },
        seq: i + 1,
        sent: i * 10 + 1,
        done: i * 10 + 5,
        target: h.target,
        status: h.status,
        responseBody: {
          kind: 'raw_wire' as const,
          text,
          wireBytes: Buffer.byteLength(text),
          declaredBytes: null,
          captureTruncated: h.truncated ?? false,
        },
        request: {
          origin: 'https://app-a.example.test',
          method: h.method,
          headers: headersOf(h),
          attestedAuthHeaders: ['authorization'],
          body: h.body,
        },
        wire: {
          requestHeaders: Object.entries(headersOf(h)),
          responseHeaders: Object.entries({ 'content-type': 'application/json', ...h.answered }),
          responseSetCookieTruncated: false,
        },
      }
    }),
  )
  const r = (id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const universe: StateUniverse = {
    kind: 'hermetic_s0_fork',
    forkId: 'fk_9a2c' as ForkId,
    s0Epoch: 'ep_01' as S0EpochId,
    heapEpoch: 0,
    sessionCustody: 's0_immutable_vault',
    ledgerDispatches: hops.map(h => r(h.id)),
  }
  const claim: WireRbacClaim = {
    kind: round.claim,
    deniedBefore: r('deniedBefore'),
    deniedAfter: r('deniedAfter'),
    superior: r('superior'),
    marker: WIRE_RBAC_MARKER,
  }
  const ledger = hops.map(h => ({
    ref: r(h.id),
    principal: h.who,
    request: {
      method: h.method,
      target: h.target,
      headers: foldRequestHeaders(headersOf(h)),
      attestedAuthHeaders: ['authorization'],
      body: h.body,
    },
  }))
  return { input: { view, universe, ledger, probe: r('probe'), anon: r('anon'), claim }, ref: r }
}

/** `confirmed`, the open reason, or the reject code. */
export function wireRbacOutcomeOf(v: WireRbacVerdict): string {
  switch (v.kind) {
    case 'confirmed':
      return v.kind
    case 'effect_policy_open':
      return v.reason
    case 'refused':
      return v.code
    default:
      return assertNever(v)
  }
}
