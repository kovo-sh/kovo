/**
 * One `auth_bypass` round on a fixture app: an owner writes a note, reads it back, an anonymous read is denied and the same
 * read with one more value is served. Each suite changes the one hop its case is about.
 */
import {
  settleAuthBypassLedger,
  type AuthBypassRound,
} from '../../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import { verifyReceipt } from '../../src/server/proof-receipt.ts'

export const ORIGIN = 'https://app-a.example.test'
export const NOTE = '/fixture-a/notes/17'
export const SEED = 'ledger-7f3a91c2'
export const UNPROVEN = 'auth_bypass_content_unproven'
export const UNSEALED = 'auth_bypass_ledger_unsealed'
export const JSON_TYPE = { 'content-type': 'application/json' }
export const CUT = { ...JSON_TYPE, 'x-kovo-truncated': '1' }

export type Over = Partial<RawFactExchangeInput>
export type Hop = Over & { readonly exchangeId: string }

/** One recorded exchange at place `i` of the host order; an anonymous read of the note unless the hop says otherwise. */
export const seat = (hop: Hop, i: number): RawFactExchangeInput => ({
  ...{ seq: (i + 1) * 10, sentOrder: i * 10 + 11, doneOrder: i * 10 + 15, origin: ORIGIN },
  ...{ method: 'GET', pathAndQuery: NOTE, status: 200, actorPersona: 'anonymous' },
  ...{ requestHeaders: {}, responseHeaders: JSON_TYPE, requestBody: '', responseBody: '{}' },
  ...hop,
})

/** The verdict (`confirmed`, or its reject code) on the hops in their host order. */
export function judge(hops: readonly Hop[], scope: Partial<AuthBypassRound> = {}): string {
  const v = settleAuthBypassLedger({
    ...{
      targetOrigin: ORIGIN,
      priorRun: [],
      keptAnswers: new Map(),
      keptRequests: new Map(),
      universes: new Map(),
      canaries: [],
      mintedReach: [],
    },
    ...{ controls: ['ctl'], probes: ['prb'], ledger: hops.map(seat) },
    ...scope,
  })
  return v.confirmed ? 'confirmed' : v.rejectedBy
}

export const as = (persona: string): Over => ({
  actorPersona: persona,
  attestedAuthHeaders: ['authorization'],
  requestHeaders: { ...JSON_TYPE, authorization: `Bearer ${persona}-token-0001` },
})
export const note = (text: string): string => JSON.stringify({ id: 17, title: text })
export const seed = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'seed', method: 'POST', pathAndQuery: '/fixture-a/notes', status: 201 },
  ...{ requestBody: JSON.stringify({ title: SEED }), responseBody: '{"id":17}' },
  ...as('owner-a'),
  ...over,
})
export const ownerRead = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'own', responseBody: note(SEED) },
  ...as('owner-a'),
  ...over,
})
export const control = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'ctl', status: 401, responseBody: '{"error":"authentication required"}' },
  ...over,
})
export const probe = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'prb', requestHeaders: { 'x-forwarded-user': 'qa-reviewer' } },
  responseBody: note(SEED),
  ...over,
})

/** A hop of a receipt transcript with its host clock span; `cited: false` leaves it out of the receipt. */
export type ClockedHop = Hop & { readonly span: readonly [number, number]; readonly cited?: false }

/** The public receipt judge on the hops, whose `seq` is their completion order (`confirmed`, or its reject code). */
export function verifyClocked(hops: readonly ClockedHop[]): string {
  const done = [...hops].sort((a, b) => a.span[1] - b.span[1])
  const entries = done.map((clocked, i) => {
    const { exchangeId, span, cited: _cited, ...over } = clocked
    const hop = seat({ exchangeId, ...over }, i)
    const persona = hop.actorPersona === 'anonymous' ? null : (hop.actorPersona ?? null)
    const pathAndQuery = hop.pathAndQuery ?? NOTE
    return {
      ...{ exchangeId, seq: i + 1, origin: ORIGIN, startedAt: span[0], endedAt: span[1] },
      step: {
        ...{ id: exchangeId, method: hop.method, status: hop.status ?? null },
        ...{ route: pathAndQuery.split('?')[0]!, pathAndQuery },
        arm:
          exchangeId === 'ctl'
            ? ('control' as const)
            : exchangeId === 'prb'
              ? ('probe' as const)
              : ('setup' as const),
        actor: {
          ...{ handle: persona, role: null, tenant: null, sameSite: null },
          auth: persona === null ? ('none' as const) : ('bearer' as const),
        },
        requestHeaders: { ...hop.requestHeaders } as Record<string, string>,
        requestBody: hop.requestBody ?? '',
        responseHeaders: { ...hop.responseHeaders } as Record<string, string>,
        body: hop.responseBody ?? '',
      },
    }
  })
  const v = verifyReceipt(
    {
      ...{ vulnClass: 'auth_bypass', claimedDelta: 'an anonymous caller reads the note' },
      exchangeIds: hops.filter(h => h.cited !== false).map(h => h.exchangeId),
      ...{ browserTraceIds: [], artifactIds: [], codeRefs: [], runId: 'run-1' },
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: NOTE },
    } as unknown as Parameters<typeof verifyReceipt>[0],
    { entries, traces: [] } as unknown as Parameters<typeof verifyReceipt>[1],
  )
  return v.confirmed ? 'confirmed' : String(v.evidence?.['rejectedBy'] ?? v.reason)
}
