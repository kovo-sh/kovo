/**
 * Rung-1 (<1s, $0, no network): the tenancy kernel's typed obligation UNSAT diff (`obligationUnsat`) reaches the
 * host's live prove path instead of being dropped at the round-result seam:
 *   - `tenancyVerdictResult` relays the verdict's frozen diff onto `RoundExecutionResult.obligationUnsat` unchanged
 *     (a confirming verdict carries none);
 *   - the rejected `--prove` outcome carries that diff as its `ProveRejectionDiff` obligation witness: an unmet
 *     `Before` whose two arms the round recorded overlapping is `concurrent`; a mixed-stamp pair stays `unordered`.
 * Verdicts come from the real kernel over the recorded anonymous private read.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  rejectedProofOutcome,
  type RecordedProveExchange,
  type RejectedRoundResult,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  citedIdsOf,
  type ProveRejectionFacts,
} from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { tenancyVerdictResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { stampedAnonymousRound } from './helpers/anonymous-read-round.ts'

const ROLE_TAGS: Readonly<Record<string, string>> = { setup: 'victimSetup', prb: 'probe' }

/** The kernel transcript as the host round recorded it (no credentials: the relay never reads request headers). */
const recordedOf = (xs: readonly TenancyCanaryExchange[]): RecordedProveExchange[] =>
  xs.map(x => ({
    ...(ROLE_TAGS[x.exchangeId] ? { roleTag: ROLE_TAGS[x.exchangeId] } : {}),
    exchangeId: x.exchangeId,
    seq: x.seq ?? 0,
    origin: x.origin ?? '',
    method: x.method,
    path: x.path,
    pathAndQuery: x.path,
    query: {},
    rawRequestUrl: x.path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: x.requestBody,
    status: x.status,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: x.actorPersona ?? 'anonymous',
    actorTenant: x.actorTenant ?? null,
    actorRole: x.actorRole ?? null,
    credentialFingerprint: null,
    usedHandles: [],
  }))

type Spans = Parameters<typeof stampedAnonymousRound>[0]
/** Live prove path: kernel verdict -> round result -> (rejected) round result the diagnostics read. */
function rejectedRound(spans: Spans = {}) {
  const input = stampedAnonymousRound(spans)
  const verdict = evaluateAnonymousPrivateRead(input)
  const recorded = recordedOf([
    input.victimSetupExchange!,
    ...(input.transcript ?? []),
    input.probeExchange,
  ])
  const result = tenancyVerdictResult(
    verdict,
    { path: '/api/items', exchangeId: input.probeExchange.exchangeId },
    recorded,
  )
  return { verdict, recorded, result }
}

/** Every exchange id the diff cites was recorded by this round. */
const citesRecorded = (result: RejectedRoundResult, recorded: readonly RecordedProveExchange[]) => {
  const c = result.obligationUnsat?.citations
  const ids = c ? citedIdsOf(c, c.role) : []
  return ids.length > 0 && ids.every(id => recorded.some(e => e.exchangeId === id))
}

describe('tenancy obligation UNSAT diff relay (round result -> obligation witness)', () => {
  it('a confirming verdict relays no diff', () => {
    const { verdict, result } = rejectedRound()
    assert.equal(verdict.confirmed, true, `${verdict.rejectedBy} (${verdict.reason})`)
    assert.equal(result.obligationUnsat, undefined)
  })

  it('tenancyVerdictResult relays the frozen `Before` diff unchanged', () => {
    const { verdict, result } = rejectedRound({ setup: [1, 8] })
    assert.equal(verdict.rejectedBy, 'probe_precedes_victim_anchor')
    assert.ok(verdict.obligationUnsat, 'kernel attached the diff')
    assert.equal(result.confirmed, false)
    assert.equal(result.obligationUnsat, verdict.obligationUnsat)
  })

  it('an overlapping setup -> probe pair relays a concurrent not_before diff', () => {
    const { result, recorded } = rejectedRound({ setup: [1, 8] })
    const u = result.obligationUnsat
    assert.ok(u && u.cause.kind === 'not_before')
    assert.equal(u.cause.relation, 'concurrent')
    assert.equal(citedIdsOf(u.citations, u.citations.role).length, 2)
    assert.ok(citesRecorded(result, recorded))
  })

  it('the rejected --prove outcome carries that diff as its obligation witness', () => {
    const { result, recorded } = rejectedRound({ setup: [1, 8] })
    assert.equal(result.reasonCode, 'probe_precedes_victim_anchor')
    const out = rejectedProofOutcome({
      round: 1,
      round1: {
        probeAdjudication: null,
        exchanges: recorded,
        mintKinds: ['victimCanary'],
        browserRoleTags: [],
        boundParams: [],
        console: [],
        scrub: t => t,
      },
      input: { oracle: 'tenancy_canary', script: '' },
      result,
      notes: new Map(),
      onCounter: undefined,
      detail: [],
    })
    const witness = (out.rejectionFacts as ProveRejectionFacts | undefined)?.witness
    assert.ok(witness?.kind === 'obligation', JSON.stringify(out.rejectionFacts))
    assert.equal(witness.code, result.obligationUnsat?.code)
    assert.equal(witness.code, 'tenancy_arm_not_before')
    assert.equal(witness.cause.kind, 'not_before')
  })

  it('a mixed-stamp pair relays an `unordered` not_before diff', () => {
    const { result } = rejectedRound({ setup: null })
    assert.equal(result.reasonCode, 'probe_precedes_victim_anchor')
    const u = result.obligationUnsat
    assert.ok(u && u.cause.kind === 'not_before' && u.cause.relation === 'unordered')
  })
})
