/**
 * Rung-1 (<1s, $0, no network): the tenancy kernel's typed obligation UNSAT diff (`obligationUnsat`) reaches the
 * host's live prove path instead of being dropped at the round-result seam:
 *   - `tenancyVerdictResult` relays the verdict's frozen diff onto `RoundExecutionResult.obligationUnsat` unchanged
 *     (a confirming verdict carries none);
 *   - the rejected `--prove` outcome carries that diff as its `ProveRejectionDiff` obligation witness: an unmet
 *     `Before` whose two arms the round recorded overlapping is `concurrent`; a window `Quiet` intruder cites the
 *     round's own recorded write; a mixed-stamp pair stays `unordered`.
 * Verdicts come from the real kernel over the `secondary_fk_write` straddle corpus transcript.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { type TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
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
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CORPUS_FILE = join(
  import.meta.dirname,
  'parity',
  'corpus',
  'r305-c60-secondary-fk-write-straddle-fp.json',
)
const MUTATION_RE = /kovo_tc_[0-9a-f]{32}/
const VICTIM_FK = 'team_a_9f3c2a1b'
const ORIGIN = 'http://127.0.0.1:4410'

interface CorpusCase {
  personas: {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  exchanges: {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    responseHeaders: Record<string, string>
    body: string
    requestJson?: unknown
  }[]
}
type Stamps = Readonly<Record<string, readonly [number, number]>>
const SEQUENTIAL: Stamps = {
  victim_teams: [10, 20],
  attacker_teams: [30, 40],
  before_tasks: [60, 70],
  prb: [80, 90],
  after_tasks: [100, 110],
  anon: [120, 130],
  move_team_303: [135, 140],
}
const corpus = JSON.parse(readFileSync(CORPUS_FILE, 'utf8')) as CorpusCase

function transcriptOf(stamps: Stamps): TenancyCanaryExchange[] {
  return corpus.exchanges.map((e, i) => {
    const p = e.persona ? corpus.personas.find(x => x.handle === e.persona) : undefined
    const ho = stamps[e.id]
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(e.body ? { responseJson: JSON.parse(e.body) as unknown } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(ho ? { sentOrder: ho[0], doneOrder: ho[1] } : {}),
    }
  })
}

function verdictOf(xs: readonly TenancyCanaryExchange[]): TenancyCanaryVerdict {
  const get = (id: string) => xs.find(x => x.exchangeId === id)!
  const anchor = get('victim_teams'),
    probe = get('prb')
  const mutation = MUTATION_RE.exec(JSON.stringify(probe.requestBody))![0]
  const cited = new Set(['victim_teams', 'prb', 'before_tasks', 'after_tasks'])
  return judgeRecordedTenancy(
    withOwnFkWitness({
      mode: 'secondary_fk_write',
      victimCanary: VICTIM_FK,
      mutationCanary: mutation,
      secondaryFkField: 'team_id',
      hostMintLedger: [
        {
          canary: VICTIM_FK,
          ownerPersona: anchor.actorPersona ?? '',
          ownerTenant: anchor.actorTenant ?? '',
          purpose: 'victim_baseline_id',
          mintedInExchangeId: anchor.exchangeId,
        },
        {
          canary: mutation,
          ownerPersona: probe.actorPersona ?? '',
          ownerTenant: probe.actorTenant ?? '',
          purpose: 'attacker_mutation',
        },
      ],
      victimSetupExchange: anchor,
      attackerBaselineExchange: get('attacker_teams'),
      beforeReadExchange: get('before_tasks'),
      probeExchange: probe,
      afterReadExchange: get('after_tasks'),
      anonExchanges: xs.filter(x => x.actorPersona === null),
      controlExchanges: [],
      transcript: xs.filter(x => !cited.has(x.exchangeId)),
      priorRunGrants: [],
    }),
  )
}

const ROLE_TAGS: Readonly<Record<string, string>> = {
  victim_teams: 'victimSetup',
  attacker_teams: 'attackerBaseline',
  before_tasks: 'beforeRead',
  prb: 'probe',
  after_tasks: 'afterRead',
}

/** The kernel transcript as the host round recorded it (no credentials: the relay never reads request headers). */
const recordedOf = (xs: readonly TenancyCanaryExchange[]): RecordedProveExchange[] =>
  xs.map(x => ({
    ...(ROLE_TAGS[x.exchangeId] ? { roleTag: ROLE_TAGS[x.exchangeId] } : {}),
    exchangeId: x.exchangeId,
    seq: x.seq ?? 0,
    origin: ORIGIN,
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

/** Live prove path: kernel verdict -> round result -> (rejected) round result the diagnostics read. */
function rejectedRound(stamps: Stamps) {
  const xs = transcriptOf(stamps)
  const verdict = verdictOf(xs)
  const recorded = recordedOf(xs)
  const result = tenancyVerdictResult(verdict, '/api/tasks', recorded)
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
    const { verdict, result } = rejectedRound(SEQUENTIAL)
    assert.equal(verdict.confirmed, true, `${verdict.rejectedBy} (${verdict.reason})`)
    assert.equal(result.obligationUnsat, undefined)
  })

  it('tenancyVerdictResult relays the frozen `Before` diff unchanged', () => {
    const { verdict, result } = rejectedRound({ ...SEQUENTIAL, before_tasks: [60, 85] })
    assert.equal(verdict.rejectedBy, 'before_readback_not_before_probe')
    assert.ok(verdict.obligationUnsat, 'kernel attached the diff')
    assert.equal(result.confirmed, false)
    assert.equal(result.obligationUnsat, verdict.obligationUnsat)
  })

  it('an overlapping beforeRead -> probe pair relays a concurrent not_before diff', () => {
    const { result, recorded } = rejectedRound({ ...SEQUENTIAL, before_tasks: [60, 85] })
    const u = result.obligationUnsat
    assert.ok(u && u.cause.kind === 'not_before')
    assert.equal(u.cause.relation, 'concurrent')
    assert.equal(citedIdsOf(u.citations, u.citations.role).length, 2)
    assert.ok(citesRecorded(result, recorded))
  })

  it('the rejected --prove outcome carries that diff as its obligation witness', () => {
    const { result, recorded } = rejectedRound({ ...SEQUENTIAL, after_tasks: [85, 110] })
    assert.equal(result.reasonCode, 'after_readback_precedes_probe')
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

  it('a window `Quiet` intruder diff cites the round own write', () => {
    const { result, recorded } = rejectedRound({ ...SEQUENTIAL, move_team_303: [50, 140] })
    assert.equal(result.reasonCode, 'intervening_victim_mutation')
    assert.equal(result.obligationUnsat?.cause.kind, 'intruder')
    assert.equal(result.obligationUnsat?.citations.role, 'intervening')
    assert.ok(citesRecorded(result, recorded))
  })

  it('a mixed-stamp pair relays an `unordered` not_before diff', () => {
    const { result } = rejectedRound({ prb: [80, 90] })
    assert.equal(result.reasonCode, 'probe_precedes_victim_anchor')
    const u = result.obligationUnsat
    assert.ok(u && u.cause.kind === 'not_before' && u.cause.relation === 'unordered')
  })
})
