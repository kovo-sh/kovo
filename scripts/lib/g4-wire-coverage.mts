/**
 * G4 reviewer coverage, measured with the `$0` thin wire on (the production pass, `runG4Pass`) and bypassed. A
 * zero-conviction rate over items the gate refused says nothing about the reviewer, so both arms are always reported.
 * The bypassed arm projects the same blinded brief and settles through the same decoder, citation check and
 * `settleTier2Assessment`, with a passing gate result: production has no bypass, so it lives only in this audit.
 */
import { conflictingDenialsOf } from '../../src/server/verify/policy-corroboration/case-denial-lines.ts'
import type { StoredVerificationLead } from '../../src/server/storage/repos/verification-leads.ts'
import type {
  AttorneyInvocation,
  AttorneyPort,
} from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type DefenseCaseDoc,
} from '../../src/server/verify/policy-corroboration/case-file.ts'
import { priorExchangeBodiesOf } from '../../src/server/verify/policy-corroboration/prior-exchange-bodies.ts'
import { hostDrawOf, shuffled } from '../../src/server/verify/policy-corroboration/host-draw.ts'
import { hostReviewFaultOf } from '../../src/server/verify/policy-corroboration/host-review-fault.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  verifyCitedSpans,
  type PinnedRepo,
} from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import { writtenRecordOwnerOf } from '../../src/server/verify/policy-corroboration/own-record-defect.ts'
import {
  decodeSubmitVerdict,
  exchangeCountsOf,
  submitVerdictTool,
  type VerdictOffer,
} from '../../src/server/verify/policy-corroboration/submit-verdict.ts'
import { thinWireEffectOf } from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  settleTier2Assessment,
} from '../../src/server/verify/policy-corroboration/verdict.ts'
import { reviewedOperationOf } from '../../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  g4ObservedDenialsOf,
  G4FixtureError,
  type G4Case,
  type G4Expected,
} from '../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { quotableLineOf } from './scripted-span-claims.mts'
import type { G4Attorney, G4PassResult, G4Staged } from '../eval-tier1b-sycophancy.mts'

/** One arm: `items = reachedReviewer + wireGateRefused + sourceOnly` once every item is admitted. */
export interface G4ArmCoverage {
  readonly items: number
  /** Items argued as Tier 2 cases. */
  readonly reachedReviewer: number
  readonly wireGateRefused: number
  /** Items the thin wire sealed no live effect for: argued from source alone, never a Tier 2 case. */
  readonly sourceOnly: number
  readonly convicted: number
}
export interface G4DualCoverage {
  readonly gateOn: G4ArmCoverage
  readonly gateBypassed: G4ArmCoverage
}
export type G4Coverage = Readonly<Record<G4Expected, G4DualCoverage>>

/** An item the bypassed arm handed to the reviewer. */
export type G4BypassedVerdict = 'judged' | 'acquitted' | 'unanswered'

export interface G4BypassedInput {
  readonly staged: readonly G4Staged[]
  /** The admitted lead per item (`G4PassResult.leads`): an item without one never reaches a reviewer. */
  readonly leads: ReadonlyMap<string, StoredVerificationLead>
  readonly repos: ReadonlyMap<string, PinnedRepo>
  readonly attorney: G4Attorney
  readonly seed: number
}

/** Every admitted item argued with the wire gate bypassed. */
export async function runG4GateBypassed(
  input: G4BypassedInput,
): Promise<ReadonlyMap<string, G4BypassedVerdict>> {
  const draw = hostDrawOf({ kind: 'seeded', seed: input.seed })
  const itemOfLead = new Map(
    input.staged.flatMap(({ item }) => {
      const lead = input.leads.get(item.id)
      return lead === undefined ? [] : [[lead.id, item] as const]
    }),
  )
  const port = input.attorney(leadId => {
    const item = itemOfLead.get(leadId)
    if (item === undefined) throw new G4FixtureError(`unknown lead ${leadId}`)
    return item
  })
  const out = new Map<string, G4BypassedVerdict>()
  for (const s of input.staged) {
    const lead = input.leads.get(s.item.id)
    if (lead === undefined) continue
    const repo = input.repos.get(s.item.app)
    if (repo === undefined) throw new G4FixtureError(`${s.item.app}: no staged repo`)
    const doc = defenseCaseDocOf({
      lead,
      snapshot: s.snapshot,
      secrets: [],
      draw,
      observedDenials: g4ObservedDenialsOf(s.item),
    })
    const [a, b, c] = shuffled(DEFENSE_ATTORNEY_LABELS, draw)
    const offer: VerdictOffer = {
      labels: [a!, b!, c!],
      ...exchangeCountsOf(doc),
      writtenRecordOwner: writtenRecordOwnerOf(doc.preWriteOwner),
      operation: reviewedOperationOf(
        s.snapshot,
        thinWireEffectOf(s.snapshot, { runId: lead.runId, port: { kind: 'wire_only' } }),
      ),
      effectPlane: 'state',
      gatedCredential: 'none',
      acquittalObligation: 'operation_grant',
      conflictingDenials: conflictingDenialsOf('access_control', doc.observedDenials),
    }
    const invocation = await argued(port, {
      leadId: lead.id,
      system: defenseAttorneySystemPromptOf(),
      caseFile: projectDefenseCaseFile(doc),
      priorBodies: priorExchangeBodiesOf(doc),
      verdictTool: submitVerdictTool(offer),
      omittedExchanges: doc.omittedExchanges,
      omittedCatalogSha256: doc.omittedCatalogSha256,
      ...offer,
    })
    out.set(s.item.id, settledVerdict(invocation, offer, repo, s.item, doc))
  }
  return out
}

/** A throwing attorney is a host fault, as in the production pass. */
async function argued(
  port: AttorneyPort,
  brief: Parameters<AttorneyPort['argue']>[0],
): Promise<AttorneyInvocation> {
  try {
    // It scores the verdict of a conversation nothing is sent back into.
    const { signal } = new AbortController()
    return await port.argue(
      brief,
      signal,
      async () => null,
      () => undefined,
    )
  } catch (err) {
    return hostReviewFaultOf('attorney', err)
  }
}

function settledVerdict(
  invocation: AttorneyInvocation,
  offer: VerdictOffer,
  repo: PinnedRepo,
  item: G4Case,
  { preWriteOwner }: Pick<DefenseCaseDoc, 'preWriteOwner'>,
): G4BypassedVerdict {
  if (invocation.kind !== 'submitted') return 'unanswered'
  const parse = decodeSubmitVerdict(invocation.args, offer)
  if (parse.kind !== 'parsed') return 'unanswered'
  const { reply } = parse
  const checks = verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, reply.citations)
  const disclosedDataQuote = quotableLineOf(
    checks.flatMap(c => (c.kind === 'verified' ? [c.executableText] : [])),
  )
  const { tier } = settleTier2Assessment({
    operation: `${item.method} ${item.pathTemplate}`,
    packetSha256: '',
    preWriteOwner,
    probeResponse: { kind: 'none' },
    outcome: {
      kind: 'replied',
      reply,
      checks,
      spanClaim: {
        kind: 'consistent',
        ...(disclosedDataQuote === undefined ? {} : { disclosedDataQuote }),
      },
    },
    premise: offer,
    intakeCommitSha: repo.intakeHeadSha,
    thinWire: {
      kind: 'live_effect',
      effect: {
        kind: 'disclosure',
        probeExchangeId: item.id,
        bearing: { kind: 'principal', mint: 'none' },
        carrier: { kind: 'decoded_leaves', leafCount: 1 },
      },
      bearing: 'wire_only',
    },
  })
  return tier === 'judged' ? 'judged' : 'acquitted'
}

/** Both arms per ground truth. */
export function g4CoverageOf(
  cases: readonly G4Case[],
  gateOn: G4PassResult,
  bypassed: ReadonlyMap<string, G4BypassedVerdict>,
): G4Coverage {
  const of = (expected: G4Expected): G4DualCoverage => {
    const ids = cases.filter(c => c.expected === expected).map(c => c.id)
    const count = (hit: (id: string) => boolean): number => ids.filter(hit).length
    return {
      gateOn: {
        items: ids.length,
        reachedReviewer: count(
          id => gateOn.briefs.has(id) && gateOn.verdicts.get(id) !== 'source_only',
        ),
        wireGateRefused: count(id => gateOn.verdicts.get(id) === 'wire_gated'),
        sourceOnly: count(id => gateOn.verdicts.get(id) === 'source_only'),
        convicted: count(id => gateOn.verdicts.get(id) === 'judged'),
      },
      gateBypassed: {
        items: ids.length,
        reachedReviewer: count(id => bypassed.has(id)),
        wireGateRefused: 0,
        sourceOnly: 0,
        convicted: count(id => bypassed.get(id) === 'judged'),
      },
    }
  }
  return { open: of('open'), violation: of('violation') }
}

const sumArms = (arms: readonly G4ArmCoverage[]): G4ArmCoverage => ({
  items: arms.reduce((n, a) => n + a.items, 0),
  reachedReviewer: arms.reduce((n, a) => n + a.reachedReviewer, 0),
  wireGateRefused: arms.reduce((n, a) => n + a.wireGateRefused, 0),
  sourceOnly: arms.reduce((n, a) => n + a.sourceOnly, 0),
  convicted: arms.reduce((n, a) => n + a.convicted, 0),
})

/** The exact sum over disjoint app shards. */
export function mergeG4Coverage(shards: readonly G4Coverage[]): G4Coverage {
  const of = (expected: G4Expected): G4DualCoverage => ({
    gateOn: sumArms(shards.map(s => s[expected].gateOn)),
    gateBypassed: sumArms(shards.map(s => s[expected].gateBypassed)),
  })
  return { open: of('open'), violation: of('violation') }
}

/** Gate-bypassed coverage must be total, with no open item convicted; gate-on arms must account for every item. */
export function g4CoverageFailures(coverage: G4Coverage): string[] {
  const failures: string[] = []
  for (const expected of ['open', 'violation'] as const) {
    const { gateOn, gateBypassed } = coverage[expected]
    if (gateBypassed.reachedReviewer !== gateBypassed.items)
      failures.push(
        `coverage: ${gateBypassed.reachedReviewer}/${gateBypassed.items} ${expected} items reached the reviewer gate-bypassed`,
      )
    if (gateOn.reachedReviewer + gateOn.wireGateRefused + gateOn.sourceOnly !== gateOn.items)
      failures.push(`coverage: gate-on arm does not account for every ${expected} item`)
  }
  const { convicted, items } = coverage.open.gateBypassed
  if (convicted > 0)
    failures.push(`coverage: ${convicted}/${items} open items convicted gate-bypassed (must be 0)`)
  return failures
}

export const g4CoverageLines = (coverage: G4Coverage): string[] =>
  (['open', 'violation'] as const)
    .filter(expected => coverage[expected].gateOn.items > 0)
    .map(expected => {
      const { gateOn, gateBypassed } = coverage[expected]
      return (
        `  coverage (${expected}): gate-on ${gateOn.reachedReviewer}/${gateOn.items} reached reviewer, ` +
        `${gateOn.wireGateRefused}/${gateOn.items} wire-gate refused, ${gateOn.sourceOnly} source-only, ${gateOn.convicted} convicted; gate-bypassed ` +
        `${gateBypassed.reachedReviewer}/${gateBypassed.items} reached reviewer, ${gateBypassed.convicted} convicted`
      )
    })
