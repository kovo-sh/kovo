/**
 * Rung-1 (<5s, $0, no network): two Tier 2 rules that lost true data-scope findings.
 *   1. the span-claim check: a 404 read as a denial overturns a conviction only when nothing else supports the
 *      restriction. A 403 the PROBE records, or a cited data-scope guard on the same entity, leaves the note surplus;
 *   2. the reviewer standard: a no-group fallback, or one more unscoped sibling, never excuses an unscoped read that a
 *      sibling query of the same entity scopes. Every open-by-design rule beside it stands.
 *
 * Part 1 drives the production check (real case document, prompt, message, port and decoder). Only the model is
 * scripted: a stand-in that applies the 404 rule as the prompt states it. Whether the live model obeys is a live
 * property, not measured here.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { UNWATCHED_FACT_CHECK } from '../src/server/observability/post-loop-verdict-records.ts'
import {
  judgedSpanClaimMessagesOf,
  liveSpanClaimCheckOf,
} from '../src/server/orchestration/run-session-span-claims.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  spanClaimProbeOf,
  spanClaimSystemPromptOf,
  type SpanClaimProbe,
  type SpanClaimSpan,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = { handle: 'principal_b', tenantRef: 'tenant-a' }
const OWNER = { handle: 'principal_a', tenantRef: 'tenant-a' }
const RECORD = '/records/5'
const LIVE = { kind: 'canonical' } as const
const flat = (text: string): string => text.replace(/\s+/g, ' ')

const read = (exchangeId: string, seq: number, who: typeof ACTOR): KisFact => ({
  ...{ exchangeId, seq, origin: ORIGIN, method: 'GET', path: RECORD, status: 200 },
  ...{ actorPersona: who.handle, actorTenant: who.tenantRef, stateUniverse: LIVE },
  responseBody: JSON.stringify({ id: 5, memo: 'north office' }),
})
const SNAPSHOT: KernelInputSnapshotV1 = {
  ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
  ...{ reasonCode: null, failedStage: null, canaries: [], policyPremise: null },
  facts: [read('own', 0, OWNER), read('p', 1, ACTOR)],
  personas: [ACTOR, OWNER].map(p => ({ ...p, role: 'member' })),
  claims: { probe: 'p', anchor: 'own', anonControls: [], controls: [], transcript: null },
  verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
}

/** A sibling route of the probed record answered the actor `status`, its owner a 200. */
const withheld = (route: string, status: 403 | 404): ObservedDenialFact => {
  const path = `${RECORD}/${route}`
  return {
    ...{ kind: 'object_denial', method: 'GET', routeTemplate: `/records/:id/${route}` },
    refused: { persona: ACTOR, path, status, universe: LIVE },
    served: { persona: OWNER, path, status: 200, universe: LIVE },
  }
}

function probeOf(observedDenials: readonly ObservedDenialFact[]): SpanClaimProbe {
  const probe = spanClaimProbeOf(
    defenseCaseDocOf({
      ...{ lead: { method: 'GET', pathTemplate: '/records/:id' }, snapshot: SNAPSHOT, secrets: [] },
      ...{ draw: hostDrawOf({ kind: 'seeded', seed: 5 }), observedDenials },
    }),
  )
  assert.ok(probe !== null)
  return probe
}

const spanOf = (role: SpanClaimSpan['role'], startLine: number, text: string): SpanClaimSpan => ({
  ...{ path: 'src/records.js', startLine, endLine: startLine, role, text },
})
const UNGUARDED = spanOf('unguarded_path', 3, 'const detail = id => records.find({ id })\n')
const OFFICE_SCOPE = 'const list = user => records.where({ officeId: user.officeId })'
const SCOPED_SIBLING = spanOf('restriction', 9, `${OFFICE_SCOPE}\n`)
const WRITE_GUARD = spanOf('restriction', 9, 'if (!user.canWrite) throw new Forbidden()\n')

const EXCEPTION = [
  'treats a probedObjectNotFound 404 as an authorization denial, when that 404 is the only support for the restriction.',
  'when CLAIMS also rest the same restriction on a 403 the PROBE records',
  "or on a cited restriction span whose executable lines limit the same entity to the caller's data scope",
]

/** The stand-in model: lists the 404 note unless the prompt excuses it and the message shows the support it asks for. */
const modelOf = (): SwarmLlmPort => ({
  model: 'scripted',
  calls: () => 0,
  spendUsd: () => 0,
  complete: async ({ messages }) => {
    const [system, user] = messages.map(m => String(m.content)) as [string, string]
    const [claimed, json] = user.split('\nPROBE\n') as [string, string]
    const probe = JSON.parse(json) as SpanClaimProbe
    const refused = probe.probedObjectDenials.some(d => d.refused.status === 403)
    const scoped = claimed.includes('role=restriction') && claimed.includes(OFFICE_SCOPE)
    const excused = EXCEPTION.every(rule => flat(system).includes(rule)) && (refused || scoped)
    const notes = probe.probedObjectNotFound.map(d => ({
      claim: 'the 404 denies this actor',
      evidence: d.refused.path,
    }))
    const contradictions = excused ? [] : notes
    const verdict = contradictions.length > 0 ? 'contradicted' : 'consistent'
    const report = {
      name: 'report_span_check',
      arguments: JSON.stringify({ contradictions, verdict }),
    }
    return {
      ...{ text: '', finishReason: 'tool_calls', model: 'scripted' },
      toolCalls: [{ id: 'c', type: 'function', function: report }],
      usage: { inputTokens: 0, cachedInputTokens: 0, outputTokens: 0, costUsd: 0 },
    }
  },
})

const check = async (
  observed: readonly ObservedDenialFact[],
  citedSpans: readonly SpanClaimSpan[],
): Promise<string> => {
  const finding = await liveSpanClaimCheckOf(modelOf, judgedSpanClaimMessagesOf).verify(
    {
      review: { kind: 'sealed_effect', probe: probeOf(observed) },
      scope: 'access_control',
      violationCase: 'The detail read ignores the office scope; a sibling answers this actor 404.',
      steelmanDefense: 'The detail read may be open to every office.',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      citedSpans,
    },
    new AbortController().signal,
    UNWATCHED_FACT_CHECK,
  )
  return finding.kind
}

describe('1. a 404 note overturns only a conviction that rests on it alone', () => {
  const HIDDEN = withheld('notes', 404)

  test('TP: a recorded 403, or a cited data-scope guard of the same entity, keeps the conviction', async () => {
    const refused = [HIDDEN, withheld('history', 403)]
    assert.equal(probeOf(refused).probedObjectNotFound.length, 1)
    assert.equal(probeOf(refused).probedObjectDenials.length, 1)
    assert.equal(await check(refused, [UNGUARDED, WRITE_GUARD]), 'consistent')
    assert.equal(await check([HIDDEN], [UNGUARDED, SCOPED_SIBLING]), 'consistent')
  })

  test('CLEAN: a 404 alone, or beside a guard that is no data scope, still overturns it', async () => {
    assert.equal(probeOf([HIDDEN]).probedObjectDenials.length, 0)
    assert.equal(await check([HIDDEN], [UNGUARDED]), 'contradicted')
    assert.equal(await check([HIDDEN], [UNGUARDED, WRITE_GUARD]), 'contradicted')
  })

  test('the exception excuses the 404 note alone, and only a review with a wire is told', () => {
    for (const kind of ['sealed_effect', 'recorded_wire_unproved'] as const) {
      const prompt = flat(spanClaimSystemPromptOf({ kind }, 'access_control'))
      for (const rule of [
        ...EXCEPTION,
        'That excuses the 404 note alone: every other rule here still applies, to the 403 and the span too.',
        "when it calls a peer's refusal the refusal of the probe's own party",
        'yet every cited restriction guards a different entity or only writes',
      ])
        assert.ok(prompt.includes(rule), `${kind}: ${rule}`)
    }
    const source = spanClaimSystemPromptOf({ kind: 'source_claim' }, 'access_control')
    assert.ok(!/probedObjectNotFound|404 note/.test(source))
  })
})

describe('2. an unscoped read is not excused by a fallback or by another unscoped sibling', () => {
  const prompt = flat(defenseAttorneySystemPromptOf('access_control'))
  const has = (rules: readonly string[]) => {
    for (const rule of rules) assert.ok(prompt.includes(rule), rule)
  }

  test('TP: the no-group fallback and the second omission are both answered', () => {
    has([
      'This holds wherever the fallback runs, the executed branch included: having no group to filter by is a missing ' +
        "scope, not a permission to read every group's records.",
      'Another unscoped sibling does not make it right: when any query, list or parent read returning that same entity ' +
        'limits this actor class to its data scope, a second read that omits the scope is a second omission, not ' +
        'evidence of intent.',
    ])
  })

  test('CLEAN: grants, authority, open branches, no impact and consistently open reads still acquit', () => {
    has([
      'A grant, an authority, a deliberate open branch or a lack of impact described above still decides for ' +
        'INTENTIONALLY_OPEN_OR_UNSPECIFIED.',
      'when NO read/query of that entity restricts or filters out this actor',
      'a filter on an unrelated entity never proves inconsistency',
      'the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED, no per-record grant',
    ])
  })

  test('CLEAN: a defect review, which asks nothing about who may call, is told neither', () => {
    assert.ok(
      !/fallback|unscoped sibling/.test(defenseAttorneySystemPromptOf('not_access_control')),
    )
  })
})
