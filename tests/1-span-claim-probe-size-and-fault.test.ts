/**
 * Rung 1 (<5s, `$0`, loopback only): one oversized page, or one broken review, never costs a run its settled verdicts.
 *   1. recorded bodies over the inline length are cut and marked `cut` in the span-claim check's message; a probe of
 *      short bodies stays verbatim, and the real check over the real provider transport settles such a claim;
 *   2. a lead whose review faults is named on the pass's end event, and its siblings' verdicts are kept.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { SPAN_CLAIM_INLINE_BODY_CHARS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { judgedSpanClaimMessagesOf } from '../src/server/orchestration/run-session-span-claims.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { defaultMaxRequestBytes } from '../src/server/runtime/llm/provider-core-options.ts'
import { defenseCaseDocOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  SPAN_CLAIM_TOOL_NAME,
  spanClaimProbeOf,
  type SpanClaimCheckInput,
  type SpanClaimProbe,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, onPath, REVOKE, stripped } from './helpers/close-scan.ts'
import {
  close,
  CONVICTS,
  modelServer,
  scripted,
  type Scan,
} from './helpers/post-loop-close.ts'
import { checkLive, DISCLAIMED, DISCLAIMS, disclaimerInputOf } from './helpers/disclaimer-review.ts'
import { kx, ROTATE } from './helpers/review-lead-premise-fixture.ts'

/** Quotes, newlines and multi-byte text: the request's escaped form is far larger than the page. */
const ROW = '<tr class="row">\n\t<td data-id="7">Größe 🔑</td>\n</tr>\n'
const pageOf = (bytes: number): string =>
  `<!doctype html>\n${ROW.repeat(Math.ceil(bytes / Buffer.byteLength(ROW)))}`
const BIG_PAGE = pageOf(4.6 * 1024 * 1024)

/** The sealed capsule with `page` as what the application answered the probe. */
const answering = (page: string, snapshot = stripped()): KernelInputSnapshotV1 => ({
  ...snapshot,
  facts: snapshot.facts.map(f => {
    if (f.exchangeId !== snapshot.claims.probe) return f
    const { responseJson: _json, ...fact } = f
    return { ...fact, responseBody: page }
  }),
})

function probeOf(snapshot: KernelInputSnapshotV1): SpanClaimProbe {
  const probe = spanClaimProbeOf(
    defenseCaseDocOf({
      lead: { method: 'POST', pathTemplate: ROTATE },
      snapshot,
      secrets: [],
      draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
      observedDenials: [],
    }),
  )
  assert.ok(probe !== null)
  return probe
}

const inputOf = (probe: SpanClaimProbe, cited = 'handler()\n'): SpanClaimCheckInput =>
  disclaimerInputOf({
    review: { kind: 'sealed_effect', probe },
    citedSpans: [{ path: 'a.js', startLine: 1, endLine: 1, text: cited }],
  })

/** The probe without the host's own list of planted values, which the check never sees. */
const listed = ({
  hostMints: _own,
  credentialSignIn,
  mintedCredential,
  gatedCredential,
  authorityGain,
  ...rest
}: SpanClaimProbe) => ({
  ...rest,
  ...(credentialSignIn === 'none' ? {} : { credentialSignIn }),
  ...(mintedCredential === 'none' ? {} : { mintedCredential }),
  ...(gatedCredential === 'none' ? {} : { gatedCredential }),
  ...(authorityGain === 'none' ? {} : { authorityGain }),
})

/** The check's prompt, what the model reads as its probe, and its size inside a JSON request. */
function askedOf(input: SpanClaimCheckInput) {
  const messages = judgedSpanClaimMessagesOf(input, 'standard')
  const at = messages.user.lastIndexOf('\nPROBE\n')
  return {
    user: messages.user,
    shown: JSON.parse(messages.user.slice(at + '\nPROBE\n'.length)) as SpanClaimProbe,
    bytes: Buffer.byteLength(JSON.stringify(messages)),
  }
}

test('a big page is cut and marked, and everything small stays verbatim', () => {
  const probe = probeOf(answering(BIG_PAGE))
  assert.ok(Buffer.byteLength(JSON.stringify(probe)) > defaultMaxRequestBytes)
  const { user, shown, bytes } = askedOf(inputOf(probe))
  assert.ok(bytes < 0.6 * defaultMaxRequestBytes, `${bytes} bytes leave the envelope its room`)

  assert.ok(shown.response.kind === 'cut')
  assert.ok(BIG_PAGE.startsWith(shown.response.text))
  // No more is cut than has to be: the inline length, less at most half of a surrogate pair.
  assert.ok(shown.response.text.length >= SPAN_CLAIM_INLINE_BODY_CHARS - 1)
  assert.ok(user.includes(`first ${shown.response.text.length} characters of each recorded body`))
  // The probe is also a step of its own timeline, which refers to it instead of repeating the prefix.
  const isProbe = (s: SpanClaimProbe['timeline'][number]) => s.slot === 'probe'
  assert.equal(user.split(JSON.stringify(shown.response.text)).length, 2, 'the page is shown once')
  assert.deepEqual(shown.timeline.find(isProbe), probe.timeline.find(isProbe))
  // Nothing else changed: the small bodies, the statuses, the parties and the order.
  assert.deepEqual(
    shown.timeline.filter(s => !isProbe(s)),
    probe.timeline.filter(s => !isProbe(s)),
  )
  assert.deepEqual(
    { ...shown, response: null, timeline: null },
    { ...listed(probe), response: null, timeline: null },
  )
})

test('the bound counts the cited lines too, and never splits a character', () => {
  const probe = probeOf(answering('🔑'.repeat(1_500_000)))
  for (const cited of ['a\n', 'ab\n', 'const x = "1"\n'.repeat(60_000)]) {
    const { shown, bytes } = askedOf(inputOf(probe, cited))
    assert.ok(bytes < 0.6 * defaultMaxRequestBytes, `${bytes}`)
    assert.ok(shown.response.kind === 'cut')
    assert.match(shown.response.text, /^(?:🔑)+$/u)
  }
})

test('a probe of short bodies is verbatim, up to the inline length', () => {
  for (const page of ['<p>small</p>', 'z'.repeat(SPAN_CLAIM_INLINE_BODY_CHARS)]) {
    const probe = probeOf(answering(page))
    assert.deepEqual(probe.response, { kind: 'full', text: page })
    const { user, shown } = askedOf(inputOf(probe))
    assert.deepEqual(shown, listed(probe))
    assert.ok(user.endsWith(`\n\nPROBE\n${JSON.stringify(listed(probe), null, 2)}`))
    assert.doesNotMatch(user, /The host shows at most/)
  }
})

const endsOf = (s: Scan) =>
  s.storage
    .eventsAfter(s.runId, 0)
    .filter(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
const judgedLeadsOf = (s: Scan): readonly string[] =>
  s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).map(row => row.leadId)
const leadIdOn = (s: Scan, path: string): string => {
  const [lead, ...others] = s.leads().filter(l => l.pathTemplate === path)
  assert.ok(lead !== undefined && others.length === 0, path)
  return lead.id
}

test('the live check settles a claim whose whole probe is over the provider limit', async t => {
  const page = pageOf(1.6 * 1024 * 1024)
  const answered = answering(page)
  const sealed: KernelInputSnapshotV1 = {
    ...answered,
    facts: [
      ...answered.facts,
      {
        ...kx('owner-grant', 100, 'POST', '/settings/pages/1', 'owner_a', 200),
        requestBody: '{"assignee":"member_a"}',
        responseBody: page,
      },
    ] as KernelInputSnapshotV1['facts'],
    claims: { ...answered.claims, priorRunGrants: ['owner-grant'] },
  }
  const whole = JSON.stringify(probeOf(sealed), null, 2)
  assert.ok(Buffer.byteLength(JSON.stringify(whole)) > defaultMaxRequestBytes)
  const { bodies, profile } = await modelServer(t, [
    { text: '', calls: [{ name: SPAN_CLAIM_TOOL_NAME, arguments: DISCLAIMS }] },
  ])
  const finding = await checkLive(await closeScan(t), profile, { snapshot: sealed })
  assert.deepEqual([finding, bodies.length], [DISCLAIMED, 1], 'the check was sent, once')
  assert.ok(Buffer.byteLength(bodies[0]!) < defaultMaxRequestBytes)
})

for (const [name, error] of [
  ['a refused request size', new ProviderFailureError('too large', { kind: 'request_size_limit' })],
  ['a network error', new TypeError('fetch failed')],
] as const)
  test(`${name} on one lead keeps its sibling's verdict, and the pass settles`, async t => {
    const s = await closeScan(t)
    s.seal(stripped())
    s.seal(onPath(stripped(), REVOKE))
    await close(
      s,
      scripted(async ({ caseFile }) => {
        if (!caseFile.includes(REVOKE)) return CONVICTS
        // The first lead convicts at once; this one's fault comes only after that verdict is stored.
        while (judgedLeadsOf(s).length === 0) await new Promise(resolve => setImmediate(resolve))
        throw error
      }),
    )
    assert.deepEqual(judgedLeadsOf(s), [leadIdOn(s, ROTATE)])
    const [end, ...more] = endsOf(s)
    assert.deepEqual([end?.kind, more], [TIER2_JUDGED_EVENT.settled, []])
    assert.deepEqual(end?.detail['outcomes'], { judged: 1, 'faulted.lead_fault': 1 })
    assert.deepEqual(end?.detail['faultedLeads'], [
      { leadId: leadIdOn(s, REVOKE), stage: 'attorney', detail: error.message },
    ])
  })

test("a verdict the store refuses is its own lead's fault: the sibling settles", async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  s.seal(onPath(stripped(), REVOKE))
  s.storage.client.exec(
    `CREATE TRIGGER refuse_one BEFORE INSERT ON policy_corroborated_assessments
     WHEN NEW.lead_id = (SELECT id FROM verification_leads WHERE path_template = '${REVOKE}')
     BEGIN SELECT RAISE(ABORT, 'disk full'); END`,
  )
  await close(
    s,
    scripted(async () => CONVICTS),
  )
  assert.deepEqual(judgedLeadsOf(s), [leadIdOn(s, ROTATE)])
  const [end, ...more] = endsOf(s)
  assert.deepEqual([end?.kind, more], [TIER2_JUDGED_EVENT.settled, []])
  assert.deepEqual(end?.detail['faultedLeads'], [
    { leadId: leadIdOn(s, REVOKE), stage: 'settlement', detail: 'disk full' },
  ])
})
