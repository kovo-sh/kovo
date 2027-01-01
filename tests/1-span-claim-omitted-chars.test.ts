/**
 * Rung 1 (<5s, `$0`): what the host leaves out of a too big probe is unknown to the span-claim check, never a contradiction.
 *   1. the notice sends a claim that rests on omitted characters to the general `not_established` rule, and over the real
 *      provider transport the reviewer is then asked once and its conviction is judged;
 *   2. what the claims quote deep inside a big body is shown verbatim at its offset, and uncited text is cut first;
 *   3. a claim the shown bytes refute is still contradicted and withheld.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import {
  SPAN_CLAIM_EXCERPT_CONTEXT_CHARS,
  SPAN_CLAIM_REQUEST_MAX_BYTES,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { judgedSpanClaimMessagesOf } from '../src/server/orchestration/run-session-span-claims.ts'
import { defenseCaseDocOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  SPAN_CLAIM_TOOL,
  SPAN_CLAIM_TOOL_NAME,
  spanClaimProbeOf,
  type SpanClaimCheck,
  type SpanClaimProbe,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  fitProbe,
  requestBytesOf,
} from '../src/server/verify/policy-corroboration/span-claim-probe-fit.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import {
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  scripted,
  verdict,
} from './helpers/post-loop-close.ts'
import { ROTATE } from './helpers/review-lead-premise-fixture.ts'

/** Alone as long as the whole request may be, so no prefix reaches what follows it. */
const FILLER = '<li>row</li>'.repeat(Math.ceil(SPAN_CLAIM_REQUEST_MAX_BYTES / 12))
const MORE = '<li>row</li>'.repeat(10_000)
const CITED = '"visibility":"tenant_b_only"'
const PLAIN = 'signing key 🔑 rotated by member_a'
const PAGE = `<p>first</p>${FILLER}${CITED}${MORE}${PLAIN}${MORE}`

interface ShownCut {
  readonly kind: 'cut'
  readonly text: string
  readonly citedExcerpts: readonly { readonly offset: number; readonly text: string }[]
  readonly hostOmittedCharacters: number
}

const answering = (page: string): KernelInputSnapshotV1 => {
  const s = stripped()
  return {
    ...s,
    facts: s.facts.map(f => {
      if (f.exchangeId !== s.claims.probe) return f
      const { responseJson: _json, ...fact } = f
      return { ...fact, responseBody: page }
    }),
  }
}

function probeOf(page: string): SpanClaimProbe {
  const probe = spanClaimProbeOf(
    defenseCaseDocOf({
      lead: { method: 'POST', pathTemplate: ROTATE },
      ...{ snapshot: answering(page), secrets: [], observedDenials: [] },
      draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
    }),
  )
  assert.ok(probe !== null)
  return probe
}

function cutOf(probe: SpanClaimProbe, claims: readonly string[]) {
  const fitted = fitProbe(probe, 0, claims, 'standard')
  assert.ok(fitted.kind === 'bodies_cut')
  assert.ok(requestBytesOf(fitted.json) <= SPAN_CLAIM_REQUEST_MAX_BYTES)
  const shown = JSON.parse(fitted.json) as SpanClaimProbe
  return { shown, response: shown.response as ShownCut, notice: fitted.notice.join(' ') }
}

/** Every shown part stands in `page` where the body says it does, and the count is exactly the rest. */
function assertExact(page: string, body: ShownCut): void {
  assert.equal(body.kind, 'cut')
  assert.ok(page.startsWith(body.text))
  let end = body.text.length
  let shown = end
  for (const { offset, text } of body.citedExcerpts) {
    assert.ok(offset >= end, 'no character is shown twice')
    assert.equal(page.slice(offset, offset + text.length), text)
    end = offset + text.length
    shown += text.length
  }
  assert.equal(body.hostOmittedCharacters, page.length - shown)
}

/** `quote` where `page` first holds it, with the context the host shows on both sides. */
const excerptOf = (page: string, quote: string) => {
  const offset = page.indexOf(quote) - SPAN_CLAIM_EXCERPT_CONTEXT_CHARS
  const end = page.indexOf(quote) + quote.length + SPAN_CLAIM_EXCERPT_CONTEXT_CHARS
  return { offset, text: page.slice(offset, end) }
}

test('the notice leaves omitted characters to the general not_established rule', () => {
  const { notice, response } = cutOf(probeOf(PAGE), [])
  assert.doesNotMatch(notice, /contradicted|opposingQuote|this replaces the rule/)
  assert.match(notice, /hostOmittedCharacters counts the characters not shown/)
  assert.match(notice, /refutes no claim, .* neither shows nor refutes \(not_established\)/)
  assert.deepEqual(response.citedExcerpts, [])
  assertExact(PAGE, response)
})

test('quoted bytes deep inside a big body are shown verbatim, uncited text is cut first', () => {
  const probe = probeOf(PAGE)
  const { response } = cutOf(probe, [
    `The member's reply holds ${CITED}, which isn't the member's own.`,
    `It says \`${PLAIN}\`, and "no such text" stands nowhere.`,
  ])
  assert.deepEqual(response.citedExcerpts, [excerptOf(PAGE, CITED), excerptOf(PAGE, PLAIN)])
  assert.ok(response.text.length > 0)
  assertExact(PAGE, response)
})

/** `base` with one `slot=prior` step for each of `pages`. */
const withPriors = (base: SpanClaimProbe, pages: readonly string[]): SpanClaimProbe => {
  const [step] = base.timeline
  assert.ok(step !== undefined)
  const { exchangeId, method, path, status, party, fork, database } = step
  const priors = pages.map(
    (text, i) =>
      ({
        ...({ exchangeId, slot: 'prior', method, path, status, party, fork, database } as const),
        ...({ request: { kind: 'none' }, response: { kind: 'full', text } } as const),
        responseContentType: null,
        step: 100 + i,
      }) as const,
  )
  return { ...base, timeline: [...base.timeline, ...priors] }
}

const lastBodyOf = (probe: SpanClaimProbe): ShownCut => {
  const log = probe.timeline.at(-1)!
  assert.ok('response' in log)
  return log.response as ShownCut
}

test('a quote the prefix shows, whole or in part, is not shown twice', () => {
  const probe = probeOf(PAGE)
  const { response } = cutOf(probe, ['It opens with "<p>first</p>".'])
  assert.deepEqual(response.citedExcerpts, [])
  // One bound for two bodies: a quote across it in one of them, whose rest follows the prefix.
  const rows = Array.from({ length: 150_000 }, (_, i) => `<li>${i}</li>`).join('')
  const two = withPriors(probeOf('<p>small</p>'), [FILLER, rows])
  const bound = lastBodyOf(cutOf(two, []).shown).text.length
  const quote = rows.slice(bound - 500, bound + 50)
  const across = lastBodyOf(cutOf(two, [`It lists \`${quote}\`.`]).shown)
  assert.equal(across.citedExcerpts.length, 1)
  assert.equal(across.citedExcerpts[0]!.offset, across.text.length)
  const context = rows.slice(bound + 50, bound + 50 + SPAN_CLAIM_EXCERPT_CONTEXT_CHARS)
  assert.ok((across.text + across.citedExcerpts[0]!.text).endsWith(quote + context))
  assertExact(rows, across)
})

test('a quote from a prior step is kept while the prior bodies are cut', () => {
  const base = probeOf('<p>small</p>')
  const { shown } = cutOf(withPriors(base, [PAGE]), [`It held ${CITED}.`])
  const body = lastBodyOf(shown)
  assert.deepEqual(body.citedExcerpts, [excerptOf(PAGE, CITED)])
  assertExact(PAGE, body)
  assert.deepEqual(shown.response, base.response)
})

test('quotes too big for the request give way to prefixes: the request still fits', () => {
  const { response } = cutOf(probeOf(PAGE), [`\`${PAGE}\``])
  assert.deepEqual(response.citedExcerpts, [])
  assert.ok(response.text.length > 0)
  assertExact(PAGE, response)
})

const convicting = (violationCase: string) => {
  assert.ok(CONVICTS.kind === 'submitted')
  return verdict({ ...(CONVICTS.args as object), violationCase })
}

for (const [name, claimed, judged] of [
  ['TP: a true quote from deep inside the page is judged', CITED, 1],
  ['CLEAN: a quote the page does not hold is withheld', '"visibility":"everyone"', 0],
] as const)
  test(name, async t => {
    const s = await closeScan(t)
    s.seal(answering(PAGE))
    // A literal reader of the real message: it confirms a quote it is shown, and leaves any other one open.
    const reader: SpanClaimCheck = {
      verify: async input => {
        const { user } = judgedSpanClaimMessagesOf(input, 'standard')
        const probe = JSON.parse(user.slice(user.lastIndexOf('\nPROBE\n') + 7)) as SpanClaimProbe
        const { text, citedExcerpts } = probe.response as ShownCut
        const isShown = [text, ...citedExcerpts.map(e => e.text)].some(p => p.includes(claimed))
        return isShown ? { kind: 'consistent' } : { kind: 'not_established', detail: 'not shown' }
      },
    }
    await close(
      s,
      scripted(async () => convicting(`The reply holds ${claimed}.`), reader),
    )
    assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, judged)
  })

/** A run closed over the real provider transport: the first check answers `report`, the next one `consistent`. */
async function reviewedTwice(t: TestContext, report: object) {
  const s = await closeScan(t)
  s.seal(answering(PAGE))
  const call = (name: string, args: unknown) => ({
    ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
  })
  const submits = (text: string) => {
    const reply = convicting(text)
    assert.ok(reply.kind === 'submitted')
    return call('submit_verdict', reply.args)
  }
  const { bodies, profile } = await modelServer(t, [
    submits('The page ends with a private row.'),
    call(SPAN_CLAIM_TOOL_NAME, report),
    submits('The rotate handler has no role check.'),
    call(SPAN_CLAIM_TOOL_NAME, { verdict: 'consistent' }),
  ])
  await close(s, liveBinder(profile))
  assert.ok(bodies[1]!.includes(SPAN_CLAIM_TOOL.name))
  assert.match(bodies[1]!, /The host shows at most the first \d+ characters/)
  return {
    requests: bodies.length,
    judged: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
  }
}

test('a claim left open on omitted characters goes back to its reviewer, and the conviction is judged', async t => {
  const open = { claim: 'the page ends with a private row', evidence: 'hostOmittedCharacters' }
  const end = await reviewedTwice(t, { verdict: 'not_established', unestablished: [open] })
  assert.deepEqual(end, { requests: 4, judged: 1 })
})

test('CLEAN: a claim the shown bytes of a cut body refute is contradicted and withheld', async t => {
  const s = await closeScan(t)
  s.seal(answering(PAGE))
  let asked = ''
  await close(
    s,
    scripted(async () => convicting('The reply opens with <p>last</p>.'), {
      verify: async input => {
        asked = judgedSpanClaimMessagesOf(input, 'standard').user
        return asked.includes('"text": "<p>first</p>')
          ? { kind: 'contradicted', detail: 'it opens with <p>first</p>' }
          : { kind: 'consistent' }
      },
    }),
  )
  assert.match(asked, /The host shows at most the first \d+ characters/)
  assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, 0)
})
