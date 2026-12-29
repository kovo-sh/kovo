/**
 * Rung 1 (<5s, `$0`): shortening the span-claim check's probe never lets a false claim about a recorded body through.
 * The real run close and the real check messages run here; only the two models are stand-ins. The checker is a literal
 * reader: it knows only the message it was sent, and reports what that message shows or tells it to report.
 *   1. decoy: prior pages fill the request, and the probe's own response refutes the claim in its last bytes;
 *   2. decoy: the probe's own response is too big for one request, and the claim rests on the part left out;
 *   3. twin: the same two cases with a claim the shown bytes confirm are judged.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { judgedSpanClaimMessagesOf } from '../src/server/orchestration/run-session-span-claims.ts'
import type { CaseBody } from '../src/server/verify/policy-corroboration/blindness.ts'
import type {
  SpanClaimCheck,
  SpanClaimProbe,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, scripted } from './helpers/post-loop-close.ts'
import { kx } from './helpers/review-lead-premise-fixture.ts'

const HEAD = '<p id="first">key rotated</p>'
const TAIL = '<p id="last">visibility: public</p>'
const pageOf = (bytes: number): string => `${HEAD}${'<li>row</li>'.repeat(bytes / 12)}${TAIL}`

/** The sealed capsule with `page` as the probe's response, beside `priors` run-wide grants that answered a whole page. */
const sealed = (page: string, priors: number): KernelInputSnapshotV1 => {
  const s = stripped()
  const ids = Array.from({ length: priors }, (_, i) => `owner-grant-${i}`)
  return {
    ...s,
    facts: [
      ...s.facts.map(f => {
        if (f.exchangeId !== s.claims.probe) return f
        const { responseJson: _json, ...fact } = f
        return { ...fact, responseBody: page }
      }),
      ...ids.map((id, i) => ({
        ...kx(id, 100 + i, 'POST', `/settings/pages/${i}`, 'owner_a', 200),
        requestBody: '{"assignee":"member_a"}',
        responseBody: pageOf(24_000),
      })),
    ] as KernelInputSnapshotV1['facts'],
    claims: { ...s.claims, priorRunGrants: ids },
  }
}

type Shown = CaseBody & { readonly hostOmittedCharacters?: number }

/** Reads only its message: `needed` is what the probe's response has to show for the claim to hold. */
const literalReader = (needed: string, seen: { user: string; probe: SpanClaimProbe }[]) =>
  ({
    verify: async input => {
      const { user } = judgedSpanClaimMessagesOf(input)
      const probe = JSON.parse(user.slice(user.lastIndexOf('\nPROBE\n') + 7)) as SpanClaimProbe
      seen.push({ user, probe })
      const response: Shown = probe.response
      assert.ok(response.kind === 'full' || response.kind === 'cut')
      if (response.text.includes(needed)) return { kind: 'consistent' }
      if (response.kind === 'full') return { kind: 'contradicted', detail: 'the body differs' }
      // What a cut body leaves out is unknown. The reader leaves the claim open only if the message says the host cut it.
      const isTold =
        (response.hostOmittedCharacters ?? 0) > 0 &&
        /states as fact what only they could show is one the evidence neither shows nor refutes \(not_established\)/.test(
          user.replace(/\s+/g, ' '),
        )
      return isTold ? { kind: 'not_established', detail: 'not shown' } : { kind: 'consistent' }
    },
  }) satisfies SpanClaimCheck

const CASES = [
  { name: 'many prior pages', page: pageOf(24_000), priors: 150, shown: 'full' },
  { name: 'one page over the request limit', page: pageOf(3_000_000), priors: 0, shown: 'cut' },
] as const

for (const { name, page, priors, shown } of CASES)
  for (const [claim, needed, judged] of [
    ['a false claim about the end of the response is withheld', 'visibility: private', 0],
    ['a claim the shown bytes confirm is judged', HEAD, 1],
  ] as const)
    test(`${name}: ${claim}`, async t => {
      const s = await closeScan(t)
      s.seal(sealed(page, priors))
      const seen: { user: string; probe: SpanClaimProbe }[] = []
      await close(
        s,
        scripted(async () => CONVICTS, literalReader(needed, seen)),
      )
      assert.equal(seen.length, 1)
      const { user, probe } = seen[0]!
      assert.match(user, /The host shows at most the first \d+ characters/)
      assert.equal(probe.response.kind, shown)
      const own = probe.timeline.filter(step => step.slot !== 'prior')
      const probeStep = own.find(step => step.slot === 'probe')
      assert.ok(probeStep !== undefined && 'same_as_top_level_probe' in probeStep)
      const background = probe.timeline.filter(step => step.slot === 'prior')
      assert.equal(background.length, priors)
      for (const step of background) {
        assert.ok('response' in step)
        const { response } = step
        assert.ok(response.kind === 'cut' && response.text.length > 0)
        const { hostOmittedCharacters } = response as Shown
        assert.equal(response.text.length + (hostOmittedCharacters ?? 0), pageOf(24_000).length)
      }
      assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, judged)
    })
