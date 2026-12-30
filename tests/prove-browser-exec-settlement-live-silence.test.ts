/**
 * The silence of a live `user.newPage()` page is never evidence: the page closes when its script returns, so the host
 * never waited for a call it would have made after load. Real lease attestation, arm context, settlement and kernel
 * (`helpers/live-witness-round.ts`).
 *   - a silent `probe` page never settles as a refutation;
 *   - a silent `control` page never confirms as the clean twin, nor hides what the host's own pre-write twin saw;
 *   - beside a settled, silent host twin the same script still confirms.
 *   - the reject names what the host saw of that control: no host twin, refused binding calls, or a visit never settled.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { twinHydrationUnsettledHint } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import type { BrowserAttestationRecord } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { appendOnly, assertSiblingHint } from './helpers/append-only-round.ts'
import { FEED, liveRound, ORIGIN } from './helpers/live-witness-round.ts'

const SILENT = { calls: 0 }
/** The host twin rendered another record of the probe's route: a same-template stand-in, not its own document. */
const STAND_IN = { doc: '/feed?item=1' }
const verdictOf = ({ out }: Awaited<ReturnType<typeof liveRound>>) =>
  [out.confirmed, out.reasonCode] as const

describe('a silent live control page', () => {
  it('never confirms on its own: the host saw no settled clean twin', async () => {
    const round = await liveRound('bob', 1, undefined, { twin: 'missing', controlPage: SILENT })
    assert.deepEqual(verdictOf(round), [false, 'browser_exec_twin_hydration_unsettled'])
  })

  it('never masks a host stand-in twin that fired before the write', async () => {
    const opts = { twin: 'fired', twinAt: STAND_IN, controlPage: SILENT } as const
    assert.deepEqual(verdictOf(await liveRound('bob', 1, undefined, opts)), [
      false,
      'clean_twin_fired',
    ])
  })

  it('leaves a settled, silent host twin in the slot: the round confirms', async () => {
    for (const twinAt of [{}, STAND_IN]) {
      const { out } = await liveRound('bob', 1, undefined, { twinAt, controlPage: SILENT })
      assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
      assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:live:2', 'r1:1:sweep:control'])
    }
  })
})

describe('a live control page that called the binding', () => {
  it('holds the clean-twin slot over a silent host twin', async () => {
    const fired = await liveRound('bob', 1, undefined, { controlPage: { calls: 1 } })
    assert.deepEqual(verdictOf(fired), [false, 'clean_twin_fired'])
    const refused = await liveRound('bob', 1, undefined, { controlPage: { calls: 0, rejected: 1 } })
    assert.deepEqual(verdictOf(refused), [false, 'browser_exec_twin_hydration_unsettled'])
  })
})

describe('a silent live probe page with no sweep to judge instead', () => {
  const unswept = { viewerArm: 'probe', settleSweep: 'unavailable' } as const
  it('settles as never observed settled, whichever clean twin the round has', async () => {
    for (const twin of [{}, { twin: 'missing', controlPage: SILENT }] as const) {
      const round = await liveRound('bob', 0, undefined, { ...unswept, ...twin })
      assert.deepEqual(verdictOf(round), [false, 'browser_exec_probe_hydration_unsettled'])
    }
  })

  it('an executing one still confirms', async () => {
    const { out } = await liveRound('bob', 1, undefined, unswept)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })
})

describe('the hint of an unsettled clean twin names its cause', () => {
  const REJECT = [false, 'browser_exec_twin_hydration_unsettled'] as const
  /** The v1 script members a hint must never send the model back to. */
  const RETIRED = /kovo\.(http|bind|prove|diff|browser)\b|browser\.visit/

  it('a live page with no host twin: have the viewer GET the exact URL before planting', async () => {
    const round = await liveRound('bob', 1, undefined, { twin: 'missing', controlPage: SILENT })
    assert.deepEqual(verdictOf(round), REJECT)
    const hint = round.out.hint ?? ''
    assert.ok(hint.includes(`user.fetch('${FEED}')`), hint)
    assert.match(hint, /as 'bob'/)
    assert.match(hint, /no settled pre-write render/)
    assert.doesNotMatch(hint, RETIRED)
  })

  it('refused binding calls: the control page is not clean', async () => {
    const controlPage = { calls: 0, rejected: 2 }
    const round = await liveRound('bob', 1, undefined, { controlPage })
    assert.deepEqual(verdictOf(round), REJECT)
    const hint = round.out.hint ?? ''
    assert.match(hint, /called the host execution binding 2 time\(s\)/)
    assert.doesNotMatch(hint, /user\.fetch/)
    assert.doesNotMatch(hint, RETIRED)
  })

  it('a visit that never settled: its outcome, never the GET advice', () => {
    const nav = {
      rejectedAttempts: 0,
      callbackCount: 0,
      persona: 'bob',
      committedUrls: [FEED],
      finalPageUrl: null,
    }
    const probe = {
      ...nav,
      attestationNonce: 'n'.repeat(16),
    } as unknown as BrowserAttestationRecord
    const outcomes = [
      { kind: 'budget_exhausted', cycles: 1, inflightRequests: 2, elapsedMs: 900 },
      { kind: 'dom_idle_network_unobserved', cycles: 1, reason: 'test', elapsedMs: 900 },
      { kind: 'unreadable', reason: 'test', elapsedMs: 900 },
    ] as const
    for (const hydration of outcomes) {
      const hint = twinHydrationUnsettledHint(
        { ...probe, hydration },
        {
          probe,
          blocker: { kind: 'none' },
          storedWrite: true,
        },
      )
      assert.match(hint, new RegExp(`never settled \\(${hydration.kind} after 900ms\\)`))
      assert.doesNotMatch(hint, /user\.fetch/)
      assert.doesNotMatch(hint, RETIRED)
    }
  })

  it('a live control of a URL-delivered payload is never told to plant', () => {
    const live = { rejectedAttempts: 0, callbackCount: 0, hydration: null } as unknown
    const twin = live as BrowserAttestationRecord
    const hint = twinHydrationUnsettledHint(twin, {
      probe: twin,
      blocker: { kind: 'none' },
      storedWrite: false,
    })
    assert.match(hint, /one page\.goto\(/)
    assert.doesNotMatch(hint, /planting write/)
    assert.doesNotMatch(hint, RETIRED)
  })
})

describe('an unsettled clean twin of an append-only create route', () => {
  /** Bob's live control page opened the sibling, which no earlier read let the host render itself. */
  const controlPage = { ...SILENT, path: '/posts/41' }
  const hintOf = async (opts: Parameters<typeof appendOnly>[0]) => {
    const round = await appendOnly({ controlPage, ...opts })
    assert.deepEqual(verdictOf(round), [false, 'browser_exec_twin_hydration_unsettled'])
    return round.out.hint ?? ''
  }

  for (const created of ['location', 'redirect', 'json'] as const)
    it(`an id the write minted (${created}): a harmless sibling, never the created URL`, async () => {
      const hint = await hintOf({ created })
      assert.match(hint, /live user\.newPage\(\) page/)
      assert.ok(hint.includes(`The probe URL ('${ORIGIN}/posts/42') carries an id minted by`), hint)
      assertSiblingHint(hint)
    })

  for (const status of [404, 302])
    it(`a pre-write read answered ${status}: names it, then the sibling`, async () => {
      const hint = await hintOf({
        before: [{ persona: 'bob', method: 'GET', path: '/posts/42', status }],
      })
      assert.ok(hint.includes(`request to '${ORIGIN}/posts/42' answered ${status} (not 2xx)`), hint)
      assertSiblingHint(hint)
    })
})

describe('where the created id sits in the probe URL', () => {
  const template = async (probePath: string, responseBody: string) => {
    const write = { method: 'POST', path: '/files', status: 201, answer: { responseBody } }
    const opts = { twin: 'missing', before: [], probePath, write } as const
    return (await liveRound('bob', 1, undefined, opts)).out.hint ?? ''
  }

  it('a file stem or a query value names it, whole tokens only', async () => {
    assert.match(await template('/files/42.svg', '{"id":42}'), /route template '\/files\/:id\.svg'/)
    assert.match(await template('/file?id=42', '{"id":42}'), /route template '\/file' and query/)
    assert.doesNotMatch(await template('/files/42.svg', '{"id":1420}'), /sibling/)
  })
})

describe('the harmless sibling the hint asks for', () => {
  it('pairs by route template and the round confirms', async () => {
    const { out, visits } = await appendOnly({
      before: [
        {
          persona: 'alice',
          method: 'POST',
          path: '/posts',
          status: 201,
          answer: { responseBody: '{"id":41}' },
        },
        { persona: 'bob', method: 'GET', path: '/posts/41', status: 200 },
      ],
    })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(visits, [`${ORIGIN}/posts/41`])
    assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:live:1', 'r1:1:sweep:control'])
  })
})

describe('a page the write did not create keeps the pre-fetch hint', () => {
  const prefetchHint = async (opts: Parameters<typeof liveRound>[3]) => {
    const { out } = await liveRound('bob', 1, undefined, { controlPage: SILENT, ...opts })
    assert.equal(out.reasonCode, 'browser_exec_twin_hydration_unsettled')
    const hint = out.hint ?? ''
    assert.match(hint, /have that viewer GET the exact URL with a 2xx answer/)
    assert.doesNotMatch(hint, /sibling/)
  }
  const headerCustody = { locationCount: 1, headerTruncated: false }

  it('a form post that redirects back to a fixed page nobody read', () =>
    prefetchHint({
      before: [],
      write: {
        method: 'POST',
        path: '/comments',
        status: 303,
        answer: { responseHeaders: { location: '/feed' }, responseBody: '', headerCustody },
      },
    }))

  it("another persona's refused read, which the host never renders from", () =>
    prefetchHint({
      before: [{ persona: 'anon', method: 'GET', path: '/feed', status: 302 }],
    }))

  it('an update of a record its request already named', () =>
    prefetchHint({
      before: [],
      controlPage: { ...SILENT, path: '/posts/41' },
      probePath: '/posts/42',
      write: {
        method: 'POST',
        path: '/posts/42/edit',
        status: 303,
        answer: { responseHeaders: { location: '/posts/42' }, responseBody: '', headerCustody },
      },
    }))
})
