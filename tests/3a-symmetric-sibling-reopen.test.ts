/**
 * Rung 1 (hermetic, `$0`, < 5s): a conviction waits for the first reviews of its resource exactly as an acquittal does, and
 * is asked ONCE more when they cited lines it did not, told only where to read.
 *
 * The real pass runs over real case files, capsules and git intake; only the attorney model is scripted.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildReviewPage } from '../src/server/observability/post-loop-review-page.ts'
import { leadRows } from '../src/server/observability/post-loop-passes.ts'
import {
  acquits,
  AUTHZ,
  convicts,
  DOC,
  HISTORY,
  passOf,
  READ,
  route,
  SCOPED_LIST,
  SCOPED_WRITE,
  suspects,
  undecided,
  type Cite,
} from './helpers/sibling-review-pass.ts'

const LIST = '/api/docs'
const VERDICT_WORDS =
  /EXPLICIT_|INTENTIONALLY_|INSUFFICIENT_|confidence|convict|acquit|violat|vulnerab|safe|flaw|sibling|review|role|unguarded|restrict|verdict/i

const CONVICTS = convicts(READ, SCOPED_LIST)

type Pass = Awaited<ReturnType<typeof passOf>>
/** What the second case file of `held` adds to its first. */
const addedTo = ({ briefs }: Pass): string => {
  const [first, second, ...more] = briefs['held']!
  assert.ok(first && second && more.length === 0, 'reviewed exactly twice')
  assert.equal(second.system, first.system)
  assert.ok(second.caseFile.startsWith(first.caseFile))
  return second.caseFile.slice(first.caseFile.length)
}
/** Whose answer the run timeline says `held` settled on. */
const decidedBy = (run: Pass) => {
  const { bodies, id } = run.rows()
  const row = leadRows(id, bodies, false).find(r => r.leadId === 'held')!
  return buildReviewPage(run.events(), row.reviewId!, text => text, null)?.second?.decidedBy
}

describe('1. a conviction reopens once on lines it never read', () => {
  test('CLEAN: it is shown bare locations alone, and its second answer settles the case', async t => {
    const run = await passOf(t, DOC, {
      held: { route, review: (_b, nth) => (nth === 1 ? CONVICTS : acquits(READ, AUTHZ)) },
      sibling: { route: HISTORY, review: () => acquits(READ, SCOPED_LIST, AUTHZ) },
    })
    // The sibling acquitted the handler `held` convicted, so it is asked once more as well.
    assert.deepEqual(run.reviews, { held: 2, sibling: 2 })
    assert.equal(run.summary.siblingReopened, 2)
    const [blank, , , ...places] = addedTo(run).split('\n').slice(1)
    assert.equal(blank, '')
    assert.deepEqual(
      places,
      [SCOPED_LIST, READ, AUTHZ]
        .toSorted(([a, from], [b, to]) => (a < b ? -1 : a > b ? 1 : from - to))
        .map(([path, from, to]) => `  ${JSON.stringify(path)} lines ${from}-${to}`),
    )
    assert.doesNotMatch(addedTo(run), VERDICT_WORDS)
    // The withdrawn conviction left no row.
    assert.deepEqual(run.judged, [])
    assert.equal(run.endOf('held')?.assessment.reason, 'label_intentionally_open')
    assert.equal(typeof run.endOf('held')?.acquittalKey, 'string')
  })

  test('TP: a second conviction is recorded once, and never reopened again', async t => {
    const run = await passOf(t, DOC, {
      held: { route, review: () => CONVICTS },
      sibling: { route: HISTORY, review: () => acquits(READ, SCOPED_LIST, AUTHZ) },
    })
    assert.deepEqual(run.reviews, { held: 2, sibling: 2 })
    assert.deepEqual(run.judged, ['held'])
    assert.equal(decidedBy(run), 'second')
  })

  test('nothing the second reviewer is shown depends on what either first review concluded', async t => {
    const cites = [READ, SCOPED_LIST] as const
    const others = [READ, SCOPED_LIST, AUTHZ] as const
    const shown = new Set<string>()
    for (const own of [convicts(...cites), acquits(...cites)])
      for (const sibling of [convicts(...others), acquits(...others), undecided(...others)]) {
        const run = await passOf(t, DOC, {
          held: { route, review: () => own },
          sibling: { route: LIST, review: () => sibling },
        })
        assert.equal(run.reviews['held'], 2)
        shown.add(addedTo(run))
      }
    assert.equal(shown.size, 1)
  })
})

describe('2. what reopens no conviction', () => {
  test('siblings that cited nothing new, or none at all', async t => {
    for (const sibling of [acquits(READ), acquits(READ, SCOPED_LIST), undecided(SCOPED_LIST)]) {
      const run = await passOf(t, DOC, {
        held: { route, review: () => CONVICTS },
        sibling: { route: '/api/docs', review: () => sibling },
      })
      assert.equal(run.reviews['held'], 1)
      assert.deepEqual(run.judged, ['held'])
    }
    const alone = await passOf(t, DOC, {
      held: { route, review: () => CONVICTS },
      other: { route: '/api/members/:id', review: () => acquits(AUTHZ) },
    })
    assert.deepEqual([alone.reviews, alone.judged], [{ held: 1, other: 1 }, ['held']])
    assert.equal(alone.summary.siblingReopened, 0)
  })

  test('an undecided answer still settles at once', async t => {
    // It cites no unguarded path, so it earns no fresh retry either.
    const run = await passOf(t, DOC, {
      held: { route, review: () => undecided(SCOPED_WRITE) },
      sibling: { route: HISTORY, review: () => undecided(AUTHZ) },
    })
    assert.deepEqual([run.reviews, run.summary.siblingReopened], [{ held: 1, sibling: 1 }, 0])
  })
})

describe('3. TP: a conviction given in time is never lost to its second review', () => {
  test('a second review without an answer leaves it standing', async t => {
    for (const second of ['no_verdict', 'throws'] as const) {
      const run = await passOf(t, DOC, {
        held: {
          route,
          review: (_b, nth) => {
            if (nth === 1) return CONVICTS
            if (second === 'throws') throw new Error('sandbox gone')
            return { kind: 'no_verdict', detail: 'silent' }
          },
        },
        sibling: { route: HISTORY, review: () => acquits(AUTHZ) },
      })
      assert.equal(run.reviews['held'], 2)
      assert.deepEqual(run.judged, ['held'])
      assert.equal(run.summary.faulted, 0)
      assert.equal(decidedBy(run), 'first')
    }
  })

  test('a second conviction on a line that does not exist leaves it standing', async t => {
    const nowhere: Cite = ['src/docs.js', 900, 901]
    const run = await passOf(t, DOC, {
      held: { route, review: (_b, nth) => (nth === 1 ? CONVICTS : convicts(READ, nowhere)) },
      sibling: { route: HISTORY, review: () => acquits(AUTHZ) },
    })
    assert.equal(run.reviews['held'], 2)
    assert.deepEqual(run.judged, ['held'])
    assert.equal(decidedBy(run), 'first')
  })

  test('a second review that is only fairly sure leaves it standing', async t => {
    const run = await passOf(t, DOC, {
      held: {
        route,
        review: (_b, nth) => (nth === 1 ? CONVICTS : suspects(READ, SCOPED_LIST, AUTHZ)),
      },
      sibling: { route: HISTORY, review: () => acquits(AUTHZ) },
    })
    assert.equal(run.reviews['held'], 2)
    assert.deepEqual(run.judged, ['held'])
    assert.equal(decidedBy(run), 'first')
  })

  test('the wall during its second review leaves it standing', async t => {
    const wall = new AbortController()
    const run = await passOf(
      t,
      DOC,
      {
        held: {
          route,
          review: (_b, nth) => {
            if (nth === 2) wall.abort(new Error('run wall'))
            return nth === 1 ? CONVICTS : acquits(READ, AUTHZ)
          },
        },
        sibling: { route: HISTORY, review: () => undecided(AUTHZ) },
      },
      { wall },
    )
    assert.equal(run.reviews['held'], 2)
    assert.deepEqual(run.judged, ['held'])
    assert.equal(run.summary.wallExhausted, 0)
    assert.equal(decidedBy(run), 'first')
  })

  test('the wall while it waits for a sibling leaves it standing', async t => {
    const wall = new AbortController()
    const run = await passOf(
      t,
      DOC,
      {
        held: {
          route,
          review: () => {
            // After the first review has settled, while its sibling is still open.
            setImmediate(() => wall.abort(new Error('run wall')))
            return CONVICTS
          },
        },
        sibling: {
          route: HISTORY,
          review: () => new Promise(() => undefined),
        },
      },
      { wall },
    )
    assert.deepEqual([run.reviews, run.judged], [{ held: 1, sibling: 1 }, ['held']])
    assert.equal(run.summary.wallExhausted, 1)
  })
})
