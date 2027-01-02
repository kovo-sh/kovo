/**
 * A container suite that main has broken, under the real landing step: which branches land over it and which stay out
 * (`merge-batch-known-red-container.test.ts` has the rule itself, `helpers/known-red-landing.ts` what is real here).
 */
import assert from 'node:assert/strict'
import {
  type Case,
  GOOD,
  isRefused,
  LANDED,
  LATER,
  MAIN_RED,
  REFUSED,
  testLandings,
} from './helpers/known-red-landing.ts'

/** All over one suite: main has broken its first case. */
const SAME_MAIN: readonly Case[] = [
  {
    what: 'control: a later case that the branch breaks by a plain failure keeps it out',
    suite: MAIN_RED + LATER,
    product: `export const stop = async () => 'lost'\n`,
    check: isRefused,
  },
  {
    what: 'a branch whose product code ends the test process in a later case stays out',
    suite: MAIN_RED + LATER,
    product: `export const stop = async () => { console.error('no box to give back'); process.exit(1) }\n`,
    check: isRefused,
  },
  ...(
    [
      [
        'renames a case that passes on the base',
        LATER.replace('starts again', 'starts anew'),
        REFUSED,
      ],
      ['adds a case that passes', `${LATER}test('one more', () => {})\n`, LANDED],
      ['adds a case that fails', `${LATER}test('one more', () => assert.equal(1, 2))\n`, REFUSED],
    ] as const
  ).map(([what, changed, got]): Case => ({
    what: `a branch that ${what} ${got === LANDED ? 'lands' : 'stays out'}`,
    ...{ suite: MAIN_RED + LATER, product: GOOD, changed: MAIN_RED + changed },
    check: r => {
      assert.deepEqual(r.got, got, r.log)
      const known = `cases=${JSON.stringify(['main has broken this one'])}`
      assert.equal(r.log.includes(known), got === LANDED, r.log)
    },
  })),
]

testLandings({ 'one suite, which main has broken': SAME_MAIN })
