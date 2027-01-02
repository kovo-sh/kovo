/**
 * The same as `merge-batch-known-red-container-landing.test.ts`, for what a run says about its cases: two cases of one name, a
 * case that fails now and then, and a test process that the product code ends before its runner is done.
 */
import assert from 'node:assert/strict'
import {
  type Case,
  GOOD,
  isRefused,
  LANDED,
  LATER,
  MAIN_RED,
  testLandings,
} from './helpers/known-red-landing.ts'

const NO_TIMER = (text: string) => text.replace(/^import \{ setTimeout.*\n/m, '')

const ENDS_THE_PROCESS = (
  [
    [
      'in an `after` hook',
      `test('a box starts again', () => {})\nafter(async () => { await delay(200); await stop() })\n`,
    ],
    ['after the last case', `test('a box starts again', () => { setTimeout(stop, 200) })\n`],
  ] as const
).map(([where, suite]): Case => ({
  what: `a branch whose product code ends the test process ${where}, once every case has ended, stays out`,
  suite: MAIN_RED.replace('{ test }', '{ after, test }') + suite,
  product: `export const stop = async () => process.exit(1)\n`,
  check: r => {
    isRefused(r)
    assert.match(r.log, /^suite failed cases: null$/m, r.log)
  },
}))

const COUNTED: readonly Case[] = [
  {
    what: 'a branch that breaks the second of two cases of one name stays out',
    suite: `${NO_TIMER(MAIN_RED.replace(/^test\(.*\n/m, ''))}for (const want of ['another answer', 'given back'])
  test('a stop gives the box back', async () => assert.equal(await stop(), want))
`,
    product: `export const stop = async () => 'lost'\n`,
    check: isRefused,
  },
  {
    what: 'two cases of one name, both broken on the base and on the branch: it lands',
    suite: `${MAIN_RED}test('main has broken this one', () => assert.equal(2, 3))\n${LATER}`,
    product: GOOD,
    check: r => {
      assert.deepEqual(r.got, LANDED, r.log)
      assert.match(r.log, /"name":"main has broken this one","passed":0,"failed":2/)
    },
  },
  {
    what: 'a case that passes in one run of the base and fails in the other, and fails on the branch: it stays out',
    // One file per checkout's commit, in the home that both nodes share: the base's first run passes the case.
    suite: `${MAIN_RED}import { execFileSync } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
test('now and then', async () => {
  const sha = execFileSync('git', ['rev-parse', 'HEAD:product.mjs'], { encoding: 'utf8' }).trim()
  const seen = process.env.HOME + '/seen-' + sha
  const again = existsSync(seen)
  writeFileSync(seen, '')
  assert.equal(await stop(), 'given back')
  assert.equal(again, false)
})
`,
    product: `export const stop = async () => 'lost'\n`,
    check: r => {
      isRefused(r)
      assert.match(r.log, / is better on \["now and then"\]/)
    },
  },
]

testLandings({
  'the product code ends the test process': ENDS_THE_PROCESS,
  'cases are counted': COUNTED,
})
