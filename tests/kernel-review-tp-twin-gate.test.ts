/**
 * The TP-twin parity rule (`scripts/lib/kernel-review-tp-twin.ts`): a rejecting FP pin added beside a behavioral kernel
 * or verify change needs a confirming TP twin on the same boundary. `r3-kernel-cosmetic-gate.test.ts` runs the same
 * rule through the real `check-kernel-review.ts` process over git ranges.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  type FileTexts,
  judgeTpTwins,
  namedTwinFiles,
  type TpTwinFacts,
} from '../scripts/lib/kernel-review-tp-twin.ts'

const KERNEL = 'src/server/kernel/oracles/tenancy.ts'
const NON_KERNEL = [
  'src/server/verify/policy-corroboration/counterparty-witness.ts',
  'src/server/verify/coding-prove/prove-db-row-bracket.ts',
  'src/server/verify/leads/lead-admission.ts',
]
const VETO_TEST = 'tests/veto.test.ts'

const corpus = (id: string, covers: string): readonly [string, string] => {
  const side = id.endsWith('-tp') ? 'tp' : 'fp'
  const doc = { id, side, expected: { confirmed: side === 'tp' }, covers: { files: [covers] } }
  return [`tests/parity/corpus/${id}.json`, JSON.stringify(doc)]
}
const suite = (target: string, ...titles: string[]): string =>
  [`import { x } from '../${target}'`, ...titles.map(t => `test('${t}', () => x())`)].join('\n')

/** One commit that edits `changed` and adds `head`. */
function judge(
  changed: string[],
  head: ReadonlyArray<readonly [string, string]>,
  over: Partial<TpTwinFacts> = {},
) {
  const added: FileTexts = new Map(head)
  return judgeTpTwins({
    base: new Map(),
    head: added,
    named: new Map(),
    commitMessages: '',
    behavioral: () => new Set(changed),
    commits: [new Set([...changed, ...added.keys()])],
    expedited: false,
    ...over,
  })
}
const pass = { violations: [], warnings: [] }

test('an FP corpus pin fails without a TP twin and passes with one on an intersecting covers.files', () => {
  for (const file of [KERNEL, ...NON_KERNEL]) {
    const pin = corpus('veto-fp', file)
    const missing = judge([file], [pin])
    assert.equal(missing.violations.length, 1, file)
    assert.ok(missing.violations[0]!.includes(`no confirming TP twin on ${file}: add a confirming`))
    assert.deepEqual(judge([file], [pin, corpus('veto-tp', file)]), pass, file)
    const elsewhere = judge([file], [pin, corpus('veto-tp', 'src/server/kernel/other.ts')])
    assert.equal(elsewhere.violations.length, 1, `${file}: a twin off the boundary does not count`)
  }
})

test('a TP-twin trailer pairs a pin only when it names a confirming case', () => {
  const pin = corpus('veto-fp', KERNEL)
  const commitMessages = 'fix: veto\n\nTP-twin: old-tp'
  const [file, text] = corpus('old-tp', KERNEL)
  assert.deepEqual([...namedTwinFiles(commitMessages)], [['old-tp', file]])
  const named = { commitMessages, named: new Map([[file, text]]) }
  assert.deepEqual(judge([KERNEL], [pin], named), pass)

  const absent = judge([KERNEL], [pin], { commitMessages })
  assert.match(absent.violations[0]!, /"TP-twin: old-tp" names no confirming case/)
  const self = { commitMessages: 'fix: veto\n\nTP-twin: veto-fp', named: new Map([pin]) }
  assert.match(
    judge([KERNEL], [pin], self).violations[0]!,
    /"TP-twin: veto-fp" names no confirming/,
  )
  const unread = { base: new Map([[file, text]]), named: new Map() }
  assert.equal(
    judge([KERNEL], [pin, [file, text]], unread).violations.length,
    1,
    'not added, not named',
  )
})

test('test titles name their arm: FP or clean twin rejects, TP or vulnerable twin confirms', () => {
  const file = NON_KERNEL[0]!
  const titled = (...titles: string[]) => judge([file], [[VETO_TEST, suite(file, ...titles)]])
  assert.equal(titled('FP pin: vetoed', 'clean twin (read): vetoed').violations.length, 2)
  assert.deepEqual(titled('FP pin: vetoed', 'TP twin: confirms'), pass)
  assert.deepEqual(titled('clean twin: vetoed', 'vulnerable twin: confirms'), pass)
  assert.deepEqual(titled('counts rows: the clean twin and every FP stay at 0'), pass)
  const skipped = `${suite(file, 'FP pin: vetoed')}\ntest.skip('TP twin: confirms', () => x())`
  assert.equal(judge([file], [[VETO_TEST, skipped]]).violations.length, 1, 'a skipped twin')
  const already = { base: new Map([[VETO_TEST, suite(file, 'FP pin: vetoed')]]) }
  assert.deepEqual(judge([file], [[VETO_TEST, suite(file, 'FP pin: vetoed')]], already), pass)
})

test('a pin off the changed files belongs to its own commit, never to an unrelated one in the range', () => {
  const file = NON_KERNEL[1]!
  const facade = [VETO_TEST, suite('src/server/facade.ts', 'FP: vetoed')] as const
  assert.equal(judge([file], [facade]).violations.length, 1)
  assert.deepEqual(
    judge([file], [facade], { commits: [new Set([file]), new Set([VETO_TEST])] }),
    pass,
  )
})

test('a behavior-preserving range passes; an authenticated expedited fix only warns', () => {
  const pin = corpus('veto-fp', KERNEL)
  assert.deepEqual(judge([], [pin]), pass)
  const expedited = judge([KERNEL], [pin], { expedited: true })
  assert.deepEqual(expedited.violations, [])
  assert.match(expedited.warnings[0]!, /add a confirming TP twin beside "veto-fp"/)
})
