/**
 * Text shared with a private report (scripts/lib/private-report-text.mts, public-push-base.mts), and why a run is 12
 * words with 3 rarely used ones by default: shorter runs match what every API test writes, longer ones miss a sentence.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { formatPrivateFinding } from '../scripts/lib/public-push-guard.mts'
import { PARAGRAPH, assertNothingPrivate, pushRig } from './helpers/private-push-rig.ts'

const REPORT = { kind: 'report', label: 'report text' }

/** What a case file and an ordinary fixture have in common: the same keys in the same order, other values. */
const caseJson = (values: readonly string[]) =>
  JSON.stringify(
    {
      ...{ id: values[0], title: values[1], severity: 'high', status: 'confirmed', method: 'GET' },
      ...{ path: values[2], request: { headers: { accept: 'application/json' }, body: null } },
      ...{ response: { status: 200, headers: { 'content-type': 'application/json' } } },
    },
    null,
    2,
  )
const PRIVATE_CASE = caseJson(['c-1', 'Tapestry leaks', '/weavers/7/tapestry'])
const ORDINARY_CASE = caseJson(['t-9', 'Order list', '/orders/12'])
/** The public tree uses these words already, in another order. */
const VOCABULARY = {
  'src/words.ts': `// ${[...new Set(ORDINARY_CASE.match(/\w+/g))].sort().join(' ')}\n`,
}

test('a paragraph pasted into a comment, a fixture string, or prose wrapped anew is one finding each', t => {
  const r = pushRig(t)
  const text = PARAGRAPH.join(' ')
  const commits = [
    r.commit({ 'src/a.ts': `const a = 1\n/*\n${PARAGRAPH.map(l => ` * ${l}\n`).join('')} */\n` }),
    r.commit({ 'tests/fixture.json': JSON.stringify({ n: 1, note: PARAGRAPH.join('\n') }) }),
    r.commit({ 'docs/x.md': `Intro.\n\n${text.replaceAll(/(\S+ \S+ \S+) /g, '$1\n')}\n` }),
    r.commit({}, `fix: it\n\n${text.toUpperCase()}`),
  ]
  const found = r.find()
  assert.deepEqual(found, [
    { commit: commits[0], path: 'src/a.ts', line: 3, ...REPORT },
    { commit: commits[1], path: 'tests/fixture.json', line: 1, ...REPORT },
    { commit: commits[2], path: 'docs/x.md', line: 3, ...REPORT },
    { commit: commits[3], path: '(commit message)', line: 3, ...REPORT },
  ])
  assertNothingPrivate(found.map(formatPrivateFinding).join('\n'))
})

/** What anybody writes about an endpoint: 10 words, one of them rare. */
const ORDINARY_SENTENCE = 'the request returns status 200 and the body of tapestry'

test('ordinary code and JSON beside reports with the same keys pass by default, and not with 9 plain words', t => {
  const r = pushRig(t, { ...VOCABULARY, 'src/more.ts': '// returns and the request body of\n' })
  const files = { 'reports/case/two.json': PRIVATE_CASE, 'reports/three.md': ORDINARY_SENTENCE }
  r.secret(files)
  r.commit({
    'tests/fixture.json': ORDINARY_CASE,
    'src/list.ts': `// ${ORDINARY_SENTENCE}\nexport const list = (rows: Row[]) => rows.filter(r => r.status === 200)\n`,
  })
  assert.deepEqual(r.find(), [])
  const reports = { dirs: ['reports'], runWords: 9, rareWords: 1 }
  r.secret({ 'sources.json': JSON.stringify({ ...r.sources, reports }) })
  assert.deepEqual(
    r.find().map(f => `${f.path}:${f.line}`),
    ['src/list.ts:1'],
    'shorter runs take an ordinary sentence for report text',
  )
})

test('the run length is a field: 12 words still find one copied sentence, 24 do not', t => {
  const r = pushRig(t)
  const sentence = PARAGRAPH[0]!.split(' ').slice(0, 14).join(' ')
  const commit = r.commit({ 'a.md': `${sentence}\n` })
  assert.deepEqual(r.find(), [{ commit, path: 'a.md', line: 1, ...REPORT }])
  r.secret({
    'sources.json': JSON.stringify({
      ...r.sources,
      reports: { dirs: ['reports'], runWords: 24, rareWords: 3 },
    }),
  })
  assert.deepEqual(r.find(), [])
})

test('a run that main already holds does not count, nor one of common words or of numbers', t => {
  const years = Array.from({ length: 20 }, (_, i) => 2010 + i).join(', ')
  const plain = 'this is not the one that you want and it is not the other one either'
  const reports = { 'reports/case/two.md': `${years}\n\n${plain}\n` }
  const r = pushRig(t, { 'docs/old.md': `${PARAGRAPH.join('\n')}\n`, 'w.txt': plain.split(' ').sort().join('\n') })
  r.secret(reports)
  r.commit({ 'docs/new.md': `${PARAGRAPH.join(' ')}\n`, 'years.ts': `[${years}]\n`, 'p.md': plain })
  assert.deepEqual(r.find(), [])
})
