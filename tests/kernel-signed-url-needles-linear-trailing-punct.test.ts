/**
 * P1 candidate 8 (sibling of 3788fd9f37): `extractSignedUrlNeedlesFromResponse` (proof-receipt-6 signed-URL veto) runs
 * an end-anchored, start-unanchored `/[),.;]+$/` on every unbounded inline-URL match. A 2xx body holding one URL with
 * a long interior `.` / `,` / `;` / `)` run makes V8 retry every start index of the run: O(n^2) synchronous work in
 * the kernel judgment. The trailing strip must be linear; the clean-twin needles must stay unchanged.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { extractSignedUrlNeedlesFromResponse } from '../src/server/proof-kernel/reflection.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const SIG = 'a1b2c3d4e5f6a7b8c9d0e1f2'
const URL_ = `https://files.example.test/obj/1?X-Signature=${SIG}&exp=9`

/** Every regex `fn` applies through `String.prototype.replace` to a string at least `minLength` long. */
function regexesAppliedTo(minLength: number, fn: () => void): RegExp[] {
  const seen: RegExp[] = []
  const original = RegExp.prototype[Symbol.replace]
  const spy = function (this: RegExp, input: string, replacement: unknown) {
    if (typeof input === 'string' && input.length >= minLength) seen.push(this)
    return Reflect.apply(original, this, [input, replacement]) as string
  }
  Object.defineProperty(RegExp.prototype, Symbol.replace, {
    value: spy,
    configurable: true,
    writable: true,
  })
  try {
    fn()
  } finally {
    Object.defineProperty(RegExp.prototype, Symbol.replace, {
      value: original,
      configurable: true,
      writable: true,
    })
  }
  return seen
}

/** A non-sticky regex anchored only at `$` retries every start index of a run: quadratic on the matched URL. */
const endAnchoredOnly = (re: RegExp) =>
  re.source.endsWith('$') && !re.source.startsWith('^') && !re.sticky

const punctRunUrl = (chars: number) => `https://files.example.test/${'.,;)'.repeat(chars / 4)}x`

test('signed-URL needle extraction applies no end-anchored-only regex to an inline URL match', () => {
  const url = punctRunUrl(256)
  const applied = regexesAppliedTo(url.length, () =>
    extractSignedUrlNeedlesFromResponse({ responseBody: `see ${url} now` }),
  )
  assert.deepEqual(
    applied.filter(endAnchoredOnly).map(re => re.source),
    [],
  )
})

test('clean twin: trailing sentence punctuation still strips and the signature stays a needle', () => {
  const needles = extractSignedUrlNeedlesFromResponse({ responseBody: `Download (${URL_}).;,` })
  assert.ok(needles.includes(URL_), 'trailing `).;,` is stripped from the URL needle')
  assert.ok(needles.includes(SIG), 'the signature query value is a needle')
  assert.ok(!needles.some(n => /[),.;]$/.test(n)), 'no needle keeps trailing punctuation')
})

test('an interior punctuation run inside one inline URL settles quickly', () => {
  const body = `{"url":"${punctRunUrl(32_768)}"}`
  const started = performance.now()
  const needles = extractSignedUrlNeedlesFromResponse({ responseBody: body })
  const ms = performance.now() - started
  assert.ok(needles.length > 0)
  checkPerfBudget({
    file: import.meta.filename,
    name: 'signed-url-interior-punct-run',
    ms,
    budgetMs: 50,
  })
})
