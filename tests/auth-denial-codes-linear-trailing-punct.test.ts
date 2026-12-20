/**
 * pmr-6082f1d7f920: `wireCodeOf` reads whole wire strings (REST / GraphQL / tRPC / WS error slots up to the JSON parse
 * ceiling, Flight rows up to the Flight body ceiling), so its trailing `.` / `!` strip must be one linear backward scan,
 * never an end-anchored, start-unanchored regex that backtracks O(n^2) over a long interior punctuation run.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { authDenialCodeKindOf, wireCodeOf } from '../src/server/core/http/auth-denial-codes.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const WIRE_RUN_CHARS = 262_144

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

/** A non-sticky regex anchored only at `$` retries every start index of a run: quadratic on the wire string. */
const endAnchoredOnly = (re: RegExp) =>
  re.source.endsWith('$') && !re.source.startsWith('^') && !re.sticky

test('wireCodeOf applies no end-anchored-only regex to a whole wire string', () => {
  const wire = `x${'.!'.repeat(64)}x`
  const applied = regexesAppliedTo(wire.length, () => wireCodeOf(wire))
  assert.ok(applied.length > 0, 'spy must observe the codec regexes')
  assert.deepEqual(
    applied.filter(endAnchoredOnly).map(re => re.source),
    [],
  )
})

test('trailing sentence punctuation still strips; interior runs still read as `_`', () => {
  assert.equal(wireCodeOf('Not authorized.'), 'NOT_AUTHORIZED')
  assert.equal(wireCodeOf('  Forbidden!.! '), 'FORBIDDEN')
  assert.equal(wireCodeOf('notFound'), 'NOT_FOUND')
  assert.equal(wireCodeOf('access...denied'), 'ACCESS_DENIED')
  assert.equal(wireCodeOf('.!.'), '')
  assert.equal(authDenialCodeKindOf('Session expired!!'), 'unauthenticated')
  assert.equal(authDenialCodeKindOf('Permission denied.'), 'forbidden')
})

test('a wire-ceiling interior punctuation run before a code word is not a denial code', () => {
  const started = performance.now()
  assert.equal(authDenialCodeKindOf(`${'.'.repeat(WIRE_RUN_CHARS)}FORBIDDEN`), null)
  assert.equal(authDenialCodeKindOf(`${'!'.repeat(WIRE_RUN_CHARS)}x.`), null)
  const ms = performance.now() - started
  checkPerfBudget({ file: import.meta.filename, name: 'interior-run-wire-code', ms, budgetMs: 50 })
})
