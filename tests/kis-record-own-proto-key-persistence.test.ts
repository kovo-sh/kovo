/**
 * KIS kernel records keep an own `__proto__` key (e.g. parsed from a hostile JSON body) through
 * record -> JSON -> replay: an `out[k] = x` copy would run the `Object.prototype.__proto__` setter and drop it.
 */
import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import {
  recordKernelCall,
  replayKernelRecord,
  replayRecordWith,
} from '../src/server/verify/replay/kis-kernel-record.ts'
import {
  externalizeKisExchanges,
  kisInsertExchangeResolver,
  resolveKisExchange,
} from '../src/server/verify/replay/kis-v3-store-codec.ts'

const roundTrip = (v: unknown): unknown =>
  replayKernelRecord(JSON.parse(JSON.stringify(recordKernelCall(v))))

// The gate may run with `--disable-proto=delete`, where the lossy copy is harmless and this regression would be vacuous:
// install the default-Node accessor for this file only, and remove it again (test processes can be reused).
const protoAccessorMissing = !Object.hasOwn(Object.prototype, '__proto__')
before(() => {
  if (!protoAccessorMissing) return
  Object.defineProperty(Object.prototype, '__proto__', {
    configurable: true,
    enumerable: false,
    get(this: object) {
      return Object.getPrototypeOf(this)
    },
    set(this: object, proto: unknown) {
      if (proto === null || typeof proto === 'object') Object.setPrototypeOf(this, proto)
    },
  })
})
after(() => {
  if (protoAccessorMissing) Reflect.deleteProperty(Object.prototype, '__proto__')
})

test('a plain `out[k] = x` copy drops an own `__proto__` key here (the regression below has teeth)', () => {
  const lossy: Record<string, unknown> = {}
  for (const [k, x] of Object.entries(JSON.parse('{"__proto__":{"a":1}}'))) lossy[k] = x
  assert.deepEqual(Object.keys(lossy), [])
})

for (const [name, json] of [
  ['object value', '{"id":1,"__proto__":{"role":"member"},"z":2}'],
  ['primitive value', '{"__proto__":"text","id":1}'],
  ['null value', '{"__proto__":null,"id":1}'],
  ['nested in arrays and objects', '{"rows":[{"__proto__":{"__proto__":{"a":1}}}]}'],
  ['`$kis` only inside the `__proto__` value', '{"__proto__":{"$kis":"map"},"id":1}'],
  ['beside an escaped own `$kis` key', '{"$kis":"map","__proto__":{"a":1}}'],
] as const) {
  test(`own __proto__ key round-trips losslessly: ${name}`, () => {
    const replayed = roundTrip(JSON.parse(json))
    assert.equal(JSON.stringify(replayed), json)
    assert.equal(Object.getPrototypeOf(replayed), Object.prototype)
  })
}

test('own __proto__ keys inside Map values and encoded byte fields survive', () => {
  const value = JSON.parse('{"__proto__":{"a":1}}') as Record<string, unknown>
  Object.defineProperty(value, 'bytes', { value: Uint8Array.of(0, 255), enumerable: true })
  const replayed = roundTrip(new Map([['k', value]])) as Map<string, Record<string, unknown>>
  const row = replayed.get('k')
  assert.ok(row)
  assert.deepEqual(Object.keys(row), ['__proto__', 'bytes'])
  assert.deepEqual(Object.getOwnPropertyDescriptor(row, '__proto__')?.value, { a: 1 })
  assert.deepEqual(row.bytes, Uint8Array.of(0, 255))
})

test('own __proto__ keys survive the content-addressed (v3) store codec', () => {
  const json = JSON.stringify({ body: JSON.parse(`{"__proto__":{"text":"${'x'.repeat(5000)}"}}`) })
  const { tree, exchanges } = externalizeKisExchanges(recordKernelCall(JSON.parse(json)))
  assert.ok(exchanges.length > 0)
  const resolve = kisInsertExchangeResolver(exchanges)
  const persisted: unknown = JSON.parse(JSON.stringify(tree))
  const replayed = replayRecordWith(persisted, sha => resolveKisExchange(resolve, sha))
  assert.equal(JSON.stringify(replayed), json)
})

test('undefined and function fields still drop', () => {
  assert.deepEqual(roundTrip({ a: undefined, b: () => 1, c: 2 }), { c: 2 })
})
