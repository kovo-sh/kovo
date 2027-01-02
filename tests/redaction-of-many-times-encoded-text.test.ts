/**
 * Text of the app under test may be percent-encoded any number of times. A value is hidden below all of the layers, the rest
 * stays byte for byte, and the work grows with the length of the text only.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { redactorOf } from '../src/server/app/export/reproduction/shown-text.ts'
import type { RecordedRequest } from '../src/server/app/export/reproduction/recorded-requests.ts'
import {
  decodeUrlValue,
  encodeAroundPlaceholders,
} from '../src/server/core/redact/redact-export.ts'
import {
  redactExportText,
  redactForExport,
  type RedactionPolicy,
  redactPii,
  redactSignedUrlQueryParams,
} from '../src/server/redact.ts'

const SESSION = 'writerSession/Value 8823'
const COOKIE = 'c00k%2Fie%3Dpart'
const EMAIL = 'alice.smith@mail.example'
const policyOf = (zdr: boolean): RedactionPolicy => ({
  zdr,
  secrets: [
    { value: SESSION, placeholder: '[persona:writer:secret]' },
    { value: COOKIE, placeholder: '[persona:writer:secret]' },
  ],
})

const encoded = (text: string, layers: number): string =>
  layers === 0 ? text : encoded(encodeURIComponent(text), layers - 1)
/** A character as `layers` layers of encoding write it, without the ones between. */
const deep = (hex: string, layers: number): string => `%${'25'.repeat(layers - 1)}${hex}`
const decoded = (text: string): string => {
  const next = decodeUrlValue(text.replaceAll('+', '%2B'))
  return next === text ? text : decoded(next)
}

/**
 * The readable text around the hidden values. Which placeholder stands there, and whether the name before it is a part of it,
 * depends on the layer a pattern met the value in; the old way could also leave the last bracket of a placeholder behind.
 */
const whatStays = (text: string): string =>
  decoded(text).replace(/(?:[\w-]+=)?\[(?:redacted|persona|pii)[^\]]*\]+/g, '#')

/** What the export did before: one pass over the text for each layer. */
function redactLayerByLayer(text: string, policy: RedactionPolicy): string {
  const plain = policy.zdr
    ? redactSignedUrlQueryParams(redactPii(text, { secrets: policy.secrets }))
    : redactForExport(text, policy.secrets)
  return plain.replace(/[\w.~+%-]+/g, run => {
    const inner = decodeUrlValue(run.replaceAll('+', '%2B'))
    if (inner === run) return run
    const shown = redactLayerByLayer(inner, policy)
    return shown === inner ? run : encodeAroundPlaceholders(shown)
  })
}

/** How many characters `run` hands to patterns that replace. It does not depend on the machine. */
function charactersRead(run: () => void): number {
  const original = RegExp.prototype[Symbol.replace]
  let read = 0
  RegExp.prototype[Symbol.replace] = function (this: RegExp, text: string, by: never): string {
    read += text.length
    return original.call(this, text, by)
  }
  try {
    run()
  } finally {
    RegExp.prototype[Symbol.replace] = original
  }
  return read
}

const request = (body: string, type: string): RecordedRequest => ({
  ...{ id: 'x', account: null, method: 'POST', origin: 'http://127.0.0.1', pathAndQuery: '/' },
  ...{ pathname: '/', headers: { 'content-type': type }, body, sent: [], status: 200 },
  ...{ location: null, mediaType: '', answer: null, answerSha: '', startedAt: 0, endedAt: 0 },
  ...{ forkId: null, isControl: false },
  productionOrigin: null,
})

const FORM = 'application/x-www-form-urlencoded'
// Without ZDR: a row of `25` can be a valid card number.
const redactor = redactorOf(policyOf(false))
const ways: Record<string, (text: string) => string> = {
  'a header': text => redactor.value({ place: 'header', name: 'location', value: `/next/${text}` }),
  'a query': text => redactor.address(`/go?to=${text}&page=2`),
  'a form body': text => redactor.body(request(`to=${text}&page=2`, FORM))!,
  'a JSON body': text => redactor.body(request(JSON.stringify({ to: text }), 'application/json'))!,
  'a text body': text => redactor.body(request(`to: ${text}`, 'text/plain'))!,
}

/** Texts of about `size` characters that need a new pass for each layer. */
const shapes: Record<string, (size: number) => string> = {
  'one escape with many layers': size => `a${deep('41', size / 2)}`,
  'many layers beside a long word': size => `${'a'.repeat(size / 2)}${deep('3D', size / 4)}b`,
  'every depth once, before a long word': size => {
    const depths = Array.from({ length: Math.floor(Math.sqrt(size / 2)) }, (_, i) => i + 1)
    return `${depths.map(n => deep('3B', n)).join('')}${'a'.repeat(size / 2)}`
  },
}

for (const [way, shown] of Object.entries(ways))
  for (const [shape, textOf] of Object.entries(shapes))
    test(`${way}, ${shape}: twice the length is twice the work`, () => {
      const [short, long] = [2_000, 4_000].map(size => {
        const text = textOf(size)
        const read = charactersRead(() => {
          assert.ok(shown(text).includes(text), 'without a secret it stays as it was')
        })
        return read / text.length
      })
      assert.ok(long! <= short! * 1.1, `${short} and then ${long} characters read for each one`)
    })

test('a value is hidden below any number of layers, and what is around it stays', () => {
  for (const layers of [1, 2, 3, 4, 7, 40]) {
    const at = (text: string): string => encoded(text, layers)
    for (const secret of [SESSION, COOKIE])
      assert.equal(
        redactExportText(`/a%20b?x=${at(`/${secret}/é&y=1`)}`, policyOf(false)),
        `/a%20b?x=${at('/')}[persona:writer:secret]${at('/é&y=1')}`,
      )
    assert.equal(
      redactExportText(`/x?to=${at(`<${EMAIL}>`)}`, policyOf(true)),
      `/x?to=${at('<')}[pii:email]${at('>')}`,
    )
    // The value ends where the layer of its name ends it, not at a separator that is encoded once more.
    const inner = at(`/in?token=abc${encodeURIComponent('&"def ghi')}&page=2`)
    assert.equal(
      redactExportText(`/x?to=${inner}`, policyOf(false)),
      `/x?to=${at('/in?')}[redacted]${at('&page=2')}`,
    )
  }
})

test('broken escapes and an escape inside an escape are read as far as they go', () => {
  const policy = policyOf(true)
  for (const text of ['100%', '%zz%4', '%C3%28', 'a%2', '%25%34', '%E2%82', '%2525%'])
    assert.equal(redactExportText(text, policy), text)
  assert.equal(redactExportText('alice%25%34%30mail.example', policy), '[pii:email]')
  assert.equal(redactExportText('%zz%20alice%40mail.example%2', policy), '%zz%20[pii:email]%2')
})

test('ordinary text of up to three layers: the same is hidden as with one pass for each layer', () => {
  let seed = 7
  const pick = <T>(from: readonly T[]): T => {
    seed = (seed * 48_271) % 2_147_483_647
    return from[seed % from.length]!
  }
  let count = 0
  const word = (): string => `w${(count += 1)}x`
  const values = [
    word,
    word,
    () => `${word()} ${word()}`,
    () => `"${word()}", <${word()}>`,
    () => `é${word()}%`,
    () => SESSION,
    () => COOKIE,
    () => EMAIL,
    () => `eyJhbGciOiJI.eyJzdWIiOiIx.${word()}`,
    () => `ghp_${word()}`,
    () => `Bearer abc.def${word()}`,
    () => `http://me:${word()}@h.example/${word()}`,
    () => `+1 555 123 4567`,
  ]
  const names = ['page', 'q', 'to', 'token', 'api_key', 'password', 'sig', 'X-Amz-Signature']
  const address = (layers: number): string => {
    const pairs = Array.from({ length: 1 + pick([0, 1, 2]) }, () => {
      const value = layers > 0 && pick([true, false]) ? address(layers - 1) : pick(values)()
      return `${pick(names)}=${encodeURIComponent(value)}`
    })
    return `/${word()}?${pairs.join('&')}`
  }
  const hiddenIn = { old: 0 }
  for (let round = 0; round < 4_000; round += 1) {
    const policy = policyOf(pick([true, false]))
    const text = encoded(address(pick([0, 1, 2])), pick([0, 0, 1]))
    const [before, after] = [redactLayerByLayer(text, policy), redactExportText(text, policy)]
    if (before === text) assert.equal(after, text)
    else hiddenIn.old += 1
    assert.equal(whatStays(after), whatStays(before), text)
  }
  assert.ok(hiddenIn.old > 1_000, String(hiddenIn.old))
})
