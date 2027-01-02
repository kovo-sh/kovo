/**
 * The steps to repeat a finding hide in their sentences what the cURL command hides: a value whose name says that it is a
 * secret never stands in clear, wherever it was sent or comes back, and two requests that differ only there stay two.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { say } from '../src/server/app/export/reproduction/shown-text.ts'
import type { ReproductionSteps } from '../src/shared/finding-reproduction.ts'
import { repeatableRun } from './helpers/repeatable-finding-run.mjs'

const [ONE, TWO] = ['q7Yb2kLm90', 'z4Xc8nRt31']

const stepsOf = (found: ReproductionSteps) => {
  assert.equal(found.kind, 'steps')
  assert.ok(found.kind === 'steps')
  const text = JSON.stringify(found)
  for (const secret of [ONE, TWO]) assert.ok(!text.includes(secret), found.script)
  return found.steps
}

for (const name of ['sig', 'signature', 'X-Amz-Signature', 'key', 'auth', 'session'])
  test(`\`${name}\`: hidden in the sentences too, in a query and in a form`, async t => {
    const s = await repeatableRun(t)
    const ids = [ONE, TWO].map(value =>
      s.send(`GET /files/7?${name}=${value}&page=2`, { answer: '{"file":"a"}' }),
    )
    const [first, second] = stepsOf(s.reproductionOf(s.confirm(ids).id))
    assert.ok(first && second, 'same account, same status, and still two requests')
    assert.ok(first.command?.includes(`${name}=[redacted]&page=2`), first.command ?? '')
    assert.ok(
      second.text.includes(`It is the request of step 1 with another value in \`${name}\`.`),
      second.text,
    )
    assert.notEqual(second.command, null, 'it is not the request of step 1 again')

    const posts = [ONE, TWO].map(value =>
      s.send('POST /links', { form: { [name]: value, title: 'mine' } }),
    )
    const [, changed] = stepsOf(s.reproductionOf(s.confirm(posts).id))
    assert.ok(changed?.text.includes(`another value in \`${name}\``), changed?.text)
    assert.ok(changed?.command?.includes(`'${name}=[redacted]&title=mine'`), changed?.command ?? '')
  })

test('a hidden value that comes back in an answer, a path or another field is hidden there', async t => {
  const s = await repeatableRun(t)
  const read = (value: string) => s.send('GET /link', { answer: JSON.stringify({ shown: value }) })
  const ids = [
    read('nothing yet'),
    s.send('POST /links', { form: { sig: ONE, title: 'mine' } }),
    read(ONE),
    s.send(`GET /links/${ONE}?copy=${ONE}`),
    s.send('POST /check', { json: { link: { value: ONE } } }),
  ]
  const steps = stepsOf(s.reproductionOf(s.confirm(ids).id))
  assert.equal(steps.length, 5)
  assert.match(
    steps[2]!.look,
    /Look for a value that this report hides in the answer, where step 1 had `nothing yet`\. It is what step 2 sent in `sig`\./,
  )
  assert.match(steps[3]!.command ?? '', /\/links\/\[redacted\]\?copy=\[redacted\]/)
  assert.match(steps[4]!.command ?? '', /\{"link":\{"value":"\[redacted\]"\}\}/)
})

test('two requests whose values the record itself lacks do not become one', async t => {
  const s = await repeatableRun(t)
  const ids = [ONE, TWO].map(value => s.send(`GET /files/7?password=${value}&page=2`))
  const [only] = stepsOf(s.reproductionOf(s.confirm(ids).id))
  assert.match(only!.text, /2 times, one after the other\. The record lacks a value they send/)
})

test('a multipart body hides the part with that name and keeps every other byte', async t => {
  const s = await repeatableRun(t)
  const ids = [ONE, TWO].map(sig => s.send('POST /up', { parts: { a: 'hi 1', sig, b: 'x=2' } }))
  const [first, second] = stepsOf(s.reproductionOf(s.confirm(ids).id))
  assert.ok(
    first!.command!.includes(
      'name="a"\r\n\r\nhi 1\r\n--XX\r\nContent-Disposition: form-data; name="sig"\r\n\r\n[redacted]\r\n' +
        '--XX\r\nContent-Disposition: form-data; name="b"\r\n\r\nx=2\r\n--XX--',
    ),
    first!.command!,
  )
  assert.match(second!.text, /with another value in `sig`\./)
})

test('no sentence can be built from a value that was not redacted', () => {
  const raw: string = ONE
  // @ts-expect-error -- only redacted text goes into a sentence, so this line does not compile
  say`Look for ${raw}`
})

test('a value of an answer is hidden for the name it has there', async t => {
  const s = await repeatableRun(t)
  const read = (value: string) =>
    s.send('GET /me', { answer: JSON.stringify({ access_key: value }) })
  const ids = [read(ONE), s.send('POST /rotate', { form: { all: 'yes' } }), read(TWO)]
  stepsOf(s.reproductionOf(s.confirm(ids).id))
})

test('steps without a secret say every value as it was sent', async t => {
  const s = await repeatableRun(t)
  const ids = ['a b', "it's"].map(q => s.send(`GET /find?q=${encodeURIComponent(q)}&page=2`))
  const steps = stepsOf(s.reproductionOf(s.confirm(ids).id))
  assert.match(steps[1]!.text, /with `it's` instead of `a b` in `q`\./)
  assert.match(steps[0]!.command ?? '', /\/find\?q=a%20b&page=2'/)
  assert.deepEqual(steps[0]!.fills, ['`cookie`: the session cookie of `writer`, after signing in.'])
})
