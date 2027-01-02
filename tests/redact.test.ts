/**
 * Exact-secret redaction fails closed at its bounds: secrets longer than `MAX_EXACT_SECRET_CHARS` are redacted through
 * their full length (no plaintext tail), and a matcher that must drop distinct secrets past its count cap replaces the
 * whole text instead of passing unmatched secrets through. A secret is found in each spelling it can be written in, and
 * a value is taken out by the name of its key, in text and in JSON.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { hideSecrets } from '../src/server/core/redact/hidden-text.ts'
import { messages } from '../src/server/storage/schema.ts'
import { Execution } from '../src/server/execution.ts'
import {
  compileSecretMatcher,
  MAX_EXACT_SECRET_CHARS,
  type NamedSecret,
  redact,
  redactExactValues,
  redactJsonValue,
} from '../src/server/redact.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'

const OVERFLOW = '[redacted:secret_overflow]'

function longSecret(prefixSeed: string, tail: string): string {
  return `${prefixSeed}${'q'.repeat(MAX_EXACT_SECRET_CHARS)}${tail}`
}

describe('exact-secret length bound', () => {
  test('secret past the length bound is redacted through its tail', () => {
    const secret = longSecret('lenbound_a_', 'TAIL-must-not-leak-7731')
    assert.ok(secret.length > MAX_EXACT_SECRET_CHARS)
    const out = redactExactValues(`pre ${secret} post`, [
      { value: secret, placeholder: '[redacted:big]' },
    ])
    assert.equal(out, 'pre [redacted:big] post')
    assert.ok(!out.includes('TAIL-must-not-leak'))
  })

  test('secrets sharing the bounded prefix redact through the longest tail', () => {
    const short = longSecret('lenbound_b_', 'x1')
    const long = longSecret('lenbound_b_', 'x1-LONGER-TAIL-0420')
    const matcher = compileSecretMatcher([
      { value: short, placeholder: '[redacted:s]' },
      { value: long, placeholder: '[redacted:s]' },
    ])
    const out = matcher.redact(`a=${long};b=1`)
    assert.equal(out, 'a=[redacted:s];b=1')
  })

  test('cached matcher for a different tail length is never reused', () => {
    const prefix = 'lenbound_c_'
    const shortOut = compileSecretMatcher([
      { value: longSecret(prefix, 'zz'), placeholder: '[r]' },
    ]).redact(`${longSecret(prefix, 'zz')} keep`)
    assert.equal(shortOut, '[r] keep')
    const long = longSecret(prefix, 'zz-EXTRA-TAIL-5150')
    const longOut = compileSecretMatcher([{ value: long, placeholder: '[r]' }]).redact(
      `${long} keep`,
    )
    assert.equal(longOut, '[r] keep')
  })
})

describe('exact-secret count bound', () => {
  const secrets: NamedSecret[] = [
    { value: 'count_secret_alpha_01', placeholder: '[redacted:a]' },
    { value: 'count_secret_beta_02', placeholder: '[redacted:b]' },
    { value: 'count_secret_gamma_03', placeholder: '[redacted:c]' },
  ]

  test('distinct secret past the cap fails closed on the whole text', () => {
    const matcher = compileSecretMatcher(secrets, { maxSecrets: 2 })
    assert.equal(matcher.secretCount, 2)
    assert.equal(matcher.redact('leak=count_secret_gamma_03'), OVERFLOW)
    assert.equal(matcher.redact(''), '')
  })

  test('duplicates and too-short values past the cap do not trigger fail-closed', () => {
    const matcher = compileSecretMatcher(
      [secrets[0]!, secrets[1]!, secrets[0]!, { value: 'ab', placeholder: '[x]' }],
      { maxSecrets: 2 },
    )
    assert.equal(matcher.redact('k=count_secret_alpha_01 ok'), 'k=[redacted:a] ok')
  })

  test('within-cap and overflowing secret sets never share a cached matcher', () => {
    const within = compileSecretMatcher(secrets.slice(0, 2), { maxSecrets: 2 })
    assert.equal(within.redact('v=count_secret_beta_02'), 'v=[redacted:b]')
    const over = compileSecretMatcher([...secrets], { maxSecrets: 2 })
    assert.equal(over.redact('v=count_secret_beta_02'), OVERFLOW)
  })
})

describe('spellings and key names', () => {
  test('a registered secret is redacted raw, in base64 and in base64url, a short one too', () => {
    // The first one spells differently in the two alphabets.
    for (const value of ['pA?Secret>99/88+', 'pA_RawSecretToken_998877', 's3cr']) {
      const bytes = Buffer.from(value, 'utf8')
      for (const spelled of [value, bytes.toString('base64'), bytes.toString('base64url')])
        assert.equal(redact(`a ${spelled} b`, [{ value, placeholder: '[p]' }]), 'a [p] b', spelled)
    }
  })

  test('a value named secret is redacted, a name that only looks alike is kept', () => {
    const out = redact(
      'secret=TOP_41 rsn_secret=TOP_42 app-secret="VAL_99" secretary=keep_public token_count=5',
    )
    assert.doesNotMatch(out, /TOP_41|TOP_42|VAL_99/)
    assert.match(out, /secretary=keep_public/)
    assert.match(out, /token_count=5/)
  })

  test('JSON under a credential key is redacted leaf by leaf, the rest is kept', () => {
    assert.deepEqual(
      redactJsonValue({
        'x-api-key': ['s1', 's2'],
        credentials: { user: 'alice', rawSecretField: 's3', nested: ['s4'] },
        sessionKey: 'opaque-session-key-val',
        safeField: 'public-ok',
      }),
      {
        'x-api-key': ['[redacted]', '[redacted]'],
        credentials: { user: '[redacted]', rawSecretField: '[redacted]', nested: ['[redacted]'] },
        sessionKey: '[redacted]',
        safeField: 'public-ok',
      },
    )
  })
})

test('the outcome, result file and message of a finished worker hold no secret, in no spelling', async t => {
  const value = 'pA?Secret>99/88+'
  const bytes = Buffer.from(value, 'utf8')
  const spelled = [value, bytes.toString('base64'), bytes.toString('base64url')]
  assert.equal(new Set(spelled).size, 3)
  const { store } = realRunStore(t.after.bind(t), { runs: ['run-1'] })
  const execution = new Execution(store, { backend: stubWorkerBackend() })
  t.after(() => execution.stop())
  const run = store.run('run-1')
  const worker = store.makeWorker(run, 'verification', undefined, 'Verify', 'Verify')
  execution['completeWorker'](
    worker,
    run,
    hideSecrets(`Observed ${spelled.join(' and ')}, rsn_secret=TOP_42`, [
      { value, placeholder: '[p]' },
    ]),
    [],
  )
  const results = store.runDetail(run.id).evidence.filter(a => a.title === 'result.md')
  const written = [
    store.workerList(run.id).find(w => w.id === worker.id)?.outcome,
    ...results.map(a => store.artifact(run.id, a.id).content),
    ...store.db
      .select()
      .from(messages)
      .all()
      .map(m => m.content),
  ]
  assert.equal(written.length, 3)
  for (const text of written) {
    assert.match(text ?? '', /Observed \[p\] and \[p\] and \[p\]/)
    assert.doesNotMatch(text ?? '', /TOP_42/)
  }
})
