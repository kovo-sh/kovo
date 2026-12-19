import assert from 'node:assert/strict'
import test from 'node:test'

import {
  DerivedCapabilityVault,
  isScrubbableCapabilityValue,
  vaultScrubDescriptors,
} from '../src/server/boundary/custody/derived.ts'
import {
  classifyDerivedNeedleValue,
  isFailClosedScrubWordChain,
  isOpaqueDerivedTokenValue,
} from '../src/server/boundary/custody/derived-needle-gate.ts'
import {
  bundleSecrets,
  createSecretNeedleBuilder,
  isAcceptablePrimarySecretNeedle,
  isAcceptableSecretNeedle,
  isScrubbableDerivedValue,
} from '../src/server/boundary/custody/vault-secret-needles.ts'

// Synthetic benign fixture values only.
const RANDOM_LOWERCASE_SID = 'qwhxkzmtrpvbnlfdgsjcyaei'
const FORMER_BLOCKLIST_WORDS = [
  'response.output_text.delta',
  'response.reasoning_summary_text.delta',
  'custom_tool_call_output',
  'content_block_delta',
  'application/json',
  'text/event-stream',
  'approved',
  'in_progress',
  'transfer-encoding',
  'true',
  'false',
  'null',
]

function b64url(value: string): string {
  return Buffer.from(value).toString('base64url')
}

test('4-char primary_credential always registers', () => {
  assert.equal(isAcceptablePrimarySecretNeedle('pass'), true)
  const builder = createSecretNeedleBuilder()
  assert.equal(builder.addRaw('[p]', 'pass', 'primary_credential'), true)
  assert.deepEqual(builder.values(), ['pass'])
})

test('24-char random lowercase session cookie registers under heuristic_derived', () => {
  assert.deepEqual(classifyDerivedNeedleValue(RANDOM_LOWERCASE_SID), {
    kind: 'opaque',
    basis: 'shape_and_entropy',
  })
  assert.equal(isScrubbableDerivedValue(RANDOM_LOWERCASE_SID), true)
  const builder = createSecretNeedleBuilder()
  assert.equal(builder.addCookiePair('[c]', 'sid', RANDOM_LOWERCASE_SID, 'heuristic_derived'), true)
  assert.ok(builder.values().includes(RANDOM_LOWERCASE_SID))
  // A prefixed random run keeps its opaque segment.
  assert.equal(isOpaqueDerivedTokenValue('isolated_ctrl_bearer_aabbccddeeff'), true)
  assert.equal(isOpaqueDerivedTokenValue(`sess_${RANDOM_LOWERCASE_SID}`), true)
})

test('former blocklisted SSE / JSON / English words are rejected structurally', () => {
  for (const word of FORMER_BLOCKLIST_WORDS) {
    assert.equal(classifyDerivedNeedleValue(word).kind, 'structural', word)
    assert.equal(isAcceptableSecretNeedle(word), false, word)
    // Custodied exact-scrub fails closed on long word chains only; short enums and media types stay public.
    assert.equal(isScrubbableCapabilityValue(word), isFailClosedScrubWordChain(word), word)
    const builder = createSecretNeedleBuilder()
    builder.addRaw('[d]', word, 'heuristic_derived')
    assert.deepEqual(builder.values(), [], word)
  }
  assert.deepEqual(classifyDerivedNeedleValue('application/json'), {
    kind: 'structural',
    rejection: 'media_type',
  })
  assert.deepEqual(classifyDerivedNeedleValue('/api/v1/user-profile'), {
    kind: 'structural',
    rejection: 'static_route_literal',
  })
  assert.deepEqual(classifyDerivedNeedleValue('zzzzzzzzzz'), {
    kind: 'structural',
    rejection: 'single_char_repeat',
  })
})

test('JWTs and mixed-class tokens stay opaque; signed URLs stay scrubbable', () => {
  const jwt = `${b64url('{"alg":"HS256","typ":"JWT"}')}.${b64url('{"sub":"principal_a","iat":1}')}.c2lnbmF0dXJl`
  assert.deepEqual(classifyDerivedNeedleValue(jwt), { kind: 'opaque', basis: 'jwt' })
  assert.equal(isAcceptableSecretNeedle(jwt), true)
  assert.equal(isAcceptableSecretNeedle('kovo-test-sid-91be47c0aa52'), true)
  assert.equal(isOpaqueDerivedTokenValue('Approved'), true)
  const signed = 'https://files.example.test/obj?sig=Q2xlYW5Ud2lu&exp=1700000000'
  assert.equal(isScrubbableCapabilityValue(signed), true)
})

test('auto-bind skips structural sealed values but binds opaque ones', () => {
  const vault = new DerivedCapabilityVault({ runId: 'run-gate' })
  const word = vault.seal({ hopReceiptId: 'h1', slot: 'status', rawValue: 'in_progress_value' })
  const sid = vault.seal({ hopReceiptId: 'h2', slot: 'sid', rawValue: RANDOM_LOWERCASE_SID })
  const matched = vault
    .matchSealedHandlesInRequest({ parts: [`state=in_progress_value&sid=${RANDOM_LOWERCASE_SID}`] })
    .map(m => m.handleId)
  assert.deepEqual(matched, [sid.handle])
  assert.ok(!matched.includes(word.handle))
})

test('derived values fail closed on long word chains; cookie pairs and short enum flags stay strict', () => {
  const storageToken = 'app_local_token_secret_aaaa'
  assert.equal(isAcceptableSecretNeedle(storageToken), false)
  assert.equal(isScrubbableDerivedValue(storageToken), true)
  // R4-H-17: the target-emitted cookie path stays strict on word chains.
  const cookieBuilder = createSecretNeedleBuilder()
  assert.equal(cookieBuilder.addCookiePair('[c]', 'tok', storageToken, 'heuristic_derived'), false)
  const shortFlags = [
    'in_progress',
    'input_text',
    'application/json',
    'true',
    '/api/v1/user-profile',
  ]
  const secrets = bundleSecrets({
    cookies: [{ name: 'evt', value: 'content_block_delta', domain: 'app.example.test', path: '/' }],
    storageByOrigin: {
      'https://app.example.test': {
        localStorage: {
          token: storageToken,
          ...Object.fromEntries(shortFlags.map((f, i) => [`k${i}`, f])),
        },
        sessionStorage: { sid: RANDOM_LOWERCASE_SID },
      },
    },
  })
  assert.ok(secrets.includes(storageToken))
  assert.ok(secrets.includes(RANDOM_LOWERCASE_SID))
  for (const benign of [...shortFlags, 'content_block_delta'])
    assert.ok(!secrets.includes(benign), benign)
})

test('custodied long word-chain secrets stay exact-scrubbable while auto-bind still skips them', () => {
  const passphrase = 'correct-horse-battery-staple'
  assert.equal(isOpaqueDerivedTokenValue(passphrase), false)
  assert.equal(isFailClosedScrubWordChain(passphrase), true)
  assert.equal(isScrubbableCapabilityValue(passphrase), true)
  assert.equal(isScrubbableCapabilityValue('app_local_token_secret_aaaa'), true)
  for (const flag of [
    'in_progress',
    'approved',
    'application/json',
    'text/event-stream',
    '/api/v1/user-profile',
  ])
    assert.equal(isScrubbableCapabilityValue(flag), false, flag)
  const vault = new DerivedCapabilityVault({ runId: 'run-gate-scrub' })
  const sealed = vault.seal({ hopReceiptId: 'h1', slot: 'pass', rawValue: passphrase })
  const scrub = vaultScrubDescriptors(vault)
  assert.deepEqual(
    scrub.map(d => d.value),
    [passphrase],
  )
  assert.equal(scrub[0]?.placeholder, `[redacted:${sealed.handle}]`)
  assert.deepEqual(vault.matchSealedHandlesInRequest({ parts: [`p=${passphrase}`] }), [])
})
