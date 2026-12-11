/**
 * Stream 3 — host-attested `ctx.hash` (`crypto.hash`) + redacted-sentinel preflight diagnostic (fast, hermetic).
 *
 *   1. `computeAffixedHash` / `hostHashDerive` (pure custody primitive): sha256|sha512|sha1 × hex|base64|base64url,
 *      prefix/suffix, fail-closed on redaction placeholders, unsealed literals, unknown handles, secret-bearing affixes.
 *   2. Loopback `VerifyRpcServer`: `crypto.hash` returns `{ handle, digest, alg, encoding, derivedFromCapabilityId,
 *      attestationId }`, the digest (literal or interpolated handle) carries a `derivedFromCapabilityId` attestation into
 *      the next exchange, and `composite.verify` verifies the `derived_crypto_binding` edge with zero kernel changes.
 *   3. `http.send` resolves sealed `cap:...` handles inside `json` (top-level, nested, arrays) with `consumedCapabilities`
 *      attestation, appends `query`, and attaches `redactedSentinelWarning` only when a literal redaction placeholder
 *      was sent (json / body / headers / query).
 *   4. Worker SDK: `ctx.hash` object + positional overloads, `ctx.digest` alias, blank-handle preflight, `json`/`query`
 *      HTTP options, and `hash`/`sha256`/`digest` edge kinds rejected (only canonical `derived_crypto_binding`).
 *   5. Argument-alias normalization for `ctx.hmac_sign` / `crypto.hmacSign` (handle / payload / alg aliases, exact string
 *      bytes vs JSON auto-stringify) and `ctx.hash` / `ctx.digest` / `crypto.hash` / `crypto.digest` (handle / alg aliases),
 *      plus missing-handle diagnostics that list the expected key shape AND the keys actually received (SDK + raw RPC).
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import {
  DerivedCapabilityVault,
  DerivedCustodyError,
  REDACTION_SENTINEL_RE,
  computeAffixedHash,
  hostHashDerive,
  type HostHashAlg,
  type HostHmacEncoding,
} from '../src/server/boundary/custody/derived.ts'
import { KovoSdkPreflightError, VerifyContext, normalizeCompositeReceipt } from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALGS: HostHashAlg[] = ['sha256', 'sha512', 'sha1']
const ENCODINGS: HostHmacEncoding[] = ['hex', 'base64', 'base64url']
const expectDigest = (value: string, alg: HostHashAlg, enc: HostHmacEncoding, prefix = '', suffix = '') => createHash(alg).update(`${prefix}${value}${suffix}`).digest(enc)

// ---------------------------------------------------------------------------
// 1. Pure custody primitive
// ---------------------------------------------------------------------------
test('computeAffixedHash: every alg × encoding matches node:crypto, with prefix/suffix and sha256/hex defaults', () => {
  const value = `tok_${randomBytes(12).toString('hex')}`
  for (const alg of ALGS) for (const enc of ENCODINGS) {
    assert.equal(computeAffixedHash(value, { alg, encoding: enc }), expectDigest(value, alg, enc))
    assert.equal(computeAffixedHash(value, { alg, encoding: enc, prefix: 'salt:', suffix: ':v1' }), expectDigest(value, alg, enc, 'salt:', ':v1'))
  }
  assert.equal(computeAffixedHash(value), expectDigest(value, 'sha256', 'hex'))
  assert.throws(() => computeAffixedHash(value, { alg: 'md5' as HostHashAlg }), DerivedCustodyError)
  assert.throws(() => computeAffixedHash(value, { encoding: 'latin1' as HostHmacEncoding }), DerivedCustodyError)
})

test('hostHashDerive seals the digest as a derived capability with a derivedFromCapabilityId attestation and fails closed on bad inputs', () => {
  const vault = new DerivedCapabilityVault({ runId: 'run-hash-pure' })
  const raw = `inv_${randomBytes(16).toString('hex')}`
  const src = vault.seal({ hopReceiptId: '1', slot: 'invite', rawValue: raw, kind: 'api_token' }).handle
  const out = hostHashDerive({ inputHandle: src, alg: 'sha512', encoding: 'base64url', prefix: 'p-', suffix: '-s' }, vault)
  assert.equal(out.digest, expectDigest(raw, 'sha512', 'base64url', 'p-', '-s'))
  assert.equal(out.attestation.derivedFromCapabilityId, src)
  assert.equal(out.attestation.derivedHandle, out.derivedHandle)
  assert.equal(out.attestation.digestSha256, createHash('sha256').update(out.digest).digest('hex'))
  assert.equal(vault.getMeta(out.derivedHandle)?.derivedFromCapabilityId, src, 'derived digest is sealed in the vault with lineage')
  assert.equal(hostHashDerive({ inputHandle: src, slot: 'again' }, vault).digest, expectDigest(raw, 'sha256', 'hex'), 'defaults to sha256/hex')

  const rejects: Array<[string, Record<string, unknown>, RegExp]> = [
    ['redaction placeholder', { inputHandle: `[redacted:${src}]` }, /redacted response placeholder/],
    ['bare [redacted]', { inputHandle: '[redacted]' }, /redacted response placeholder/],
    ['unsealed literal', { inputHandle: raw }, /unsealed literal/],
    ['unknown handle', { inputHandle: 'cap:hop_9:missing' }, /Unknown or revoked/],
    ['empty handle', { inputHandle: '  ' }, /requires inputHandle/],
    ['prefix carries sealed value', { inputHandle: src, prefix: raw }, /non-secret literal/],
    ['suffix carries handle', { inputHandle: src, suffix: src }, /non-secret literal/],
    ['suffix carries placeholder', { inputHandle: src, suffix: '[redacted:x]' }, /non-secret literal/],
  ]
  for (const [label, opts, re] of rejects) {
    assert.throws(() => hostHashDerive({ ...opts, inputHandle: String(opts.inputHandle) }, vault), (err: unknown) => err instanceof DerivedCustodyError && re.test(err.message), label)
  }
  assert.equal(REDACTION_SENTINEL_RE.test('[redacted:cap:hop_1:x]'), true)
  assert.equal(REDACTION_SENTINEL_RE.test('[pii:redacted]'), true)
  assert.equal(REDACTION_SENTINEL_RE.test('redacted'), false)
})

// ---------------------------------------------------------------------------
// 4. Worker SDK (mock RPC host)
// ---------------------------------------------------------------------------

async function startMockSdkHost(t: TestContext): Promise<{ ctx: VerifyContext; calls: Array<{ op: string; args: Record<string, unknown> }> }> {
  const dir = mkdtempSync(join(tmpdir(), 'sdkhash-'))
  const socketPath = join(dir, 'rpc.sock')
  writeFileSync(join(dir, 'context.json'), JSON.stringify({ nonce: 'nonce-h', runId: 'run-h', targetOrigins: ['http://app.hash.test'], sdkVersion: 'kovo_verify/v8' }))
  writeFileSync(join(dir, 'token'), 'rpc-token-h')
  const calls: Array<{ op: string; args: Record<string, unknown> }> = []
  let seq = 0
  const respond = (op: string, args: Record<string, unknown>): unknown => {
    if (op === 'crypto.hash') { const id = `ex_${++seq}`; return { exchangeId: id, attestationId: id, handle: `cap:hop_1:hash_${seq}`, derivedHandle: `cap:hop_1:hash_${seq}`, digest: 'ab'.repeat(32), alg: args.alg ?? 'sha256', encoding: args.encoding ?? 'hex', derivedFromCapabilityId: args.inputHandle, attestation: { derivedFromCapabilityId: args.inputHandle, derivedCapabilityId: `cap:hop_1:hash_${seq}`, alg: 'sha256', encoding: 'hex', runId: 'run-h', timestampMs: 1 } } }
    if (op === 'crypto.hmacSign') { const id = `ex_${++seq}`, h = `cap:hop_1:hmac_${seq}`; return { exchangeId: id, handle: h, derivedHandle: h, attestation: { derivedFromCapabilityId: args.secretHandle, derivedCapabilityId: h, alg: args.alg ?? 'sha256', encoding: args.encoding ?? 'hex', payloadDigest: createHash('sha256').update(String(args.payload)).digest('hex'), runId: 'run-h', timestampMs: 1 } } }
    if (op === 'http.send' || op === 'http') { const body = '{}'; return { exchangeId: `ex_${++seq}`, status: 200, method: String(args.method ?? 'GET'), pathAndQuery: String(args.path), mediaType: 'application/json', headers: {}, body, bodyPreview: body, bodyBytes: 2, bodySha256: '0'.repeat(64), durationMs: 1, personaHandle: null } }
    throw new Error(`mock host: unsupported op ${op}`)
  }
  const server: Server = createServer((req, res) => {
    let raw = ''
    req.setEncoding('utf8'); req.on('data', c => { raw += c })
    req.on('end', () => {
      const { op, args } = JSON.parse(raw) as { op: string; args: Record<string, unknown> }
      calls.push({ op, args })
      let payload: unknown
      try { payload = { ok: true, result: respond(op, args) } } catch (err) { payload = { ok: false, error: err instanceof Error ? err.message : String(err) } }
      res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(payload))
    })
  })
  await new Promise<void>(resolve => server.listen(socketPath, resolve))
  const env = withEnv({
    KOVO_RPC_CONTEXT_FILE: join(dir, 'context.json'), KOVO_RPC_TOKEN_FILE: join(dir, 'token'), KOVO_RPC_SOCKET: socketPath,
    KOVO_VERIFY_NONCE: 'nonce-h', KOVO_PROOF_RESULT_FILE: join(dir, 'result.json'),
  })
  t.after(async () => {
    env[Symbol.dispose]()
    await new Promise<void>(resolve => server.close(() => resolve()))
    rmSync(dir, { recursive: true, force: true })
  })
  return { ctx: new VerifyContext(), calls }
}

test('SDK ctx.hash: positional + object overloads, ctx.digest alias, sealed-result unwrap, blank-handle preflight', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  const a = await ctx.hash('cap:hop_1:invite', 'sha512', 'base64')
  assert.deepEqual(calls.at(-1), { op: 'crypto.hash', args: { inputHandle: 'cap:hop_1:invite', alg: 'sha512', encoding: 'base64' } })
  assert.equal(a.derivedFromCapabilityId, 'cap:hop_1:invite')
  await ctx.hash({ inputHandle: { handle: 'cap:hop_1:invite' }, alg: 'sha1', encoding: 'base64url', prefix: 'p:', suffix: ':s' })
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: 'cap:hop_1:invite', alg: 'sha1', encoding: 'base64url', prefix: 'p:', suffix: ':s' })
  await ctx.digest({ handle: 'cap:hop_1:invite' })
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: 'cap:hop_1:invite' })
  const before = calls.length
  await assert.rejects(() => ctx.hash(''), (err: unknown) => err instanceof KovoSdkPreflightError && err.record.field === 'inputHandle')
  assert.equal(calls.length, before, 'blank handle never reaches the host')

})

test('SDK http_send json/query options reach the host as a JSON body + query (no silent drop)', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  await ctx.http_send('/api/accept', { method: 'POST', json: { token: 'cap:hop_1:invite' }, query: { v: 2 } })
  const args = calls.at(-1)!.args
  assert.equal(args.body, JSON.stringify({ token: 'cap:hop_1:invite' }))
  assert.equal((args.headers as Record<string, string>)['content-type'], 'application/json')
  assert.deepEqual(args.query, { v: 2 })
  await ctx.http_send({ path: '/api/accept', method: 'POST', json: { a: 1 } })
  assert.equal(calls.at(-1)!.args.body, '{"a":1}', 'inline target object honours json too')
})

test('edge kinds are never guessed: hash / sha256 / digest are rejected, only derived_crypto_binding is accepted', () => {
  const normWith = (kind: string) => normalizeCompositeReceipt({
    chainId: 'c', terminalVulnClass: 'auth_bypass', hops: [{ hopId: 'hop_1', exchangeIds: ['e1'] }, { hopId: 'hop_2', exchangeIds: ['e2'] }],
    causalEdges: [{ kind, fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: 'cap:hop_1:invite' }],
    terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'x' },
  }, 'http://app.hash.test')
  for (const kind of ['hash', 'sha256', 'digest', 'Digest', 'crypto-hash']) {
    assert.throws(() => normWith(kind), /Valid causalEdges\[\]\.kind values: value_binding \| derived_crypto_binding/, kind)
  }
  const edges = (normWith(' derived_crypto_binding ').receipt as { causalEdges: Array<{ kind: string }> }).causalEdges
  assert.equal(edges[0]!.kind, 'derived_crypto_binding')
})

// ---------------------------------------------------------------------------
// 5. Argument-alias normalization + missing-handle diagnostics (SDK + raw RPC)
// ---------------------------------------------------------------------------
const KEY = 'cap:hop_1:signing_key'
const isPreflight = (op: string, field: string, needles: string[]) => (err: unknown) => {
  assert.ok(err instanceof KovoSdkPreflightError, String(err))
  assert.equal(err.record.code, 'empty_secret_handle'); assert.equal(err.record.op, op); assert.equal(err.record.field, field)
  for (const n of needles) assert.ok(err.message.includes(n), `expected "${n}" in ${err.message}`)
  return true
}

test('SDK ctx.hmac_sign: every secret-handle alias (incl. sealed { handle } objects) resolves to secretHandle', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  const sealed = { handle: KEY, meta: {}, exchangeId: 'ex_seal', sealExchangeId: 'ex_seal2', scrubbedPreview: '' }
  const forms: Array<[string, Record<string, unknown>]> = [
    ['secretHandle', { secretHandle: KEY }], ['secretHandle object', { secretHandle: sealed }], ['handle', { handle: KEY }],
    ['handle object', { handle: { handle: KEY } }], ['capability', { capability: KEY }], ['capability object', { capability: { handle: KEY } }],
    ['capability sealed result', { capability: sealed }], ['keyHandle', { keyHandle: KEY }], ['secret', { secret: KEY }], ['key', { key: KEY }],
    ['padded string', { capability: `  ${KEY}  ` }],
  ]
  for (const [label, form] of forms) {
    const out = await ctx.hmac_sign({ ...form, payload: 'p' })
    assert.deepEqual(calls.at(-1), { op: 'crypto.hmacSign', args: { secretHandle: KEY, payload: 'p' } }, label)
    assert.equal(out.attestation.derivedFromCapabilityId, KEY, label)
  }
  await ctx.hmac_sign({ secretHandle: KEY, handle: 'cap:hop_1:other', capability: 'cap:hop_1:third', payload: 'p' })
  assert.equal(calls.at(-1)!.args.secretHandle, KEY, 'secretHandle wins over later aliases')
  await ctx.hmac_sign({ keyHandle: 'cap:hop_1:kh', secret: 'cap:hop_1:s', key: 'cap:hop_1:k', payload: 'p' })
  assert.equal(calls.at(-1)!.args.secretHandle, 'cap:hop_1:kh', 'keyHandle wins over secret/key')
  // Positional forms are unchanged.
  await ctx.hmac_sign(KEY, 'p', 'sha512', 'base64')
  assert.deepEqual(calls.at(-1)!.args, { secretHandle: KEY, payload: 'p', alg: 'sha512', encoding: 'base64' })
  await ctx.hmacSign(sealed as unknown as Record<string, unknown>, { a: 1 })
  assert.deepEqual(calls.at(-1)!.args, { secretHandle: KEY, payload: '{"a":1}' })
})

test('SDK ctx.hmac_sign: payload aliases keep exact string bytes, objects JSON.stringify deterministically, alg aliases map to alg', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  const raw = '{ "b" : 2,\n  "a":1 }  ', empty = ''
  for (const key of ['payload', 'data', 'body', 'message', 'input']) {
    await ctx.hmac_sign({ capability: KEY, [key]: raw })
    assert.equal(calls.at(-1)!.args.payload, raw, `${key}: string bytes preserved exactly`)
    await ctx.hmac_sign({ capability: { handle: KEY }, [key]: { b: 2, a: 1 } })
    assert.equal(calls.at(-1)!.args.payload, '{"b":2,"a":1}', `${key}: object auto-stringified (insertion order)`)
    await ctx.hmac_sign({ handle: KEY, [key]: [1, 'x'] })
    assert.equal(calls.at(-1)!.args.payload, '[1,"x"]', `${key}: array auto-stringified`)
  }
  await ctx.hmac_sign({ secretHandle: KEY, payload: empty, data: 'ignored' })
  assert.equal(calls.at(-1)!.args.payload, '', 'empty string payload is a valid payload and wins over later aliases')
  await ctx.hmac_sign({ secretHandle: KEY, data: 'd', body: 'b', message: 'm', input: 'i' })
  assert.equal(calls.at(-1)!.args.payload, 'd', 'data wins over body/message/input')
  await ctx.hmac_sign({ secretHandle: KEY, body: 'b', message: 'm', input: 'i' })
  assert.equal(calls.at(-1)!.args.payload, 'b')
  await ctx.hmac_sign({ secretHandle: KEY, message: 'm', input: 'i' })
  assert.equal(calls.at(-1)!.args.payload, 'm')

  for (const [form, alg] of [[{ algorithm: 'sha512' }, 'sha512'], [{ hash: 'sha384' }, 'sha384'], [{ alg: 'sha256', algorithm: 'sha512', hash: 'sha384' }, 'sha256'], [{ algorithm: 'sha512', hash: 'sha384' }, 'sha512']] as const) {
    await ctx.hmac_sign({ keyHandle: KEY, data: 'p', encoding: 'base64url', ...form })
    assert.deepEqual(calls.at(-1)!.args, { secretHandle: KEY, payload: 'p', alg, encoding: 'base64url' }, JSON.stringify(form))
  }
  await ctx.hmac_sign({ secret: KEY, message: 'p' })
  assert.deepEqual(calls.at(-1)!.args, { secretHandle: KEY, payload: 'p' }, 'no alg/encoding sent when none given (host defaults)')
})

test('SDK ctx.hmac_sign / ctx.hash: missing handle after alias normalization fails fast with expected shape + received keys', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  const before = calls.length
  await assert.rejects(() => ctx.hmac_sign({ capabilty: KEY, data: 'p', algorithm: 'sha256' }), isPreflight('hmac_sign', 'secretHandle', [
    'secretHandle is empty', 'secretHandle: cap.handle', 'payload: bodyStr', "alg: 'sha256'", "encoding: 'hex'", 'received keys: [capabilty, data, algorithm]',
  ]))
  await assert.rejects(() => ctx.hmac_sign({ capability: '   ', payload: 'p' }), isPreflight('hmac_sign', 'secretHandle', ['received keys: [capability, payload]']))
  await assert.rejects(() => ctx.hmac_sign({ handle: { handle: '' }, payload: 'p' }), isPreflight('hmac_sign', 'secretHandle', ['received keys: [handle, payload]']))
  await assert.rejects(() => ctx.hmac_sign(''), isPreflight('hmac_sign', 'secretHandle', ['secretHandle: cap.handle', 'received keys: [none]']))
  await assert.rejects(() => ctx.hash({ input_handle: KEY, algorithm: 'sha1' }), isPreflight('hash', 'inputHandle', [
    'inputHandle is empty', 'inputHandle: cap.handle', "alg: 'sha256'", "encoding: 'hex'", 'received keys: [input_handle, algorithm]',
  ]))
  await assert.rejects(() => ctx.digest({ capability: { handle: ' ' } }), isPreflight('hash', 'inputHandle', ['received keys: [capability]']))
  await assert.rejects(() => ctx.hash('  '), isPreflight('hash', 'inputHandle', ['inputHandle: cap.handle', 'received keys: [none]']))
  assert.equal(calls.length, before, 'no rejected call reaches the host')
})

test('SDK ctx.hash / ctx.digest: every input-handle alias (incl. { handle } objects) and algorithm alias', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  const src = 'cap:hop_1:invite'
  const forms: Array<Record<string, unknown>> = [
    { inputHandle: src }, { handle: src }, { handle: { handle: src } }, { capability: src }, { capability: { handle: src } },
    { secretHandle: src }, { secretHandle: { handle: src } }, { sourceHandle: src }, { sourceHandle: { handle: src } },
  ]
  for (const form of forms) for (const fn of [ctx.hash.bind(ctx), ctx.digest.bind(ctx)]) {
    await fn({ ...form, algorithm: 'sha512', encoding: 'base64' })
    assert.deepEqual(calls.at(-1), { op: 'crypto.hash', args: { inputHandle: src, alg: 'sha512', encoding: 'base64' } }, JSON.stringify(form))
    await fn(form)
    assert.deepEqual(calls.at(-1)!.args, { inputHandle: src }, `${JSON.stringify(form)}: host defaults when no alg`)
  }
  await ctx.hash({ inputHandle: src, handle: 'cap:hop_1:b', capability: 'cap:hop_1:c', secretHandle: 'cap:hop_1:d', sourceHandle: 'cap:hop_1:e' })
  assert.equal(calls.at(-1)!.args.inputHandle, src, 'inputHandle wins')
  await ctx.hash({ capability: 'cap:hop_1:c', secretHandle: 'cap:hop_1:d', sourceHandle: 'cap:hop_1:e' })
  assert.equal(calls.at(-1)!.args.inputHandle, 'cap:hop_1:c', 'capability wins over secretHandle/sourceHandle')
  await ctx.hash({ handle: src, alg: 'sha1', algorithm: 'sha512' })
  assert.equal(calls.at(-1)!.args.alg, 'sha1', 'alg wins over algorithm')
  await ctx.hash({ handle: src, prefix: 'p:', suffix: ':s', slot: 'h1' })
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: src, prefix: 'p:', suffix: ':s', slot: 'h1' }, 'affix/slot options still forwarded')
  // Result-shaped objects (sealed / prior hash results carrying exchangeId) are unwrapped whole; positional alg still applies.
  const prior = await ctx.hash(src)
  await ctx.hash(prior, 'sha512')
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: prior.handle, alg: 'sha512' })
  await ctx.digest({ handle: src, meta: {}, exchangeId: 'ex_seal', sealExchangeId: 'ex_s2', scrubbedPreview: '' }, 'sha1', 'hex')
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: src, alg: 'sha1', encoding: 'hex' })
})
