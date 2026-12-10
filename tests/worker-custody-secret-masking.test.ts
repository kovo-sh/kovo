/**
 * Worker runner output masking is value-based: registered custody needles (the per-invocation RPC bearer token) are
 * redacted under any key, header, or encoding, while benign fields are never redacted just because of their name.
 * Hermetic, <5s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import {
  boundedStreamText,
  execTool,
  maskProofDocument,
  runVerifyScript,
  secretMask,
} from '../worker/bridge.ts'

const NEEDLE = 'custody-fixture-7f3a9c2e1b'

test('secretMask redacts a registered custody value under an arbitrary key and in URL/base64 encodings', () => {
  const text = [
    JSON.stringify({ weirdly_named_field: NEEDLE, nested: { x: `prefix ${NEEDLE} suffix` } }),
    `?q=${encodeURIComponent(NEEDLE)}`,
    Buffer.from(NEEDLE).toString('base64'),
  ].join('\n')
  const masked = secretMask(text, [NEEDLE])
  assert.ok(!masked.includes(NEEDLE))
  assert.ok(!masked.includes(Buffer.from(NEEDLE).toString('base64')))
  assert.match(masked, /\[masked:custody:\d+\]/)
})

test('secretMask leaves benign values under secret-sounding key names untouched', () => {
  const text =
    'API_KEY="display-label-only"\nPASSWORD: "see the docs page"\n{"token_count": "12345678"}'
  assert.equal(secretMask(text, [NEEDLE]), text)
})

test('secretMask ignores needles too short to be credentials', () => {
  assert.equal(secretMask('status: ok', ['ok']), 'status: ok')
})

test('boundedStreamText and the execTool spill file mask custody needles', async t => {
  assert.equal(
    boundedStreamText('stdout', `leak ${NEEDLE}`, { truncated: false, totalBytes: 40 }, 1024, [
      NEEDLE,
    ]),
    `leak [masked:custody:${NEEDLE.length}]`,
  )
  const dir = mkdtempSync(join(tmpdir(), 'kovo-custody-spill-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const res = await execTool(
    process.execPath,
    ['-e', `process.stdout.write('${NEEDLE} '.repeat(200))`],
    {
      timeoutMs: 10_000,
      maxBytes: 64,
      spill: { dir, secretNeedles: [NEEDLE] },
    },
  )
  assert.equal(res.stdoutCapture.truncated, true)
  assert.ok(!readFileSync(res.stdoutCapture.outputPath!, 'utf8').includes(NEEDLE))
})

test('runVerifyScript masks its custody token in every proof-document string leaf and key, not just the streams', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-custody-proof-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const tokenFile = join(dir, 'token')
  writeFileSync(tokenFile, `${NEEDLE}\n`, { mode: 0o600 })
  const code = [
    "import { readFileSync, writeFileSync } from 'node:fs'",
    "const t = readFileSync(process.env.KOVO_RPC_TOKEN_FILE!, 'utf8').trim()",
    'console.log(`stdout ${t}`)',
    'const doc = { title: `leak ${t}`, claims: [{ kind: "status", message: t, expected: 200 }], [t]: true, n: 7 }',
    'writeFileSync(process.env.KOVO_PROOF_RESULT_FILE!, JSON.stringify(doc))',
  ].join('\n')
  const res = await runVerifyScript({
    runtime: 'ts',
    code,
    nonce: 'a1b2c3d4e5f60718',
    timeoutMs: 10_000,
    rpcTokenFile: tokenFile,
    rpcSocket: join(dir, 'verify.sock'),
    rpcContextFile: join(dir, 'context.json'),
  })
  assert.equal(res.exitCode, 0, res.stderr)
  assert.ok(
    !JSON.stringify(res).includes(NEEDLE),
    'no custody value survives anywhere in the verify result',
  )
  const masked = `[masked:custody:${NEEDLE.length}]`
  assert.deepEqual(res.result, {
    title: `leak ${masked}`,
    claims: [{ kind: 'status', message: masked, expected: 200 }],
    [masked]: true,
    n: 7,
  })
})

test('maskProofDocument is custody-only and survives adversarially deep nesting', () => {
  const claim = {
    kind: 'header',
    name: 'Authorization',
    equals: 'Bearer ghp_shape_only_not_a_custody_value_123',
  }
  assert.deepEqual(
    maskProofDocument(structuredClone(claim), [NEEDLE]),
    claim,
    'shape regexes never rewrite claim values',
  )
  let deep: unknown = NEEDLE
  for (let i = 0; i < 200_000; i += 1) deep = [deep]
  let node = maskProofDocument(deep, [NEEDLE])
  for (let i = 0; i < 200_000; i += 1) node = (node as unknown[])[0]
  assert.equal(node, `[masked:custody:${NEEDLE.length}]`)
})

test('secretMask masks PEM private keys linearly: closed blocks whole, unclosed markers to end of line', () => {
  const pem = [
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIEowIBAAKCAQEA',
    '-----END RSA PRIVATE KEY-----',
  ].join('\n')
  assert.equal(secretMask(`a ${pem} b`, []), 'a [masked:private-key] b')
  assert.equal(
    secretMask('x -----BEGIN PRIVATE KEY----- MIIE tail\nnext', []),
    'x [masked:private-key]\nnext',
  )
  const cert = '-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----'
  assert.equal(secretMask(cert, []), cert, 'public certificate blocks stay readable')
  const unclosed = '-----BEGIN EC PRIVATE KEY-----\n'.repeat(100_000)
  const started = performance.now()
  const masked = secretMask(unclosed, [])
  assert.ok(performance.now() - started < 1_000, 'unclosed BEGIN markers must not rescan the input')
  assert.equal(masked, '[masked:private-key]\n'.repeat(100_000))
})
