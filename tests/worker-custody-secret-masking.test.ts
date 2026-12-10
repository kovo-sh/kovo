/**
 * Worker runner output masking is value-based: registered custody needles (the per-invocation RPC/PTC bearer token) are
 * redacted under any key, header, or encoding, while benign fields are never redacted just because of their name.
 * Hermetic, <5s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { boundedStreamText, execTool, runPtcScript, secretMask } from '../worker/bridge.ts'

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

test('runPtcScript registers its custody token file and masks it in the child output', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-custody-ptc-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const tokenFile = join(dir, 'token')
  writeFileSync(tokenFile, `${NEEDLE}\n`, { mode: 0o600 })
  const result = await runPtcScript(
    {
      code: `const t = (await import('node:fs')).readFileSync(process.env.KOVO_PTC_TOKEN_FILE, 'utf8').trim()
console.log(JSON.stringify({ arbitrary: t })); console.error('auth=' + t); return { ok: true }`,
      clientCode: 'export function createKovoClient() { return {} }',
      timeoutMs: 10_000,
    },
    dir,
    { KOVO_PTC_TOKEN_FILE: tokenFile, KOVO_PTC_SOCKET: join(dir, 'ptc.sock') },
  )
  assert.equal(result.ok, true, result.error ?? 'ptc failed')
  assert.ok(!result.stdout.includes(NEEDLE))
  assert.ok(!result.stderr.includes(NEEDLE))
  assert.match(result.stdout, /\[masked:custody:\d+\]/)
})
