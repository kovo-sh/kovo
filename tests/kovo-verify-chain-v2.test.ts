/**
 * Unit + live VerifyRpcServer tests for the zero-boilerplate ChainBuilder v2 proof surface:
 *   - Action-sending ch.control(target, opts?) & ch.readback(target, opts?) + sync ExchangeRef compat
 *   - One-liner ch.step(target, opts?) / ch.send(target, opts?) with auto hop_1..hop_N IDs
 *   - ch.seal(exchange, selector) auto-slot, outside-hop hopReceiptId inference, and auto value_binding
 *   - ch.race(opts) auto-named raceBurst + economic_conservation / multi-family oracleInput auto-synthesis
 *   - Strict <= 800 LOC ceiling on worker/kovo_verify/kovo_verify.ts
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SDK_PATH = join(REPO_ROOT, 'worker/kovo_verify/kovo_verify.ts')

test('kovo_verify.ts stays strictly <= 800 LOC', () => {
  const loc = readFileSync(SDK_PATH, 'utf8').trimEnd().split('\n').length
  assert.ok(loc <= 800, `worker/kovo_verify/kovo_verify.ts must be <= 800 LOC, got ${loc}`)
})
