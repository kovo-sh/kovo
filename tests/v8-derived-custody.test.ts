/**
 * v8 M0 — Layer-1 DerivedCapabilityHandle Custody tests.
 *
 * Proves:
 *   1. Raw secrets never leak into metadata or serialization.
 *   2. 0600 host persistence reloads cleanly for the matching runId and fails closed on
 *      permissive file modes or cross-run isolation mismatches.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { inspect } from 'node:util'
import {
  DerivedCapabilityVault,
  DerivedCustodyError,
  isDerivedCapabilityHandle,
} from '../src/server/boundary/custody/derived.ts'

test('DerivedCapabilityVault seals secrets behind opaque handles without leaking raw bytes', () => {
  let clock = 1_700_000_000_000
  const vault = new DerivedCapabilityVault({ runId: 'run-alpha-01', now: () => clock })
  const rawToken = 'tok_live_9a8b7c6d+5e4f/3a2b=1c0d'

  const meta = vault.seal({
    hopReceiptId: 'hop1_rcpt',
    slot: 'session_bearer',
    rawValue: rawToken,
    kind: 'bearer_token',
    ttlMs: 60_000,
    allowedOrigins: ['https://api.example.test'],
  })

  assert.equal(meta.handle, 'cap:hop_hop1_rcpt:session_bearer')
  assert.equal(isDerivedCapabilityHandle(meta.handle), true)
  assert.equal(meta.runId, 'run-alpha-01')
  const expectedDigest = createHash('sha256').update(rawToken, 'utf8').digest('hex')
  assert.equal(meta.sha256, expectedDigest)
  assert.equal(meta.sha256Prefix, expectedDigest.slice(0, 12))
  assert.equal(meta.createdAtMs, clock)
  assert.equal(meta.expiresAtMs, clock + 60_000)

  // Raw secret must never appear in metadata, listing, JSON, or util.inspect output.
  const serialized = [
    JSON.stringify(meta),
    JSON.stringify(vault.getMeta(meta.handle)),
    JSON.stringify(vault.list()),
    JSON.stringify(vault),
    inspect(vault),
  ].join('\n')
  assert.equal(serialized.includes(rawToken), false)
  assert.equal(vault.hasActive(meta.handle), true)
  assert.equal(vault.isExpired(meta.handle), false)

  // Advance clock past TTL.
  clock += 60_000
  assert.equal(vault.isExpired(meta.handle), true)
  assert.equal(vault.hasActive(meta.handle), false)
  assert.equal(vault.purgeExpired(), 1)
  assert.equal(vault.getMeta(meta.handle), null)
})

test('DerivedCapabilityVault enforces 0600 persistence and run-scoped isolation', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-custody-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const persistPath = join(dir, 'nested', 'custody.json')

  const rawSalt = 'signing-salt-alpha-99887766'
  const vaultA = new DerivedCapabilityVault({ runId: 'run-persist-A', persistPath })
  const meta = vaultA.seal({
    hopReceiptId: 'r01',
    slot: 'hmac_salt',
    rawValue: rawSalt,
    kind: 'signing_salt',
  })

  // Verify owner-only file and directory permissions.
  const fileStat = statSync(persistPath)
  assert.equal(fileStat.mode & 0o777, 0o600)
  const dirStat = statSync(join(dir, 'nested'))
  assert.equal(dirStat.mode & 0o777, 0o700)

  // Reloading with matching runId restores the active handle.
  const reloaded = new DerivedCapabilityVault({ runId: 'run-persist-A', persistPath })
  assert.equal(reloaded.getMeta(meta.handle)?.sha256, meta.sha256)
  assert.equal(reloaded.hasActive(meta.handle), true)

  // Reloading with a different runId fails closed.
  assert.throws(
    () => new DerivedCapabilityVault({ runId: 'run-persist-B', persistPath }),
    (err: unknown) => err instanceof DerivedCustodyError && err.code === 'RUN_MISMATCH',
  )

  // Loosening file permissions fails closed.
  chmodSync(persistPath, 0o644)
  assert.throws(
    () => new DerivedCapabilityVault({ runId: 'run-persist-A', persistPath }),
    (err: unknown) => err instanceof DerivedCustodyError && err.code === 'PERSISTENCE_ERROR',
  )
})

test('derived-custody module adheres to LOC budget (<= 650) and zero benchmark contamination', () => {
  // W1-A: check the canonical module (`scripts/path-moves.json`), never its D3=A shim.
  const srcPath = new URL(`../${resolveCanonicalPath('src/server/derived-custody.ts', loadRepoMoveLedger(fileURLToPath(new URL('..', import.meta.url))))}`, import.meta.url)
  const source = readFileSync(srcPath, 'utf8')
  const lineCount = source.split('\n').length - (source.endsWith('\n') ? 1 : 0)
  assert.ok(lineCount <= 650, `derived-custody.ts exceeds 650 LOC budget: ${lineCount}`)
  const forbidden = /\b(paygrid|shipforge|nexusiam|connecthub|PG-C\d|SF-C\d|NX-C\d|CH-C\d)\b|(vault|registry|billing)\.internal/i
  assert.equal(forbidden.test(source), false, 'benchmark literal detected in src/server/derived-custody.ts')
})
