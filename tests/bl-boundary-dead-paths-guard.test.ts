/**
 * Bitter-lesson deletion guard for `src/server/boundary/` (fast, hermetic, no sockets).
 *
 * The retired batch / race-burst broker path (`executeBatch`, `executeRaceBurst`, `RaceBarrier`, batch and
 * origin-only admission) and the verify-RPC custody seal/inject leftovers (host-side injection, HMAC/JWT/hash
 * derivation, async poll-convergence, run seal budgets, sanitizer seal guards) must not come back as a second
 * path beside the per-request `raceBurst` flag and the derived-capability vault. The check is behavioral: every
 * boundary module is imported and its exports (including every class prototype chain) are inspected.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const BOUNDARY_DIR = join(REPO_ROOT, 'src', 'server', 'boundary')

const DELETED_FILES = [
  'transport/transport-race.ts',
  'transport/admission-denial.ts',
  'transport/broker-race.ts',
]

const RETIRED_SYMBOLS = new Set([
  'executeBatch',
  'executeRaceBurst',
  'withExclusiveBurstQuiesce',
  'BrokerRaceBase',
  'RaceBarrier',
  'admitOrigin',
  'admitBatch',
  'admissionDenialCode',
  'injectCapabilityIntoRequest',
  'hostHmacSign',
  'hostJwtSign',
  'hostHashDerive',
  'awaitAsyncConvergence',
  'consumeRunSealBudget',
  'consumeRunCompositeVerifyBudget',
  'scrubDerivedSecrets',
  'validateCapabilitySealValue',
  'checkSealRateLimit',
])

function boundaryModules(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...boundaryModules(full))
    else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) out.push(full)
  }
  return out.sort()
}

/** Own member names along a class's prototype chain (static + instance), stopping at `Object`. */
function classMemberNames(ctor: Function): string[] {
  const names: string[] = []
  for (
    let proto: object | null = ctor.prototype;
    proto && proto !== Object.prototype;
    proto = Object.getPrototypeOf(proto)
  ) {
    names.push(...Object.getOwnPropertyNames(proto))
  }
  for (
    let fn: object | null = ctor;
    fn && fn !== Function.prototype;
    fn = Object.getPrototypeOf(fn)
  ) {
    names.push(...Object.getOwnPropertyNames(fn))
  }
  return names
}

test('retired race-burst / admission-denial boundary files stay deleted', () => {
  for (const rel of DELETED_FILES) {
    assert.equal(existsSync(join(BOUNDARY_DIR, rel)), false, `${rel} must stay deleted`)
  }
})

test('no boundary module exports or carries a retired batch, race-burst, or custody seal/inject member', async () => {
  const modules = boundaryModules(BOUNDARY_DIR)
  assert.ok(
    modules.length > 50,
    `expected the whole boundary tree, found ${modules.length} modules`,
  )
  const hits: string[] = []
  for (const file of modules) {
    const mod = (await import(pathToFileURL(file).href)) as Record<string, unknown>
    const rel = file.slice(BOUNDARY_DIR.length + 1)
    for (const [name, value] of Object.entries(mod)) {
      if (RETIRED_SYMBOLS.has(name)) hits.push(`${rel}::${name}`)
      if (typeof value === 'function') {
        for (const member of classMemberNames(value)) {
          if (RETIRED_SYMBOLS.has(member)) hits.push(`${rel}::${name}.${member}`)
        }
      }
      if (value && typeof value === 'object') {
        for (const member of Object.keys(value)) {
          if (RETIRED_SYMBOLS.has(member)) hits.push(`${rel}::${name}.${member}`)
        }
      }
    }
  }
  assert.deepEqual(hits, [], `retired boundary paths resurfaced: ${hits.join(', ')}`)
})
