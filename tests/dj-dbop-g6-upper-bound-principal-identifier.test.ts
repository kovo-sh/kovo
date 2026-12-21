/**
 * DJ-DB-OWNERSHIP-PLANE G6 (rung 1, < 2s, $0): a warm-farm `personas.json` cookie persona's declared principal
 * (`principalIdentifier`, else `email`) survives the whole upper-bound persona chain into vault custody:
 * `parseFarmPersonas` -> `projectPersonaCredential` -> `toApprovedRunPersona` -> `setupApprovedRun`
 * (`createProjectPersona` `.principal` sidecar) -> `resolveRunPersonas` -> `deriveVaultProberIdentities`.
 * Undeclared, non-cookie, or header-projected personas attest nothing (fail closed) and the secret never leaks into
 * the principal. `extractDbOwnershipCounters` / `readRunEngineCounters` surface only non-zero DB ownership counters.
 * Defensive QA verification only: synthetic personas, no network.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  extractDbOwnershipCounters,
  readRunEngineCounters,
} from '../scripts/lib/upper-bound-diagnostics.ts'
import { parseFarmPersonas, projectPersonaCredential } from '../scripts/lib/upper-bound-personas.ts'
import { toApprovedRunPersona } from '../scripts/lib/synth-llm/execution-harness.ts'
import { deriveVaultProberIdentities } from '../src/server/boundary/auth/vault-auth-custody-facts.ts'
import { resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { COUNTERS_CHECKPOINT_EVENT } from '../src/server/engine/coding-swarm/seam-counters-checkpoint.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const COOKIE_A = 'session_id=opaque-owner-a-7c1e90'
const COOKIE_B = 'session_id=opaque-peer-b-5f20d9'
const COOKIE_C = 'session_id=opaque-outsider-c-90ab17'

const farmDoc = {
  personas: {
    'owner-a': {
      authKind: 'cookie',
      secret: COOKIE_A,
      tenantRef: 'tenant-a',
      privilege: 'owner',
      principalIdentifier: '  owner-a@app-a.test ',
      email: 'ignored-owner@app-a.test',
    },
    'peer-b': {
      authKind: 'cookie',
      secret: COOKIE_B,
      tenantRef: 'tenant-a',
      privilege: 'member',
      email: 'peer-b@app-a.test',
    },
    'outsider-c': {
      authKind: 'cookie',
      secret: COOKIE_C,
      tenantRef: 'tenant-b',
      privilege: 'owner',
    },
    'api-d': {
      authKind: 'bearer',
      secret: 'opaque-api-token-d-31',
      tenantRef: 'tenant-b',
      privilege: 'member',
      email: 'api-d@app-a.test',
    },
  },
}

test('cookie persona principals flow personas.json -> vault .principal sidecar -> prober identities', async t => {
  const parsed = parseFarmPersonas(farmDoc)
  const byHandle = new Map(parsed.map(p => [p.handle, p]))
  assert.equal(byHandle.get('owner-a')?.principalIdentifier, 'owner-a@app-a.test')
  assert.equal(byHandle.get('peer-b')?.principalIdentifier, 'peer-b@app-a.test', 'email fallback')
  assert.equal(
    byHandle.get('outsider-c')?.principalIdentifier,
    undefined,
    'undeclared stays undeclared',
  )
  assert.equal(
    byHandle.get('api-d')?.principalIdentifier,
    undefined,
    'non-cookie personas declare no principal',
  )
  for (const p of parsed) assert.notEqual(p.principalIdentifier, p.secret)

  const { storage } = makeStore(t, 'kovo-g6-principal-')
  const setup = await setupApprovedRun(storage, {
    personas: parsed.map(p => toApprovedRunPersona(projectPersonaCredential(p, undefined))),
  })
  assert.equal(setup.personaMap.get('owner-a')?.principalIdentifier, 'owner-a@app-a.test')

  const resolved = resolveRunPersonas(storage, setup.projectId, setup.personaIds)
  assert.equal(
    resolved.get('owner-a')?.principalIdentifier,
    'owner-a@app-a.test',
    'sidecar written + read back',
  )
  const ids = deriveVaultProberIdentities(resolved)
  assert.deepEqual(ids.get('owner-a'), ['owner-a@app-a.test'])
  assert.deepEqual(ids.get('peer-b'), ['peer-b@app-a.test'])
  assert.equal(
    ids.has('outsider-c'),
    false,
    'opaque undeclared cookie persona attests nothing (fail closed)',
  )
  assert.equal(ids.has('api-d'), false)
  for (const values of ids.values())
    for (const secret of [COOKIE_A, COOKIE_B, COOKIE_C])
      assert.ok(!values.some(v => secret.includes(v)))

  // Engine counter snapshots of the run: per-name max across checkpoint + terminal events, DB plane only.
  const runId = setup.runId
  storage.event(runId, COUNTERS_CHECKPOINT_EVENT, 'checkpoint', {
    engineCounters: { 'coding_prove.db_row_read.opened': 2, 'kernel.prove_calls': 4 },
  })
  storage.event(runId, 'v9.option7.completed', 'done', {
    engineCounters: {
      'coding_prove.db_row_read.opened': 3,
      'coding_prove.db_row_read.vetoed.db_bracket_actor_identity_unresolved': 1,
      'coding_prove.causal_write.db_row_diff.confirmed': 1,
      'coding_prove.db_canary_locate.miss': 0,
      'kernel.prove_calls': 9,
    },
  })
  assert.deepEqual(extractDbOwnershipCounters(readRunEngineCounters(storage, runId)), {
    'coding_prove.causal_write.db_row_diff.confirmed': 1,
    'coding_prove.db_row_read.opened': 3,
    'coding_prove.db_row_read.vetoed.db_bracket_actor_identity_unresolved': 1,
  })
})

test('header projection drops the cookie principal; non-cookie principals fail fast', () => {
  const [owner] = parseFarmPersonas({
    personas: {
      'owner-a': {
        authKind: 'cookie',
        secret: COOKIE_A,
        email: 'owner-a@app-a.test',
        headers: { 'X-Api-Key': 'opaque-mgmt-key-a-77' },
      },
    },
  })
  assert.ok(owner)
  const projected = projectPersonaCredential(owner, 'x-api-key')
  assert.equal(projected.authKind, 'header')
  assert.equal(projected.principalIdentifier, undefined)
  assert.throws(
    () =>
      toApprovedRunPersona({
        handle: 'api-d',
        roleLabel: 'api-d',
        authKind: 'bearer',
        secret: 'opaque-api-token-d-31',
        principalIdentifier: 'api-d@app-a.test',
      }),
    /only valid for a static cookie persona/,
  )
})

test('extractDbOwnershipCounters keeps only non-zero DB ownership-plane counters', () => {
  const record = {
    'coding_prove.db_row_write.opened': 1,
    'coding_prove.db_row_read.unaddressed': 0,
    'coding_prove.db_canary_locate.hit': 2,
    'coding_prove.causal_write.db_row_diff.vetoed.no_row_delta': 1,
    'coding_prove.causal_write.other': 5,
    'coding_prove.db_rowish': 7,
    'kernel.prove_calls': 3,
  }
  const want = {
    'coding_prove.causal_write.db_row_diff.vetoed.no_row_delta': 1,
    'coding_prove.db_canary_locate.hit': 2,
    'coding_prove.db_row_write.opened': 1,
  }
  assert.deepEqual(extractDbOwnershipCounters(record), want)
  assert.deepEqual(extractDbOwnershipCounters(new Map(Object.entries(record))), want)
  assert.deepEqual(extractDbOwnershipCounters({}), {})
})
