/**
 * Host-custody invariants with zero key/header-name guessing:
 *  (a) retention GC protects every exchange id a run artifact cites, whatever JSON key holds it (value membership
 *      against the run's real `broker_exchanges` ids), and never "protects" ids the run does not own;
 *  (b) the browser wire vault placeholders EVERY persona header except declared non-secret context headers, so
 *      unlisted credential headers never reach page JS in plaintext and only hydrate on allowlisted origins.
 */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import {
  BROWSER_CUSTOM_HEADER_PLACEHOLDER_PREFIX,
  BrowserWirePlaceholderVault,
} from '../src/server/boundary/browser/scoped-browser-wire-vault.ts'
import { StageError } from '../src/server/core/result/stage-result.ts'
import { listProtectedExchangeIdsForRun } from '../src/server/storage/repos/findings-queries.ts'

function retentionDb(): DatabaseSync {
  const db = new DatabaseSync(':memory:')
  db.exec(`
    CREATE TABLE broker_exchanges (id TEXT PRIMARY KEY, run_id TEXT);
    CREATE TABLE findings (run_id TEXT, finding TEXT);
    CREATE TABLE replay_specs (run_id TEXT, spec TEXT, proof_receipt TEXT);
  `)
  const ex = db.prepare('INSERT INTO broker_exchanges VALUES (?, ?)')
  for (const id of ['ex-step-ref', 'ex-exchange-ref', 'ex-receipt-hop', 'ex-unreferenced'])
    ex.run(id, 'run-a')
  ex.run('ex-other-run', 'run-b')
  return db
}

test('retention GC protects exchange ids cited under arbitrary JSON keys (value membership)', () => {
  const db = retentionDb()
  db.prepare('INSERT INTO findings VALUES (?, ?)').run(
    'run-a',
    JSON.stringify({
      title: 'cross-tenant read',
      evidence: {
        steps: [{ ref: 'ex-step-ref', note: 'first hop' }],
        exchangeRef: 'ex-exchange-ref',
      },
      citations: ['ex-other-run'],
    }),
  )
  db.prepare('INSERT INTO replay_specs VALUES (?, ?, ?)').run(
    'run-a',
    '{}',
    JSON.stringify({ chain: { hops: [{ wire: { id: 'ex-receipt-hop' } }] } }),
  )
  const protectedIds = listProtectedExchangeIdsForRun(db, 'run-a')
  assert.deepEqual([...protectedIds].sort(), ['ex-exchange-ref', 'ex-receipt-hop', 'ex-step-ref'])
  assert.equal(protectedIds.has('ex-unreferenced'), false, 'uncited exchanges stay prunable')
  assert.equal(
    protectedIds.has('ex-other-run'),
    false,
    'ids owned by another run are not this run’s evidence',
  )
  assert.equal(
    protectedIds.has('cross-tenant read'),
    false,
    'non-id string leaves never enter the set',
  )
})

test('retention GC fails closed on citation JSON nested past the walk ceiling', () => {
  const db = retentionDb()
  let deep: unknown = 'ex-step-ref'
  for (let i = 0; i < 64; i++) deep = { next: deep }
  db.prepare('INSERT INTO findings VALUES (?, ?)').run('run-a', JSON.stringify(deep))
  assert.throws(
    () => listProtectedExchangeIdsForRun(db, 'run-a'),
    (err: unknown) => err instanceof StageError && err.stageCode === 'corrupt_reference',
  )
})

test('retention GC protects exchange ids cited by stored verification leads', () => {
  const db = retentionDb()
  db.exec(
    'CREATE TABLE verification_leads (run_id TEXT, exchange_ids_json TEXT, evidence_json TEXT)',
  )
  db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?)').run(
    'run-a',
    JSON.stringify(['ex-step-ref', 'ex-other-run']),
    JSON.stringify({ witness: { exchangeId: 'ex-receipt-hop' } }),
  )
  const protectedIds = listProtectedExchangeIdsForRun(db, 'run-a')
  assert.deepEqual([...protectedIds].sort(), ['ex-receipt-hop', 'ex-step-ref'])
  assert.equal(protectedIds.has('ex-unreferenced'), false, 'uncited exchanges stay prunable')
})

test('retention GC fails closed on corrupt verification lead citation JSON', () => {
  const db = retentionDb()
  db.exec(
    'CREATE TABLE verification_leads (run_id TEXT, exchange_ids_json TEXT, evidence_json TEXT)',
  )
  db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?)').run('run-a', '[ex-step-ref', '{}')
  assert.throws(
    () => listProtectedExchangeIdsForRun(db, 'run-a'),
    (err: unknown) => err instanceof StageError && err.stageCode === 'corrupt_reference',
  )
})

const APP = 'https://app.wl-vault.test'
const SECRETS = {
  'Ocp-Apim-Subscription-Key': 'apim-real-subscription-secret',
  'x-functions-key': 'functions-real-host-key',
  'X-Tenant-Selector': 'tenant-42',
} as const

test('wire vault placeholders unlisted credential headers and hydrates them only on allowlisted origins', () => {
  const vault = new BrowserWirePlaceholderVault()
  const { placeholderHeaders } = vault.prepareSeedBundle(
    {
      headers: {
        ...SECRETS,
        Accept: 'application/json',
        'Accept-Language': 'en-US',
        'User-Agent': 'kovo-qa',
      },
    },
    APP,
    [APP],
  )
  const pageVisible = JSON.stringify(placeholderHeaders)
  for (const secret of Object.values(SECRETS)) {
    assert.equal(
      pageVisible.includes(secret),
      false,
      `${secret} must never reach page JS in plaintext`,
    )
  }
  for (const name of Object.keys(SECRETS)) {
    assert.ok(
      placeholderHeaders[name.toLowerCase()]?.startsWith(BROWSER_CUSTOM_HEADER_PLACEHOLDER_PREFIX),
      `${name} is placeholdered by default`,
    )
  }
  assert.equal(placeholderHeaders.accept, 'application/json')
  assert.equal(placeholderHeaders['accept-language'], 'en-US')
  assert.equal(placeholderHeaders['user-agent'], 'kovo-qa')

  const wire = {
    'ocp-apim-subscription-key': placeholderHeaders['ocp-apim-subscription-key']!,
    'x-functions-key': placeholderHeaders['x-functions-key']!,
  }
  const onOrigin = vault.substituteWireHeaders(new URL(`${APP}/api`), { ...wire })
  assert.equal(onOrigin['ocp-apim-subscription-key'], SECRETS['Ocp-Apim-Subscription-Key'])
  assert.equal(onOrigin['x-functions-key'], SECRETS['x-functions-key'])

  const offOrigin = vault.substituteWireHeaders(new URL('https://elsewhere.wl-vault.test/api'), {
    ...wire,
  })
  assert.equal(offOrigin['ocp-apim-subscription-key'], undefined)
  assert.equal(offOrigin['x-functions-key'], undefined)
  assert.equal(JSON.stringify(offOrigin).includes('real'), false)
})
