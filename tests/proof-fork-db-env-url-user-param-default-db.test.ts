/**
 * Proof: a postgres URL with neither a path nor `?dbname=` selects libpq's default database, the user name, which may
 * arrive as the `?user=` query parameter. Such a URL naming the live DB is rewritten to the fork, never left pointing
 * at the live DB; a `?user=` that does not name the live DB stays unchanged (clean twin). Hermetic, no Docker.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { rewriteForkDbEnv } from '../src/server/runtime/lab/lab-fork-router.ts'

/** The live DB and its owner role share one name (the stock postgres image default). */
const LIVE = {
  engine: 'postgres',
  container: 'kovo-lab-db-0011aabbcc',
  user: 'app',
  database: 'app',
  auth: { kind: 'container_local' },
} as const
const FORK_DB = 'kovo_fork_00112233aabbccdd'
const BASE = {
  primaryData: { kind: 'none' },
  primaryContainer: { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) },
} as const

const rewrite = (env: Record<string, string>) =>
  rewriteForkDbEnv({
    ...BASE,
    pairs: [{ live: LIVE, fork: { ...LIVE, database: FORK_DB } }],
    env,
    extraEnv: {},
  })

test('a postgres URL whose default DB comes from `?user=` naming the live DB is redirected to the fork', () => {
  for (const value of [
    'postgresql://db:5432?user=app',
    'postgres://db?user=app&password=pw',
    'jdbc:postgresql://db:5432?user=app',
    'postgresql://other@db:5432?user=app',
  ]) {
    const out = rewrite({ READ_URL: value })
    assert.equal(out.kind, 'rewritten', value)
    if (out.kind !== 'rewritten') continue
    assert.deepEqual(out.keys, ['READ_URL'], value)
    const next = out.env.READ_URL ?? ''
    const url = new URL(next.startsWith('jdbc:') ? next.slice('jdbc:'.length) : next)
    assert.equal(url.pathname, `/${FORK_DB}`, value)
    assert.equal(url.searchParams.get('user'), 'app', value) // the credential is untouched
  }
})

test('clean twin: a `?user=` that does not name the live DB stays unchanged', () => {
  // A companion live-DB slot keeps the env rewritable (zero rewrites is refused) so the twin's verdict is observable.
  const out = rewrite({ POSTGRES_DB: 'app', READ_URL: 'postgresql://db:5432?user=reporting' })
  assert.equal(out.kind, 'rewritten')
  if (out.kind !== 'rewritten') return
  assert.equal(out.env.READ_URL, 'postgresql://db:5432?user=reporting')
  assert.deepEqual(out.keys, ['POSTGRES_DB'])
})

test('an undecodable `?user=` default still fails closed', () => {
  assert.equal(rewrite({ READ_URL: 'postgresql://%E0%A4%A@db:5432?user=app' }).kind, 'refused')
})
