/**
 * Proof: a postgres URL with neither a path nor `?dbname=` selects libpq's default database, the user name, which may
 * arrive as the `?user=` query parameter. The fork never parses such a URL: the env rides verbatim and the server's
 * per-fork wire proxy resolves the effective database from the `StartupMessage` (`database`, else `user`) exactly as
 * the server does, so a session defaulting to the live DB lands on its fork. A user naming no live DB is refused at
 * the wire, never forwarded (clean twin). Hermetic, no Docker.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { pgStartupStep } from '../src/server/runtime/lab/lab-fork-pg-wire-proxy.ts'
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

/** A v3 `StartupMessage` with `params` in order (what libpq sends for the URL). */
function startupPacket(params: Readonly<Record<string, string>>): Buffer {
  const nul = Buffer.alloc(1)
  const body = Buffer.concat([
    ...Object.entries(params).flatMap(([k, v]) => [Buffer.from(k), nul, Buffer.from(v), nul]),
    nul,
  ])
  const head = Buffer.alloc(8)
  head.writeUInt32BE(body.length + 8, 0)
  head.writeUInt32BE(196608, 4)
  return Buffer.concat([head, body])
}

test('a postgres URL whose default DB comes from `?user=` rides verbatim and reaches the fork at the wire', () => {
  for (const value of [
    'postgresql://db:5432?user=app',
    'postgres://db?user=app&password=pw',
    'jdbc:postgresql://db:5432?user=app',
    'postgresql://other@db:5432?user=app',
    'postgresql://%E0%A4%A@db:5432?user=app',
  ]) {
    const out = rewrite({ READ_URL: value })
    assert.equal(out.kind, 'pg_wire_proxy', value)
    if (out.kind !== 'pg_wire_proxy') continue
    assert.equal(out.env.READ_URL, value, 'the URL is never rewritten')
    const dbMap = Object.fromEntries(out.servers[0].dbMap)
    const step = pgStartupStep(startupPacket({ user: 'app' }), dbMap, [])
    assert.equal(step.kind, 'forward', value)
    if (step.kind !== 'forward') continue
    assert.equal(step.forkDatabase, FORK_DB)
    // The rewritten packet names the fork database explicitly and keeps the credential untouched.
    const text = step.packet.toString('latin1')
    assert.ok(text.includes(`database\u0000${FORK_DB}\u0000`))
    assert.ok(text.includes('user\u0000app\u0000'))
  }
})

test('clean twin: a `?user=` naming no live DB is refused at the wire, never forwarded', () => {
  const out = rewrite({ READ_URL: 'postgresql://db:5432?user=reporting' })
  assert.equal(out.kind, 'pg_wire_proxy')
  if (out.kind !== 'pg_wire_proxy') return
  const dbMap = Object.fromEntries(out.servers[0].dbMap)
  assert.deepEqual(pgStartupStep(startupPacket({ user: 'reporting' }), dbMap, []), {
    kind: 'refuse',
    reason: 'database "reporting" has no fork',
  })
})
