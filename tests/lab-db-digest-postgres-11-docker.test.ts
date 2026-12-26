/**
 * The whole-scope digest over the oldest PostgreSQL the driver's `any_release` catalog reads serve (11) and the first
 * with generated columns (12), live: an unchanged database attests one digest twice (the clean twin), and a new row, a
 * burned sequence value and a new policy each move it. On 12, a column turning from a default to a generated one of the
 * same expression moves it too: `pg_attribute.attgenerated` alone tells the two apart, and 11 has no such column.
 *
 * Opt-in (CI docker-smoke): runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing engine or image fails it;
 * unset, every case is a named skip and no engine is probed. Containers run hardened (non-root, no capabilities,
 * `--network none`) and are reaped by label (`helpers/container-engines.ts`).
 */
import assert from 'node:assert/strict'
import { type TestContext, test } from 'node:test'
import {
  createLabDbExecutor,
  drainReadSessions,
} from '../src/server/runtime/lab/db-plant-read-session.ts'
import { createDbPlant } from '../src/server/runtime/lab/db-plant.ts'
import { readDbScope } from '../src/server/runtime/lab/db-row-digest-stream.ts'
import { engineRun, PG, probeEngines } from './helpers/container-engines.ts'

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const docker = REQUIRE_DOCKER ? probeEngines()[0]! : null
const OPT_IN_SKIP = 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

interface Release {
  readonly image: string
  readonly seed: readonly string[]
  readonly drifts: readonly string[]
}

const SEED = [
  'CREATE TABLE notes (id serial PRIMARY KEY, body text)',
  "INSERT INTO notes (body) VALUES ('a')",
]
const DRIFTS = [
  "INSERT INTO notes (id, body) VALUES (100, 'b')",
  "SELECT nextval('notes_id_seq')",
  'CREATE POLICY own ON notes USING (id = 1)',
]
const RELEASES: readonly Release[] = [
  { image: 'postgres:11-alpine', seed: SEED, drifts: DRIFTS },
  {
    image: 'postgres:12-alpine',
    seed: [...SEED, 'CREATE TABLE totals (n int DEFAULT 1)'],
    drifts: [
      ...DRIFTS,
      'DROP TABLE totals; CREATE TABLE totals (n int GENERATED ALWAYS AS (1) STORED)',
    ],
  },
]

async function digestsMove(t: TestContext, { image, seed, drifts }: Release): Promise<void> {
  assert.ok(docker !== null, 'reached only under KOVO_REQUIRE_DOCKER_TESTS=1')
  const run = engineRun(t, docker)
  const container = await run.startDb({ ...PG, image }, 'pg')
  await run.query(container, { db: 'postgres' }, ...seed)
  const lifetime = new AbortController()
  const live = createLabDbExecutor(process.env, lifetime.signal)
  const plant = createDbPlant(
    {
      engine: 'postgres',
      container,
      user: 'postgres',
      database: 'postgres',
      auth: { kind: 'password_env', password: 'su_pw' },
    },
    live,
  )
  const digest = async (): Promise<string> => {
    const graph = await plant.introspect(t.signal)
    const read = await readDbScope([{ plantIndex: 0, plant, graph }], 'in_snapshot', t.signal)
    assert.ok(read.kind === 'attested', JSON.stringify(read))
    return read.digest
  }
  try {
    let before = await digest()
    for (const drift of drifts) {
      assert.equal(await digest(), before, 'clean twin: nothing changed')
      await run.query(container, { db: 'postgres' }, drift)
      const after = await digest()
      assert.notEqual(after, before, drift)
      before = after
    }
  } finally {
    await drainReadSessions(live, 'all')
    lifetime.abort(new Error('test over'))
  }
}

for (const release of RELEASES) {
  test(
    `${release.image}: a whole-scope digest attests, holds while nothing changes and moves on every drift`,
    { skip: REQUIRE_DOCKER ? false : OPT_IN_SKIP, timeout: 180_000 },
    t => digestsMove(t, release),
  )
}
