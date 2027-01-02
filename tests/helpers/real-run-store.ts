/**
 * The real run `Store` for a test that needs one: the production class over a fully migrated database in a throwaway
 * folder (RAM-backed when the host allows), with a project and the runs the test names already stored.
 *
 * A test reads back what the product stored (`events()`, or any `store` query) instead of recording calls on a copy.
 * An event of a run nobody seeded is refused by the database, as in production.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { rmSync } from 'node:fs'
import { join } from 'node:path'
import { asc } from 'drizzle-orm'
import { events, projects, runs, secondOrderCanaries } from '../../src/server/storage/schema.ts'
import { NO_ATTEMPTS } from '../../src/shared/unfinished-checks.ts'
import type { Store } from '../../src/server/store.ts'
import { storeScratchDir } from './store-scratch-root.ts'
import { placeRun } from './place-run.ts'
import { openPrimedStore } from './store-template.ts'

/** A stored run: its id, and any column the test cares about. */
export type SeededRun = { readonly id: string } & Partial<
  Omit<typeof runs.$inferInsert, 'id' | 'projectId' | 'workspaceId'>
>
export type SeededProject = Partial<Omit<typeof projects.$inferInsert, 'workspaceId'>>

export interface RealRunStoreSeed {
  /** The runs to store: an id alone takes the schema's own defaults. */
  readonly runs?: readonly (string | SeededRun)[]
  /** Columns of the project every seeded run belongs to. */
  readonly project?: SeededProject
  /** The code under test plants no second-order canary: the teardown fails when one is stored. */
  readonly expectNoCanary?: true
}

/** One stored event, oldest first. */
export interface StoredRunEvent {
  readonly runId: string | null
  readonly kind: string
  readonly message: string
  readonly detail: Record<string, unknown>
}

export interface RealRunStore {
  readonly store: Store
  readonly projectId: string
  /** Stores one more run of the seeded project. */
  addRun(run: string | SeededRun): void
  /** Every stored event (of one kind when named), oldest first. */
  events(kind?: string): StoredRunEvent[]
  /** From now on the database refuses every event of `kind`; returns how many it has refused. */
  refuseEvents(kind: string): () => number
}

/** `onTeardown` is the `node:test` `after` / `t.after` that closes the store and removes its folder. */
export function realRunStore(
  onTeardown: (fn: () => void) => void,
  { runs: seeded = [], project = {}, expectNoCanary }: RealRunStoreSeed = {},
): RealRunStore {
  const dir = storeScratchDir('kovo-real-run-store-')
  const store = openPrimedStore(join(dir, 'data'), { autoRecover: false })
  onTeardown(() => {
    const planted = store.db.select().from(secondOrderCanaries).all()
    store.close()
    rmSync(dir, { recursive: true, force: true })
    if (expectNoCanary) assert.deepEqual(planted, [], 'no second-order canary is planted')
  })
  const workspaceId = store.workspace.id
  const projectId = project.id ?? randomUUID()
  store.db
    .insert(projects)
    .values({
      ...{ name: 'Seeded project', seeds: [], defaultScope: [], createdAt: Date.now() },
      ...project,
      ...{ id: projectId, workspaceId },
    })
    .run()
  /** A new run waits for consent, as in the product; its own events then bring it into the state the test names. */
  const addRun = (seed: string | SeededRun): void => {
    const {
      status = 'running',
      phase = 'investigation',
      ...run
    } = typeof seed === 'string' ? { id: seed } : seed
    store.db
      .insert(runs)
      .values({
        ...{ originalGoal: 'seeded', goal: 'seeded', goalRevision: 0, scopeRevision: 0 },
        ...{ coordinatorId: randomUUID(), phase: 'consent', status: 'waiting' },
        ...{ approvedPersonaIds: [], candidates: [], approved: [], createdAt: Date.now() },
        proofAttempts: NO_ATTEMPTS,
        ...run,
        ...{ projectId, workspaceId },
      })
      .run()
    placeRun(store, run.id, { status, phase })
  }
  for (const run of seeded) addRun(run)
  return {
    store,
    projectId,
    addRun,
    events: kind =>
      store.db
        .select({
          runId: events.runId,
          kind: events.kind,
          message: events.message,
          detail: events.detail,
        })
        .from(events)
        .orderBy(asc(events.id))
        .all()
        .filter(e => kind === undefined || e.kind === kind),
    refuseEvents: kind => {
      // `RAISE(FAIL)` fails the insert and keeps what the trigger wrote before it: the count of refusals.
      store.client.exec(`
        CREATE TABLE test_refused_events (kind TEXT NOT NULL);
        CREATE TRIGGER test_refuse_events BEFORE INSERT ON events WHEN NEW.kind = '${kind}'
        BEGIN
          INSERT INTO test_refused_events VALUES (NEW.kind);
          SELECT RAISE(FAIL, 'the database refuses this event');
        END;`)
      const count = store.client.prepare('SELECT count(*) AS n FROM test_refused_events')
      return () => Number(count.get()?.n)
    },
  }
}
