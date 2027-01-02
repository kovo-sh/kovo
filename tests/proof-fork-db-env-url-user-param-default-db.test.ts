/**
 * Proof: a postgres URL with neither a path nor `?dbname=` selects libpq's default database, the user name, which may
 * arrive as the `?user=` query parameter. The fork never parses such a URL: the env rides verbatim and the fork runs on
 * its own bridge against a whole-server clone of the live server, which holds every live database under its live name
 * (`rebindForkSql`: the same identity and database, on the clone). Whatever database the session defaults to, it
 * is the clone's own copy; the live server is not on the fork's network at all. Hermetic, no Docker.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildAttachForkRunArgs } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import type { AttachForkTemplate } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { rebindForkSql } from '../src/server/runtime/lab/lab-fork-db-rebind.ts'
import type { LiveContainerId } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'

/** The live DB and its owner role share one name (the stock postgres image default). */
const LIVE = {
  engine: 'postgres',
  container: 'kovo-lab-db-0011aabbcc',
  user: 'app',
  database: 'app',
  auth: { kind: 'container_local' },
} as const
const CLONE = 'kovo-lab-forkpg-0011aabbccdd'
const SERVER = 'b'.repeat(64) as LiveContainerId

const envOf = (env: Record<string, string>): string[] => {
  const unlimited = { kind: 'unlimited' } as const
  const template: AttachForkTemplate = {
    ...{ image: 'app-a:1', primaryContainer: { name: 'app-a-web-1', id: 'a'.repeat(64) }, env },
    ...{ entrypoint: { kind: 'none' }, cmd: [], workdir: '', mounts: [], tmpfs: [] },
    ...{ user: { kind: 'non_root', user: '1000:1000' }, internalPort: 3000 },
    quotas: { memoryBytes: unlimited, cpus: unlimited, pids: unlimited },
    originBase: { scheme: 'http', host: '127.0.0.1', bind: '127.0.0.1' },
  }
  const argv = buildAttachForkRunArgs({
    ...{ runId: 'run-a', containerName: 'kovo-lab-fork-a', template, forkNetwork: 'forknet' },
    ...{ forkUser: '1000:1000', rootfs: { kind: 'own_image' }, owner: {}, env: {} },
    ...{ ownMounts: [], addedMounts: [], droppedMounts: [], engineCpus: { kind: 'unreported' } },
  })
  return argv.filter((_, at) => argv[at - 1] === '--env')
}

test('a postgres URL whose default DB comes from `?user=` rides verbatim; the fork reaches its clone of that DB', () => {
  for (const value of [
    'postgresql://db:5432?user=app',
    'postgres://db?user=app&password=pw',
    'jdbc:postgresql://db:5432?user=app',
    'postgresql://other@db:5432?user=app',
    'postgresql://%E0%A4%A@db:5432?user=app',
  ])
    assert.deepEqual(envOf({ READ_URL: value }), [`READ_URL=${value}`], 'never parsed or rewritten')
  // The fork's connection: the live identity and database name, on the clone (never the live container).
  const observers = [{ kind: 'server', live: LIVE, serverId: SERVER }] as const
  assert.deepEqual(rebindForkSql(observers, new Map([[SERVER, CLONE]])), {
    ...{ kind: 'sql', connections: [{ ...LIVE, container: CLONE }], gaps: [] },
  })
  assert.throws(
    () => rebindForkSql(observers, new Map()),
    /no clone runs of kovo-lab-db-0011aabbcc/,
    'a live server without a clone is never handed out',
  )
})
