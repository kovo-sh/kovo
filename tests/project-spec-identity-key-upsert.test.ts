/**
 * `ProjectsRepositoryCore.upsertProjectSpecRaw` contract:
 *  - the spec name is an identity key (`<owner>/<repo>:<path>` for repo-derived specs): it is stored
 *    verbatim and never passed through `redact()`, so distinct repos/paths never collide on one row and
 *    the prefix purge (`purgeProjectSpecsByPrefix`) always matches what resync/unlink computes;
 *  - stored content is still redacted (clean twin);
 *  - the lookup + insert/update is one atomic write, so a concurrent writer on another connection can
 *    neither slip a duplicate row in between nor be lost.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'

import { Store } from '../src/server/store.ts'

function withStore(fn: (store: Store, dir: string, projectId: string) => void) {
  return () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-project-spec-identity-'))
    const store = new Store(dir)
    try {
      const { id: projectId } = store.projectsRepo.createProject({
        requestId: randomUUID(),
        name: 'Spec identity',
        seeds: ['https://acme.example'],
        environment: 'public',
      })
      fn(store, dir, projectId)
    } finally {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

const OPENAPI = 'openapi: 3.1.0\npaths: {}\n'

describe('project spec identity key and atomic upsert', () => {
  test(
    'repo-derived spec names whose repo segment ends in a credential keyword stay distinct rows',
    withStore((store, _dir, projectId) => {
      const names = [
        'acme/deploy-token:openapi.yaml',
        'acme/deploy-token:schema.graphql',
        'acme/api-secret:openapi.yaml',
        'acme/db_password:routes.json',
      ]
      for (const name of names) {
        store.upsertProjectSpecRaw(projectId, { name, kind: 'openapi', content: OPENAPI })
      }
      const stored = store.projectsRepo.listProjectSpecs(projectId).map(spec => spec.name)
      assert.deepEqual([...stored].sort(), [...names].sort())

      // Re-upsert hits the same row (identity is the verbatim name).
      const again = store.upsertProjectSpecRaw(projectId, {
        name: 'acme/deploy-token:openapi.yaml',
        kind: 'openapi',
        content: 'openapi: 3.1.0\npaths:\n  /v2: {}\n',
      })
      assert.equal(store.projectsRepo.listProjectSpecs(projectId).length, names.length)
      assert.match(store.projectsRepo.getProjectSpec(projectId, again.id).content, /\/v2/)

      // The resync/unlink prefix purge matches the verbatim names, keeping unrelated repos.
      const removed = store.projectsRepo.purgeProjectSpecsByPrefix(projectId, 'acme/deploy-token:')
      assert.equal(removed, 2)
      assert.deepEqual(
        store.projectsRepo
          .listProjectSpecs(projectId)
          .map(spec => spec.name)
          .sort(),
        ['acme/api-secret:openapi.yaml', 'acme/db_password:routes.json'],
      )
    }),
  )

  test(
    'clean twin: stored spec content is still redacted',
    withStore((store, _dir, projectId) => {
      const secret = 'sk_live_' + 'A1b2C3d4E5f6G7h8I9j0K1l2'
      const spec = store.upsertProjectSpecRaw(projectId, {
        name: 'acme/demo-app:notes.md',
        kind: 'notes',
        content: `api_key: ${secret}\n`,
      })
      const stored = store.projectsRepo.getProjectSpec(projectId, spec.id)
      assert.equal(stored.name, 'acme/demo-app:notes.md')
      assert.ok(!stored.content.includes(secret), 'secret must not be stored in spec content')
    }),
  )

  test(
    'a writer on another connection cannot interleave a duplicate between lookup and insert',
    withStore((store, dir, projectId) => {
      const name = 'acme/demo-app:openapi.yaml'
      const other = new DatabaseSync(join(dir, 'kovo.sqlite'))
      other.exec('PRAGMA busy_timeout = 0;')
      const interleaved: string[] = []
      const originalInsert = store.db.insert.bind(store.db)
      let armed = true
      store.db.insert = ((table: Parameters<typeof originalInsert>[0]) => {
        if (armed) {
          armed = false
          try {
            other
              .prepare(
                `INSERT INTO project_specs (id, project_id, name, kind, origin, content, created_at)
                 VALUES (?, ?, ?, 'openapi', NULL, ?, ?)`,
              )
              .run(randomUUID(), projectId, name, OPENAPI, Date.now())
            interleaved.push('committed')
          } catch (error) {
            interleaved.push(error instanceof Error ? error.message : String(error))
          }
        }
        return originalInsert(table)
      }) as typeof store.db.insert
      try {
        store.upsertProjectSpecRaw(projectId, { name, kind: 'openapi', content: OPENAPI })
      } finally {
        store.db.insert = originalInsert
        other.close()
      }
      assert.equal(interleaved.length, 1)
      assert.match(
        interleaved[0]!,
        /locked|busy/i,
        'interleaved write must be blocked by the upsert',
      )
      const rows = store.projectsRepo.listProjectSpecs(projectId).filter(spec => spec.name === name)
      assert.equal(rows.length, 1)
    }),
  )
})
