/**
 * A first-party feature directory named `credentials/` holds templates, queries and schemas next to its modules. The
 * patch workflow must read them, accept them as targets and copy them into the staged work dir; credential data in
 * the same directory stays withheld on every one of those paths.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { workspacePathCustodyOf } from '../src/server/core/fs/secret-workspace-path.ts'
import { err, ok } from '../src/server/core/fx/result.ts'
import { isPatchWithheldPath } from '../src/server/remediation/patch-path-custody.ts'
import {
  copyRepoTreeWithoutSymlinks,
  safeReadRepoFile,
} from '../src/server/remediation/patch-workflow-git.ts'
import { hostParsedRepoRelPath } from '../src/server/remediation/patch-workflow-types.ts'

const DIR = 'src/credentials'
const FIRST_PARTY = [
  'list.component.html',
  'find.sql',
  'schema.graphql',
  'query.gql',
  'list.css',
  'list.scss',
  'README.md',
  'service.ts',
  'show.erb',
]
const CREDENTIAL_DATA = [
  'prod.json',
  'prod.yaml',
  'prod.txt',
  'prod',
  'server.pem',
  'credentials.json',
  '.env',
  'dump.sql.bak',
  'constructor.constructor',
]

function withRepo(run: (repo: string, work: string) => void): void {
  const root = mkdtempSync(join(tmpdir(), 'patch-credentials-dir-'))
  const repo = join(root, 'repo')
  const work = join(root, 'work')
  try {
    mkdirSync(join(repo, DIR), { recursive: true })
    for (const name of [...FIRST_PARTY, ...CREDENTIAL_DATA])
      writeFileSync(join(repo, DIR, name), name)
    copyRepoTreeWithoutSymlinks(repo, work, { excludeSensitive: true })
    run(repo, work)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('first-party files under credentials/ are patchable, readable and staged', () => {
  withRepo((repo, work) => {
    for (const name of FIRST_PARTY) {
      const rel = `${DIR}/${name}`
      assert.equal(isPatchWithheldPath(rel), false, rel)
      assert.deepEqual(safeReadRepoFile(repo, hostParsedRepoRelPath(rel)), ok(name), rel)
      assert.equal(existsSync(join(work, rel)), true, `${rel} must be staged`)
    }
  })
})

test('clean twin: credential data under credentials/ is refused, unreadable and never staged', () => {
  withRepo((repo, work) => {
    for (const name of CREDENTIAL_DATA) {
      const rel = `${DIR}/${name}`
      assert.equal(isPatchWithheldPath(rel), true, rel)
      assert.deepEqual(safeReadRepoFile(repo, hostParsedRepoRelPath(rel)), err('absent'), rel)
      assert.equal(existsSync(join(work, rel)), false, `${rel} must not be staged`)
    }
  })
})

test('a credential-store dot directory still withholds the admitted formats', () => {
  for (const rel of ['.aws/credentials/notes.md', 'src/credentials/.ssh/find.sql'])
    assert.equal(isPatchWithheldPath(rel), true, rel)
})

test('discovery custody stays stricter: it still withholds non-program text under credentials/', () => {
  for (const name of ['list.component.html', 'find.sql', 'schema.graphql', 'README.md'])
    assert.deepEqual(workspacePathCustodyOf(`${DIR}/${name}`), {
      kind: 'withheld',
      cause: 'secret_data_in_credentials_dir',
    })
})
