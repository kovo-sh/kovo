/**
 * pmr-85445aed8a38 (<5s, `$0`, Rung 1): `roundLabPersonasOf` projects every authenticated round persona with the
 * identity values the host attested for it on the run fact log's prober identity port (vault login identifier /
 * credential `sub`), not its handle alone. Over a real SQLite file that keys principals by email (never by handle),
 * the production `createDbPlant` + `resolveLiveRowOwnership` resolves every party live; an unbound port leaves the
 * handle only and the party stays unresolved (fail closed). Synthetic names only (`alice` / `bob`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createDbPlant, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { resolveLiveRowOwnership } from '../src/server/runtime/lab/lab-db-row-ownership.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { roundLabPersonasOf } from '../src/server/verify/coding-prove/prove-db-bracket-scope.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProveEvidenceBinding } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const dir = mkdtempSync(join(tmpdir(), 'pmr-85445-'))
after(() => rmSync(dir, { recursive: true, force: true }))

function seedDb(): string {
  const file = join(dir, 'lab.sqlite')
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
    INSERT INTO users (id, email) VALUES (101, 'alice@org-a.test'), (102, 'bob@org-b.test');
    INSERT INTO notes (id, owner_id, title) VALUES (1, 102, 'n1'), (2, 101, 'n2');
  `)
  db.close()
  return file
}

const exec: DbPlantExecutor = {
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    const db = new DatabaseSync(argv.at(-2)!, { readOnly: argv.includes('-readonly') })
    try {
      return printedRows(db, argv.at(-1)!)
    } finally {
      db.close()
    }
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

/** The two fields `roundLabPersonasOf` reads off the core (personas + the run's fact-log custody). */
function coreOf(evidence: ProveEvidenceBinding): ProveHostCore {
  const personaMap = new Map([
    ['alice', { id: 'alice', authenticated: true, tenant: 'tenant_a' }],
    ['bob', { id: 'bob', authenticated: true, tenant: 'tenant_b' }],
    ['anon', { id: 'anon', authenticated: false, tenant: null }],
  ])
  return { personaMap, evidence } as unknown as ProveHostCore
}

describe('roundLabPersonasOf host-attested identities', () => {
  const file = seedDb()
  const plant = () => createDbPlant({ engine: 'sqlite', container: 'lab-db', file }, exec)

  it('carries each persona’s attested identity values so an email-keyed DB resolves every party', async () => {
    const factLog = new HostFactLog({})
    bindProberIdentityPort(
      factLog,
      new Map([
        ['alice', ['alice@org-a.test']],
        ['bob', ['bob@org-b.test']],
      ]),
    )
    const personas = roundLabPersonasOf(
      coreOf({ kind: 'recorded', factLog, recordedIds: new Set() }),
    )
    assert.deepEqual(
      personas.map(p => [p.handle, [...p.identities].sort()]),
      [
        ['alice', ['alice@org-a.test']],
        ['bob', ['bob@org-b.test']],
      ],
    )
    const res = await resolveLiveRowOwnership(plant(), personas, new AbortController().signal)
    assert.deepEqual(res.unresolvedParties, [])
    assert.deepEqual(
      res.partyIdentityRows.map(r => `${r.table}:${r.pk}`),
      ['users:101', 'users:102'],
    )
  })

  it('an unbound fact log contributes no identity: the parties stay unresolved (fail closed)', async () => {
    const personas = roundLabPersonasOf(coreOf({ kind: 'unbound', reason: 'test' }))
    assert.deepEqual(
      personas.map(p => p.identities),
      [[], []],
    )
    const res = await resolveLiveRowOwnership(plant(), personas, new AbortController().signal)
    assert.deepEqual([...res.unresolvedParties].sort(), ['alice', 'bob'])
  })
})
