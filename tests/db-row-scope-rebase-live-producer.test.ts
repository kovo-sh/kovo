/**
 * COUNCIL-DB-CATALOG M6b: the live producer of the signed `fkEdges` the kernel's scope rebase walks (Rung 1, `$0`). A
 * real SQLite file through the production `bindLabDbSnapshotPort` -> `signRoundDbRead` (a `node:sqlite` engine stands in
 * for `docker exec <db> sqlite3`), then the sealed live edges through the untouched kernel, paired with a clean twin.
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { verifyHostDbRowSnapshotFact, type DbFkEdge } from '../src/server/host-db-snapshot-log.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { signRoundDbRead } from '../src/server/verify/coding-prove/prove-db-bracket-scope.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  ACTOR,
  CANARY,
  KEY,
  PEER,
  PEER_PK,
  PK,
  PROJECT_PK,
  assertConfirmed,
  deniedReplay,
  ex,
  owned,
  readProbe,
  reasonOf,
  row,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'
import { runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const COUNTER = 'coding_prove.db_snapshot.fk_edges_sealed'
const dir = mkdtempSync(join(tmpdir(), 'kovo-fk-edges-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const file = join(dir, 'lab.sqlite')
const db = new DatabaseSync(file)
db.exec(`
  CREATE TABLE workspaces (id TEXT PRIMARY KEY, name TEXT);
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL,
    workspace_id TEXT REFERENCES workspaces(id));
  CREATE TABLE projects (id TEXT PRIMARY KEY, workspace_id TEXT REFERENCES workspaces(id),
    code TEXT UNIQUE, UNIQUE (workspace_id, id));
  CREATE TABLE records (id TEXT PRIMARY KEY, project_id TEXT REFERENCES projects(id), title TEXT,
    FOREIGN KEY (project_id) REFERENCES projects(id));
  CREATE TABLE folders (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES folders(id));
  CREATE TABLE memberships (project_id TEXT, user_id INTEGER, PRIMARY KEY (project_id, user_id));
  CREATE TABLE mixed (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id),
    project_code TEXT REFERENCES projects(code), member_project TEXT, member_user INTEGER,
    pair_workspace TEXT, pair_project TEXT,
    FOREIGN KEY (member_project, member_user) REFERENCES memberships(project_id, user_id),
    FOREIGN KEY (pair_workspace, pair_project) REFERENCES projects(workspace_id, id));
  CREATE TABLE code_only (id INTEGER PRIMARY KEY, project_code TEXT REFERENCES projects(code));
  CREATE TABLE widgets (id INTEGER PRIMARY KEY, label TEXT);
  INSERT INTO workspaces (id, name) VALUES ('ws-1', 'one');
  INSERT INTO users (id, username, workspace_id) VALUES (101, 'alice', 'ws-1');
  INSERT INTO projects (id, workspace_id, code) VALUES ('p-1', 'ws-1', 'alpha');
  INSERT INTO records (id, project_id, title) VALUES ('r-1', 'p-1', 'plan');
  INSERT INTO folders (id, parent_id) VALUES (1, NULL);
  INSERT INTO mixed (id, user_id) VALUES (1, 101);
  INSERT INTO code_only (id, project_code) VALUES (1, 'alpha');
  INSERT INTO widgets (id, label) VALUES (1, 'w');
`)
db.close()

const port = bindLabDbSnapshotPort({
  connections: async () => ({
    conns: [{ engine: 'sqlite', container: 'lab-db', file }],
    gaps: [],
  }),
  exec: {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      return runFakeSqlite3Cli(argv, dir, (lab, sql) => {
        const r = lab.prepare(sql).get() as Record<string, unknown> | undefined
        return r === undefined ? '' : String(Object.values(r)[0] ?? '')
      })
    },
  },
})

/** One live round read of `table`'s row `pk`, signed for the read bracket's first slot. */
async function sealedRead(table: string, pk: string) {
  const counters: string[] = []
  const core = {
    evidence: { kind: 'recorded', factLog: new HostFactLog({}), recordedIds: new Set() },
    onCounter: (name: string) => void counters.push(name),
  } as unknown as ProveHostCore
  const state = {
    hostClock: { tick: 0, clockAt: [], nsAt: [] },
    dbRowSnapshots: { epochId: 'epoch-1', signingKey: KEY },
  } as unknown as RoundState
  const personas = [{ handle: 'alice', tenant: 'tenant_a', identities: ['alice'] }]
  const read = await signRoundDbRead(
    core,
    state,
    { kind: 'phase', phase: 'sPre' },
    'round_tick',
    () => {
      if (port.kind !== 'bound') throw new Error(port.reason)
      const signal = new AbortController().signal
      return port.capture([{ table, pk, owner: null }], { personas }, signal)
    },
  )
  assert.ok(read)
  const { fact } = read
  assert.equal(fact.capture.kind, 'complete', JSON.stringify(fact.capture))
  if (fact.capture.kind !== 'complete') throw new Error('unreachable')
  assert.equal(verifyHostDbRowSnapshotFact(fact, KEY), true)
  return { fact, capture: fact.capture, sealed: counters.filter(c => c === COUNTER).length }
}

const RECORD_EDGES: readonly DbFkEdge[] = [
  { table: 'projects', column: 'workspace_id', refTable: 'workspaces' },
  { table: 'records', column: 'project_id', refTable: 'projects' },
]

describe('live fkEdges: the declared FKs a captured table reaches upward, host-signed', () => {
  it('seals every ancestor edge once (a twice-declared FK is one edge) and counts it', async () => {
    const { fact, capture, sealed } = await sealedRead('records', 'r-1')
    assert.deepEqual(capture.fkEdges, RECORD_EDGES)
    assert.ok(sealed > 0)
    const { fkEdges: _, ...stripped } = capture
    assert.equal(verifyHostDbRowSnapshotFact({ ...fact, capture: stripped }, KEY), false)
  })

  it('a self-referencing table seals its one edge', async () => {
    const { capture } = await sealedRead('folders', '1')
    assert.deepEqual(capture.fkEdges, [
      { table: 'folders', column: 'parent_id', refTable: 'folders' },
    ])
  })

  it('a composite FK and an FK to a non-primary key never become edges', async () => {
    const { capture } = await sealedRead('mixed', '1')
    assert.deepEqual(capture.fkEdges, [
      { table: 'mixed', column: 'user_id', refTable: 'users' },
      { table: 'users', column: 'workspace_id', refTable: 'workspaces' },
    ])
  })

  it('a capture with no such FK carries no fkEdges member and counts nothing', async () => {
    for (const table of ['widgets', 'code_only']) {
      const { capture, sealed } = await sealedRead(table, '1')
      assert.ok(!('fkEdges' in capture), table)
      assert.equal(sealed, 0, table)
    }
  })
})

describe('the kernel scope rebase over live-produced edges', () => {
  const WS_A = '1e4b7d0a-3c6f-4a9e-8b2d-5f8a1c4e7b0d'
  const WS_C = '6a9d2f5c-8e1b-4d7a-b3c6-0f2e5a8d1c4b'
  const PEER_PROJECT = '2d5f8b1e-4a7c-4e0d-9b3f-6c9e2a5d8f1b'
  const workspaces = [
    row('workspaces', WS_A, owned(ACTOR), { name: ['text', 'actor workspace'] }),
    row('workspaces', WS_C, owned(PEER), { name: ['text', 'peer workspace'] }),
  ]
  const at = (ws: string, project: string, pk: string): string =>
    `/api/ws/${ws}/projects/${project}/records/${pk}`

  /** The tenant-prefixed read whose peer control, in its own workspace, answers `control`. */
  const scenario = (
    fkEdges: readonly DbFkEdge[],
    control: { readonly status: number; readonly response?: unknown },
  ): BracketScenario => ({
    probe: readProbe(PK, CANARY, at(WS_A, PROJECT_PK, PK)),
    peerCells: {
      project_id: ['uuid', PEER_PROJECT],
      title: ['text', 'peer notes'],
      secret: ['text', 'peer-value'],
      exported: ['boolean', 'false'],
      updated_at: ['temporal', '2026-01-01T00:00:00Z'],
    },
    fkEdges,
    extraTables: ['workspaces'],
    extra: { sPre: workspaces, sPost: workspaces },
    timeline: (q: Raw) => [
      snap('sPre'),
      ex('anon', deniedReplay(null, q, 401)),
      ex('outsider', wire(PEER, 'GET', at(WS_C, PROJECT_PK, PK), control.status, control.response)),
      ex('probe', q),
      snap('sPost'),
    ],
    peerOwn: () =>
      wire(PEER, 'GET', at(WS_C, PEER_PROJECT, PEER_PK), 200, { id: PEER_PK, title: 'peer notes' }),
  })

  it('confirms the refused peer; the clean twin serving every workspace the row never does', async () => {
    const { fkEdges } = (await sealedRead('records', 'r-1')).capture
    assert.ok(fkEdges)
    assertConfirmed(scenario(fkEdges, { status: 403 }))
    const served = { status: 200, response: { id: PK, title: 'quarterly plan', secret: CANARY } }
    assert.equal(reasonOf(settle(scenario(fkEdges, served))), 'db_row_diff_read_universal')
  })
})
