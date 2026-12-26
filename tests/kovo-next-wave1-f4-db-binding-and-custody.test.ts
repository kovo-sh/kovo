/**
 * WAVE1 F4 (Rung 1, hermetic, `$0`, < 5s; real SQLite via node:sqlite behind the SANDBOX-RULE admission, zero LLM):
 *   - per-database locate isolation: a verified app database's `row_absent` answer is kept beside one skipped auxiliary
 *     database; zero verified databases still refuse `database_unverified`, naming the skipped candidates;
 *   - no erased exception: a discovery or read failure refuses `database_unverified` with the failure in `detail`;
 *   - the explore `persona_reserved_for_prove` refusal names the persona prove-only (never `shared_any`, custody
 *     declared or absent) and lists the explore-sendable personas to switch to.
 * Synthetic names only (`users`, `items`, `member_a`, `admin`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'

import type { PersonaCustodyPolicy } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import type { CanaryLocation } from '../src/server/runtime/lab/db-row-snapshot.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const root = mkdtempSync(join(tmpdir(), 'kovo-wave1-f4-'))
after(() => rmSync(root, { recursive: true, force: true }))
let seq = 0

describe('lab DB locate: per-database isolation and named failures', () => {
  const marker = `kovo_tc_${randomBytes(17).toString('hex')}`
  const ctx = {
    personas: [
      { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
      { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
    ],
  }
  const appDb = (): string => {
    const file = join(root, `lab-${++seq}.sqlite`)
    const db = new DatabaseSync(file)
    db.exec(`PRAGMA foreign_keys = ON;
      CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
      CREATE TABLE items (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL);
      INSERT INTO users VALUES (1, 'alice'), (2, 'bob');
      INSERT INTO items VALUES (1, 2, '${marker}'), (2, 1, 'other');`)
    db.close()
    return file
  }
  const junk = (): string => {
    const file = join(root, `aux-${++seq}.sqlite`)
    writeFileSync(file, 'not a database')
    return file
  }
  const execOf = (broken: { now: boolean }): DbPlantExecutor => ({
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (broken.now) throw new Error('engine exec failed: container gone')
      return runFakeSqlite3Cli(argv, root, (db, sql) => {
        return printedRows(db, sql)
      })
    },
    readSession: HERMETIC_READS,
  })
  const conn = (file: string, container: string): DbConnection => ({
    engine: 'sqlite',
    container,
    file,
  })
  const port = (connections: () => Promise<readonly DbConnection[]>, broken = { now: false }) => {
    const p = bindLabDbSnapshotPort({
      exec: execOf(broken),
      connections: async () => ({ conns: await connections(), gaps: [] }),
    })
    assert.equal(p.kind, 'bound')
    return p
  }
  const unverifiedDetail = (locs: readonly CanaryLocation[]): string => {
    assert.equal(locs.length, 1)
    const [loc] = locs
    assert.ok(loc?.kind === 'refused' && loc.reason === 'database_unverified', JSON.stringify(locs))
    return loc.detail
  }

  test('(a) a healthy plant beside one skipped auxiliary DB keeps its row_absent (and still locates the row)', async () => {
    // The auxiliary DB never answers, so each read discovers the same lab again.
    const lab = [conn(appDb(), 'lab-app'), conn(junk(), 'lab-aux')]
    const p = port(async () => lab)
    const absent = `kovo_tc_${randomBytes(17).toString('hex')}`
    assert.deepEqual(await p.locate([{ owner: 'bob', plaintext: absent }], ctx, signal, 'one'), [
      { kind: 'refused', reason: 'row_absent' },
    ])
    assert.deepEqual(await p.locate([{ owner: 'bob', plaintext: marker }], ctx, signal, 'one'), [
      { kind: 'row', table: 'items', pk: '1', plantIndex: 0 },
    ])
  })

  test('(b) zero healthy plants (every candidate skipped) still refuses database_unverified', async () => {
    const p = port(async () => [conn(junk(), 'lab-aux'), conn(junk(), 'lab-aux-2')])
    const detail = unverifiedDetail(
      await p.locate([{ owner: 'bob', plaintext: marker }], ctx, signal, 'one'),
    )
    assert.match(detail, /^sqlite: .+; sqlite: .+/)
  })

  test('(b) zero reachable databases refuses database_unverified, never row_absent', async () => {
    const p = port(async () => [])
    const detail = unverifiedDetail(
      await p.locate([{ owner: 'bob', plaintext: marker }], ctx, signal, 'one'),
    )
    assert.equal(detail, 'lab_db_none_reachable')
  })

  test('(c) a thrown discovery error is surfaced in detail, never erased', async () => {
    const p = port(async () => {
      throw new Error('compose project unreadable')
    })
    const detail = unverifiedDetail(
      await p.locate([{ owner: 'bob', plaintext: marker }], ctx, signal, 'one'),
    )
    assert.equal(detail, 'lab_db_discovery_failed: compose project unreadable')
  })

  test('(c) a read failure after a verified discovery is surfaced in detail, failing closed', async () => {
    const broken = { now: false }
    const p = port(async () => [conn(appDb(), 'lab-app')], broken)
    // Resolve (and cache) the verified plant first, then break every later engine read.
    const cap = await p.capture(
      [{ table: 'items', pk: '1', owner: { principal: 'bob', tenant: 'tenant_b' } }],
      ctx,
      signal,
    )
    assert.equal(cap.capture.kind, 'complete', JSON.stringify(cap.capture))
    broken.now = true
    const detail = unverifiedDetail(
      await p.locate([{ owner: 'bob', plaintext: marker }], ctx, signal, 'one'),
    )
    assert.match(detail, /^lab_db_locate_failed: .*engine exec failed: container gone/)
  })
})

describe('explore persona_reserved_for_prove refusal', () => {
  const ORIGIN = 'http://127.0.0.1:1'
  const grantPersona = (
    id: string,
    custody: PersonaCustodyPolicy,
    roleLabel: string,
  ): ResolvedPersona => ({
    id,
    handle: id,
    roleLabel,
    tenantRef: 'tenant-a',
    custody,
    lifecycle: 'shared',
    originAllowlist: [ORIGIN],
    authKind: 'header',
    headerName: 'x-api-key',
    secret: `secret-${id}`,
    canaryMarkers: [],
  })
  /**
   * Two members and a lead explore; the `prove_lane` admin is left to proof rounds (an elevated `shared_any` admin is
   * explore-sendable on an unforkable target, P25-3b).
   */
  const GRANT = [
    grantPersona('member_a', 'shared_any', 'member'),
    grantPersona('member_b', 'shared_any', 'member'),
    grantPersona('lead', 'shared_any', 'manager'),
    grantPersona('admin', 'prove_lane', 'admin'),
  ]
  /** Dedicated `recon_only` seats beside a non-elevated account whose custody policy is stripped below. */
  const RECON_GRANT = [
    grantPersona('member_a', 'recon_only', 'member'),
    grantPersona('member_b', 'recon_only', 'member'),
    grantPersona('lead', 'recon_only', 'manager'),
    grantPersona('admin', 'shared_any', 'member'),
  ]
  const provePersonasOf = (grant: readonly ResolvedPersona[]): CodingProvePersonaInfo[] => {
    const personas = new Map(grant.map(p => [p.id, p]))
    const seam = {
      swarmRuntime: { personas },
      principals: projectV9Principals(personas).principals,
    } as unknown as V9Option7ExecutionSeam
    return attestedPersonas(resolvePersonas(seam).prove)
  }
  const refusalOf = async (personas: readonly CodingProvePersonaInfo[]) => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `wave1-f4-${++seq}`,
      targetOrigin: ORIGIN,
      personas,
      send: async () => ({
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: '{}',
      }),
    })
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const sendable = kovo.personas.filter(p => p.exploreSendable).map(p => p.id)
        try { await kovo.http('admin', '/api/me'); return { sendable, code: 'sent', message: '' } }
        catch (e) { return { sendable, code: e.reasonCode, message: e.message } }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out.returnValue as { sendable: string[]; code: string; message: string }
  }
  const assertClear = (r: { sendable: string[]; code: string; message: string }) => {
    assert.equal(r.code, 'persona_reserved_for_prove', r.message)
    assert.doesNotMatch(r.message, /shared_any/)
    assert.match(
      r.message,
      /"admin" is a prove-only persona \(exploreSendable: false\), reserved for proof rounds/,
    )
    assert.deepEqual([...r.sendable].sort(), ['anonymous', 'lead', 'member_a', 'member_b'])
    assert.ok(
      r.message.includes(`use a sendable explore persona: ${[...r.sendable].sort().join(', ')}`),
      r.message,
    )
  }

  test('a declared prove_lane admin reserved for proof rounds is described prove-only, sendables listed', async () => {
    assertClear(await refusalOf(provePersonasOf(GRANT)))
  })

  test('a reserved persona with no custody policy is never described as shared_any', async () => {
    const personas = provePersonasOf(RECON_GRANT).map(({ custody, ...p }) =>
      p.id === 'admin' ? p : { ...p, custody },
    )
    assert.ok(!('custody' in personas.find(p => p.id === 'admin')!))
    assertClear(await refusalOf(personas))
  })
})
