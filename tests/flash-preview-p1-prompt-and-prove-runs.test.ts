/**
 * Flash preview P1 pins (`$0`, < 5s):
 *   (1) the worker prompt (Script API preamble, live opening tail) steers cross-persona reads to
 *       `kovo.diff` — the idiom `/kovo-sdk` teaches — and never to the undocumented `kovo.matrix` schema;
 *   (2) `readProveRuns` finds staged `exchanges/p<N>.json` under every real scratch parent (`<dataDir>/scratch`,
 *       `<runDir>/scratch/runs` from the arena pin, `$KOVO_CONTAINER_SCRATCH_DIR/runs`), end to end through the real
 *       digest process, so `proveTransitions` is never `missing` for a DooD run.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { SESSION_OPENING_TAIL } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import {
  proveRunScratchParents,
  proveTransitionsOf,
  readProveRuns,
} from '../scripts/lib/bench-trajectory-prove-runs.mts'

const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'flash-p1-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const RUN_ID = 'run-flash-p1'
const DIGEST = fileURLToPath(new URL('../scripts/bench-trajectory-digest.mts', import.meta.url))

describe('(1) prompt steers to the /kovo-sdk kovo.diff idiom', () => {
  it('no prompt surface names kovo.matrix; each names kovo.diff, which /kovo-sdk documents', () => {
    const surfaces = {
      preamble: CODING_SWARM_PROOF_API_PREAMBLE,
      ...SESSION_OPENING_TAIL,
    }
    for (const [name, text] of Object.entries(surfaces))
      assert.ok(!text.includes('kovo.matrix'), `${name} still steers to kovo.matrix`)
    assert.ok(CODING_SWARM_PROOF_API_PREAMBLE.includes('kovo.diff'))
    assert.ok(SESSION_OPENING_TAIL.child_verify.includes('kovo.diff'))
    const sdk = renderProveSdkDocs()
      .map(d => d.markdown)
      .join('\n')
    assert.ok(
      sdk.includes(
        'kovo.diff({ control: () => owner.fetch(url), probe: () => outsider.fetch(url) })',
      ),
    )
    assert.ok(
      CODING_SWARM_PROOF_API_PREAMBLE.includes('kovo.diff({ control: () => owner.fetch(url),'),
    )
  })
})

function writeRecord(scratchRun: string, seq: number, confirmed: boolean): void {
  const dir = join(scratchRun, 'coordinator-abc', 'w1', 'exchanges')
  mkdirSync(dir, { recursive: true })
  const record = {
    version: 1,
    id: `p${seq}`,
    oracle: 'intra_tenant_rbac',
    mode: 'role_write',
    opKey: 'PATCH /notes/{id}',
    confirmed,
    disposition: confirmed ? 'confirmed' : 'rejected',
    reasonCode: confirmed ? null : 'probe_denied',
    witnessKind: confirmed ? null : 'obligation',
  }
  writeFileSync(join(dir, `p${seq}.json`), JSON.stringify(record))
}

function stageRun(scratchRun: string): void {
  writeRecord(scratchRun, 1, false)
  writeRecord(scratchRun, 2, true)
}

function writeDb(dataDir: string): string {
  mkdirSync(dataDir, { recursive: true })
  const path = join(dataDir, 'kovo.sqlite')
  const db = new DatabaseSync(path)
  db.exec(`CREATE TABLE runs (id TEXT PRIMARY KEY, status TEXT NOT NULL, spent_usd REAL NOT NULL,
    created_at INTEGER NOT NULL)`)
  db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?)').run(RUN_ID, 'complete', 0, 1)
  db.close()
  return path
}

const id = (v: unknown): string | null => (typeof v === 'string' ? v : null)

describe('(2) readProveRuns probes every real scratch parent', () => {
  it('lists host, arena-pinned DooD and env DooD parents, deduplicated', () => {
    const dataDir = join(ROOT, 'u', 'data')
    const runDir = join(ROOT, 'u')
    assert.deepEqual(proveRunScratchParents(dataDir, runDir, {}), [
      join(dataDir, 'scratch'),
      join(runDir, 'scratch', 'runs'),
    ])
    assert.deepEqual(
      proveRunScratchParents(dataDir, runDir, {
        KOVO_CONTAINER_SCRATCH_DIR: join(runDir, 'scratch'),
      }),
      [join(dataDir, 'scratch'), join(runDir, 'scratch', 'runs')],
    )
    assert.deepEqual(
      proveRunScratchParents(dataDir, runDir, { KOVO_CONTAINER_SCRATCH_DIR: '/x' }).at(-1),
      '/x/runs',
    )
    assert.equal(
      proveRunScratchParents(dataDir, runDir, { KOVO_CONTAINER_SCRATCH_DIR: 'rel' }).length,
      2,
    )
  })

  it('reads p<N>.json under <dataDir>/scratch/<runId> and <scratchRoot>/runs/<runId>', () => {
    for (const parent of [join(ROOT, 'h', 'scratch'), join(ROOT, 'd', 'runs')]) {
      stageRun(join(parent, RUN_ID))
      const t = proveTransitionsOf(readProveRuns([join(ROOT, 'absent'), parent], RUN_ID), id)
      assert.equal(t.status, 'ok', parent)
      assert.deepEqual(t.status === 'ok' && t.transitions.map(x => [x.fixed, x.to.confirmed]), [
        [true, true],
      ])
    }
    assert.deepEqual(readProveRuns([join(ROOT, 'absent')], RUN_ID), { status: 'missing' })
    assert.deepEqual(readProveRuns([join(ROOT, 'h', 'scratch')], null), { status: 'missing' })
  })

  for (const layout of ['arena', 'env'] as const)
    it(`real digest process: ${layout} DooD scratch populates proveTransitions`, () => {
      const runDir = join(ROOT, `digest-${layout}`)
      const container =
        layout === 'arena' ? join(runDir, 'scratch') : join(ROOT, `container-${layout}`)
      stageRun(join(container, 'runs', RUN_ID))
      const db = writeDb(join(runDir, 'data'))
      const out = join(runDir, 'out')
      const env: NodeJS.ProcessEnv = { ...process.env, NODE_TEST_CONTEXT: '' }
      delete env.KOVO_CONTAINER_SCRATCH_DIR
      if (layout === 'env') env.KOVO_CONTAINER_SCRATCH_DIR = container
      const digest = spawnSync(process.execPath, [DIGEST, '--db', db, '--out-dir', out, '--json'], {
        encoding: 'utf8',
        timeout: 30_000,
        env,
      })
      assert.equal(digest.status, 0, digest.stderr)
      const t = JSON.parse(readFileSync(join(out, 'overview.json'), 'utf8')).runs[0]
        .proveTransitions
      assert.equal(t.status, 'ok')
      assert.deepEqual([t.records, t.transitions.length, t.transitions[0].fixed], [2, 1, true])
    })
})
