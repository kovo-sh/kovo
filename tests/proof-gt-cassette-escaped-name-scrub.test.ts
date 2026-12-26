/**
 * `scripts/proof-gt-produce-cassettes.mts` scrubs a target name it can only read after an escape. The name is known to
 * the leak guard alone (never the manifest's app nor the database path), so discovery must read every recorded string
 * as the leak check does. Clean twin: a name inside a base64 run cannot be scrubbed in place and still refuses the row.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gunzipSync } from 'node:zlib'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  captureIntraTenantRbacSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { OWNER_FP, rbacInput } from './helpers/proof-gt-rbac-cassette.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const PRODUCE = join(REPO_ROOT, 'scripts', 'proof-gt-produce-cassettes.mts')
/** The synthetic name the database path spells, and the one only the recorded wire spells. */
const APP = 'quuxly-ledger'
const NAME = 'zorbix-vault'

function capsule(responseBody: string): KernelInputSnapshotV1 {
  const input = rbacInput(OWNER_FP)
  const s = captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), {
    opId: 'PUT /settings',
  })
  const noise: KisFact = {
    exchangeId: 'noise',
    seq: 0,
    origin: 'http://app.example.test',
    method: 'GET',
    path: '/',
    status: 200,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'text/plain' },
    responseBody,
    actorPersona: null,
    actorTenant: null,
  }
  return { ...s, facts: [...s.facts, noise] } as KernelInputSnapshotV1
}

/** Run the real CLI over one retained row whose recorded body is `body`. */
async function produce(t: TestContext, body: string) {
  const dir = mkdtempSync(join(tmpdir(), 'proof-gt-escaped-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const runs = join(dir, 'pulse')
  const sqlite = join(runs, APP, 'kovo.sqlite')
  mkdirSync(dirname(sqlite), { recursive: true })
  {
    using db = new DatabaseSync(sqlite)
    db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
      attempt_index INTEGER NOT NULL, outcome TEXT NOT NULL, snapshot_json TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE kis_exchanges (run_id TEXT, sha256 TEXT, body TEXT, PRIMARY KEY (run_id, sha256))`)
    const exchange = db.prepare('INSERT OR IGNORE INTO kis_exchanges VALUES (?,?,?)')
    const insert = db.prepare('INSERT INTO kernel_input_snapshots VALUES (?,?,?,?,?,?)')
    const saved = saveKernelInputSnapshot(
      {
        insertKernelInputSnapshot: r => {
          const row = { ...r, id: 'kis-0', attemptIndex: 0, createdAt: new Date().toISOString() }
          for (const e of r.exchanges) exchange.run(r.runId, e.sha256, e.body)
          insert.run(row.id, r.runId, 0, r.outcome, r.snapshotJson, row.createdAt)
          return row
        },
      },
      capsule(body),
      { runId: 'run-0' },
    )
    assert.ok(saved.saved)
  }
  const targets = join(dir, 'targets.txt')
  writeFileSync(targets, `${APP}\n${NAME}\n`)
  const out = join(dir, 'out')
  const args = ['--runs-dir', runs, '--out-dir', out, '--key-file', join(dir, 'anon.key')]
  const r = await spawnAsync(
    t,
    process.execPath,
    [PRODUCE, ...args, '--private-targets', targets],
    { cwd: REPO_ROOT, signal: t.signal },
  )
  return { r, bundle: join(out, 'micro-live.jsonl.gz') }
}

describe('a target name spelled only after an escape', { concurrency: true }, () => {
  const arms: readonly (readonly [string, string])[] = [
    ['a line break', `welcome to\n${NAME} home`],
    ['a percent escape', `next=%2F${NAME}%2Fhome`],
    ['a \\u escape inside a JSON body', `{"next":"\\u002f${NAME}"}`],
    ['a \\n escape inside a JSON body', `{"text":"welcome to\\n${NAME}"}`],
  ]
  for (const [what, body] of arms)
    test(`${what}: the row is published with the name pseudonymized`, async t => {
      const { r, bundle } = await produce(t, body)
      assert.equal(r.status, 0, r.stderr)
      assert.match(r.stdout, / findings=1 decoys=0 parity=1\/1 refused=0$/m)
      const text = gunzipSync(readFileSync(bundle)).toString('utf8')
      assert.doesNotMatch(text, /zorbix|vault/i)
      const facts: { exchangeId: string; responseBody: string }[] = JSON.parse(text).snapshot.facts
      const noise = facts.find(f => f.exchangeId === 'noise')
      assert.equal(noise?.responseBody.length, body.length, 'a same-length pseudonym')
    })

  test('clean twin: a base64-encoded name still refuses the row', async t => {
    const { r, bundle } = await produce(t, Buffer.from(`to /${NAME}/home`).toString('base64'))
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stderr, /refused_target_name=1/)
    assert.ok(!existsSync(bundle))
  })
})
