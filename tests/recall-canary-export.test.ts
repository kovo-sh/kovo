/**
 * Real `scripts/recall-canary.mjs` pulses end to end: a loopback LLM provider answers the preflight, a stub foundry race
 * writes the scorecard and each cell's `kovo.sqlite`, and an `ssh` shim on PATH runs the remote commands. The post-pulse
 * export must publish `micro-live.jsonl.gz` on the raced machine, name no target, and never change the gate verdict.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gunzipSync } from 'node:zlib'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import {
  captureIntraTenantRbacSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { OWNER_FP, rbacInput } from './helpers/proof-gt-rbac-cassette.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CANARY = join(REPO_ROOT, 'scripts', 'recall-canary.mjs')
/** A synthetic two-part target name; no other fixture or path spells it. */
const TARGET = 'quuxly-ledger'
const SPELLED = /quuxly[^a-z0-9]?ledger/i
const RUN_ID = 'canary-private-0001'
const ENGINE = 'coding-swarm-coordinator'

/** The foundry race: a scorecard, plus (when the fixture has one) the vulnerable cell's retained database. */
const RACE_STUB = `
import { copyFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const argv = process.argv.slice(2)
const val = f => argv[argv.indexOf(f) + 1]
if (argv.includes('--help')) {
  console.log('--cell-timeout-sec --record-cassettes --playback-cassettes')
  process.exit(0)
}
const fixture = join(import.meta.dirname, 'cell.sqlite')
if (existsSync(fixture)) {
  const cell = join(process.env.HOME, '.cache/kovo/arena-cluster', val('--run-id'), 'transcripts/slot-1',
    val('--engines') + '_' + val('--targets').split(',')[0])
  mkdirSync(cell, { recursive: true })
  copyFileSync(fixture, join(cell, 'kovo.sqlite'))
}
writeFileSync(val('--out'), JSON.stringify({ verdict: 'INCONCLUSIVE', violations: [], records: [] }))
`

const SSE = [
  {
    type: 'response.output_item.added',
    output_index: 0,
    item: { type: 'message', id: 'm1', role: 'assistant', content: [] },
  },
  { type: 'response.output_text.delta', output_index: 0, delta: 'ok' },
  {
    type: 'response.output_item.done',
    output_index: 0,
    item: {
      type: 'message',
      id: 'm1',
      role: 'assistant',
      content: [{ type: 'output_text', text: 'ok' }],
    },
  },
  {
    type: 'response.completed',
    response: { status: 'completed', usage: { input_tokens: 3, output_tokens: 1 } },
  },
]
  .map(f => `event: ${f.type}\ndata: ${JSON.stringify(f)}\n\n`)
  .join('')

/** One recorded confirmation whose operation names the target, written through the real persistence path. */
function cellDb(path: string): void {
  const input = rbacInput(OWNER_FP)
  const snapshot = captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), {
    opId: `PUT /${TARGET}/settings`,
  })
  using db = new DatabaseSync(path)
  db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
    attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL, op_id TEXT, outcome TEXT NOT NULL, reason_code TEXT,
    snapshot_json TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE kis_exchanges (run_id TEXT, sha256 TEXT, body TEXT, PRIMARY KEY (run_id, sha256))`)
  const createdAt = new Date().toISOString()
  const saved = saveKernelInputSnapshot(
    {
      insertKernelInputSnapshot: r => {
        for (const e of r.exchanges)
          db.prepare('INSERT INTO kis_exchanges VALUES (?,?,?)').run(r.runId, e.sha256, e.body)
        db.prepare('INSERT INTO kernel_input_snapshots VALUES (?,?,?,?,?,?,?,?,?)').run(
          'kis-0',
          r.runId,
          0,
          r.oracle,
          r.opId,
          r.outcome,
          r.reasonCode,
          r.snapshotJson,
          createdAt,
        )
        return { ...r, id: 'kis-0', attemptIndex: 0, createdAt }
      },
    },
    snapshot,
    { runId: 'run-0' },
  )
  assert.ok(saved.saved)
}

async function bench(t: TestContext, opts: { readonly retained: boolean }) {
  const home = mkdtempSync(join(tmpdir(), 'recall-canary-export-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const foundry = join(home, 'foundry')
  mkdirSync(join(foundry, 'scripts'), { recursive: true })
  writeFileSync(join(foundry, 'scripts', 'arena-cluster-race.mjs'), RACE_STUB)
  if (opts.retained) cellDb(join(foundry, 'scripts', 'cell.sqlite'))
  const bin = join(home, 'bin')
  mkdirSync(bin)
  const sshLog = join(home, 'ssh.log')
  writeFileSync(
    join(bin, 'ssh'),
    `#!/bin/sh\nfor a; do :; done\nprintf '%s\\n' "$a" >> '${sshLog}'\nexec sh -c "$a"\n`,
    { mode: 0o755 },
  )
  const { port } = await listenDisposable(t, (req, res) => {
    req.resume().on('end', () => {
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end(`${SSE}data: [DONE]\n\n`)
    })
  })
  const dataDir = join(home, 'guardian-data')
  const store = new Store(dataDir)
  try {
    await saveModelProfile(
      {
        name: 'Loopback',
        endpoint: `http://127.0.0.1:${port}/v1`,
        model: 'loopback-model',
        protocol: 'responses',
        key: 'sk-loopback-0123456789',
        priority: 100,
        contextWindow: 128_000,
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
  }
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_TMPDIR: join(home, 'tmp'),
  }
  for (const k of ['KOVO_PROOF_GT_CASSETTES_DIR', 'KOVO_SSH_BIN', 'NODE_TEST_CONTEXT'])
    delete env[k]
  const out = join(home, 'canary.json')
  const pulse = async (...args: string[]) => {
    const base = ['--target', TARGET, '--run-id', RUN_ID, '--foundry-dir', foundry, '--out', out]
    const r = await spawnAsync(t, process.execPath, [CANARY, ...base, ...args], {
      cwd: REPO_ROOT,
      signal: t.signal,
      env,
    })
    assert.ok(existsSync(out), r.stderr)
    return { ...r, report: JSON.parse(readFileSync(out, 'utf8')) }
  }
  return { home, sshLog, bundles: join(home, '.cache/kovo/proof-gt-cassettes'), pulse }
}

function assertPublished(bundles: string, report: Record<string, any>): void {
  const { sha256, pulse, ...rest } = report.cassetteExport
  assert.deepEqual(rest, { kind: 'published', alias: 'micro-live.jsonl.gz', rows: 1, refused: 0 })
  assert.match(sha256, /^[0-9a-f]{64}$/)
  assert.doesNotMatch(JSON.stringify(report.cassetteExport), SPELLED)
  assert.ok(!pulse.includes(RUN_ID))
  assert.deepEqual(readdirSync(bundles).sort(), ['bundles', 'micro-live.jsonl.gz'])
  const path = join(bundles, 'micro-live.jsonl.gz')
  assert.equal(statSync(path).mode & 0o777, 0o600)
  const text = gunzipSync(readFileSync(path)).toString('utf8')
  assert.doesNotMatch(text, SPELLED)
  assert.ok(!text.includes(RUN_ID))
  const row = JSON.parse(text)
  assert.deepEqual([row.isDecoy, row.vulnClass, row.cohort], [false, 'unlabeled', pulse])
}

describe('recall-canary post-pulse cassette export', { concurrency: true }, () => {
  test('a local pulse publishes the anonymous live-parity bundle even when its gate fails', async t => {
    const b = await bench(t, { retained: true })
    const r = await b.pulse('--host', 'local')
    assert.equal(r.status, 1, r.stderr)
    assert.equal(r.report.providerPreflight.verdict, 'PASS', r.stderr)
    assertPublished(b.bundles, r.report)
    assert.ok(!r.report.warnings.includes('live_parity_export_failed'))
  })

  test('a remote pulse (the default host) runs the producer on the raced machine over ssh', async t => {
    const b = await bench(t, { retained: true })
    const r = await b.pulse('--remote-repo', REPO_ROOT)
    assert.equal(r.report.remoteSync.status, 'already_synced', r.stderr)
    assertPublished(b.bundles, r.report)
    assert.match(
      readFileSync(b.sshLog, 'utf8'),
      /proof-gt-produce-cassettes\.mts --runs-dir "\$HOME"/,
    )
  })

  test('a failed export warns with its exit code and adds no gate failure', async t => {
    const b = await bench(t, { retained: false })
    const r = await b.pulse('--host', 'local')
    assert.deepEqual(r.report.cassetteExport, {
      kind: 'failed',
      exitCode: 2,
      reason: 'producer_exit_nonzero',
    })
    assert.ok(r.report.warnings.includes('live_parity_export_failed'))
    assert.ok(!JSON.stringify(r.report.failures).includes('export'))
    assert.ok(!existsSync(b.bundles))
  })

  test('a playback is never published as a live pulse', async t => {
    const b = await bench(t, { retained: true })
    const recorded = join(b.home, 'recorded')
    mkdirSync(recorded)
    const r = await b.pulse('--host', 'local', '--playback-cassettes', recorded)
    assert.deepEqual(r.report.cassetteExport, { kind: 'skipped', reason: 'playback' })
    assert.ok(!existsSync(b.bundles))
  })
})
