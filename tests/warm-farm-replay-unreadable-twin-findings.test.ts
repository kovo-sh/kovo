/**
 * warm-farm-cassette-replay.mjs `deathMapMetrics` -> `scoreDelta`: an unreadable replay findings table
 * (unknown confirmed count) must stay `null` end to end so the clean-twin veto fails closed (`twin_fp_unknown`).
 * Drives the real recall-death-map / sqlite-funnel-reader path over a real on-disk `kovo.sqlite`.
 * Clean-twin positive: a readable findings table with zero confirmed rows still scores `flat` / PASS.
 * @isolated: hermetic KOVO_STATE_DIR corpus manifest must be set before the harness module loads.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'

import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'

const root = mkdtempSync(join(resolveKovoTmpDir(), 'warm-farm-unreadable-twin-'))
after(() => rmSync(root, { recursive: true, force: true }))

// recall-death-map requires the canonical corpus manifest; pin a hermetic one (read at module load).
const stateDir = join(root, 'state')
mkdirSync(stateDir, { recursive: true })
writeFileSync(
  join(stateDir, 'oss-corpus-manifest.json'),
  JSON.stringify({ schema: 'kovo.oss-corpus-manifest/v1', heldOutPct: 20, repos: {} }),
)
process.env.KOVO_STATE_DIR = stateDir
// @ts-expect-error -- untyped ESM script
const harness = await import('../scripts/warm-farm-cassette-replay.mjs')

const MISSING_FINDINGS = `CREATE TABLE events (id INTEGER PRIMARY KEY, run_id TEXT, kind TEXT NOT NULL,
  message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);`
const READABLE_FINDINGS = `CREATE TABLE findings (id TEXT PRIMARY KEY, status TEXT NOT NULL, finding TEXT NOT NULL);
  INSERT INTO findings VALUES ('p1', 'pending', '{}');`

function writeDb(path: string, schema: string) {
  mkdirSync(dirname(path), { recursive: true })
  using db = new DatabaseSync(path)
  db.exec(schema)
}

const manifest = (confirmed: number) => ({
  schema: harness.PACK_SCHEMA,
  targets: {
    'appa-twin': {
      kind: 'clean_twin',
      baseline: { confirmed, rejectedTop: 0, rejections: [], heldOutTargets: 0, sqliteCount: 1 },
    },
  },
})

describe('warm-farm replay: unreadable clean-twin findings stay unknown', () => {
  it('keeps a twin total unknown when one database lacks a findings table', async () => {
    const dir = join(root, 'mixed-findings')
    writeDb(join(dir, 'a-unreadable', 'kovo.sqlite'), MISSING_FINDINGS)
    writeDb(join(dir, 'b-readable', 'kovo.sqlite'), READABLE_FINDINGS)
    const m = await harness.deathMapMetrics(dir)
    assert.equal(m.sqliteCount, 2)
    assert.equal(m.confirmed, null, 'unknown confirmed count must not be summed as 0')
    for (const baseline of [0, 1]) {
      const s = harness.scoreDelta(manifest(baseline), { 'appa-twin': m })
      assert.deepEqual(s.failures, ['appa-twin:twin_fp_unknown'], `baseline ${baseline}`)
      assert.equal(s.exitCode, harness.EXIT.REGRESSION)
    }
  })

  it('fails a vuln target closed when its replay findings count is unknown', async () => {
    const dir = join(root, 'vuln-unreadable')
    writeDb(join(dir, 'only', 'kovo.sqlite'), MISSING_FINDINGS)
    const m = await harness.deathMapMetrics(dir)
    assert.equal(m.confirmed, null)
    const vulnManifest = {
      schema: harness.PACK_SCHEMA,
      targets: {
        appa: {
          kind: 'vuln',
          baseline: {
            confirmed: 3,
            rejectedTop: 0,
            rejections: [],
            heldOutTargets: 0,
            sqliteCount: 1,
          },
        },
      },
    }
    const s = harness.scoreDelta(vulnManifest, { appa: m })
    assert.deepEqual(s.failures, ['appa:confirmed_unknown'], 'unknown count must not score flat')
    assert.equal(s.exitCode, harness.EXIT.REGRESSION)
    // Clean-twin positive: a readable vuln count at the baseline still scores flat / PASS.
    const ok = harness.scoreDelta(vulnManifest, { appa: { ...m, confirmed: 3 } })
    assert.equal(ok.targets[0].status, 'flat')
    assert.equal(ok.exitCode, harness.EXIT.PASS)
  })

  it('passes when every database has a readable zero count', async () => {
    const dir = join(root, 'readable-findings')
    writeDb(join(dir, 'first', 'kovo.sqlite'), READABLE_FINDINGS)
    writeDb(join(dir, 'second', 'kovo.sqlite'), READABLE_FINDINGS)
    const m = await harness.deathMapMetrics(dir)
    assert.equal(m.sqliteCount, 2)
    assert.equal(m.confirmed, 0)
    for (const [baseline, status] of [
      [0, 'flat'],
      [1, 'fp_cleared'],
    ] as const) {
      const s = harness.scoreDelta(manifest(baseline), { 'appa-twin': m })
      assert.equal(s.targets[0].status, status)
      assert.equal(s.exitCode, harness.EXIT.PASS)
    }
  })

  it('preserves unknown counts through the promote and replay CLI', () => {
    const runs = join(root, 'recorded')
    const target = join(runs, 'appa-twin')
    const sqlite = join(target, 'kovo.sqlite')
    writeDb(sqlite, MISSING_FINDINGS)
    const cassette = [
      { format: 'kovo-v9-cassette-v1', app: 'appa', mode: 'black-box', seed: 7 },
      {
        seq: 1,
        callKind: 'turn',
        assetKey: 'asset_swarm#text',
        turnIndex: 1,
        text: 'done',
        toolCalls: [],
        stopReason: 'stop',
      },
    ]
      .map(row => JSON.stringify(row))
      .join('\n')
    writeFileSync(join(target, 'appa.jsonl'), cassette)

    const foundry = join(root, 'foundry')
    const farm = join(foundry, 'scripts', 'warm-oss-farm.sh')
    mkdirSync(dirname(farm), { recursive: true })
    writeFileSync(
      farm,
      String.raw`exec "$REPLAY_TEST_NODE" --input-type=module - "$@" <<'JS'
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
const args = process.argv.slice(2)
if (args.includes('--dry-run')) {
  console.log(JSON.stringify({ origin: 'http://127.0.0.1:3011' }))
} else {
  const dataDir = args[args.indexOf('--data-dir') + 1]
  using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'), { readOnly: true })
  const { endpoint, model } = db.prepare('SELECT endpoint, model FROM model_profiles').get()
  assert.match(endpoint, /^http:\/\/127\.0\.0\.1:/)
  const response = await fetch(endpoint + '/responses', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model, stream: true, prompt_cache_key: 'v9:asset_swarm', input: [] }),
  })
  assert.equal(response.status, 200)
  await response.text()
  console.log(JSON.stringify({ db: process.env.REPLAY_TEST_DB }))
}
JS
`,
    )

    const pack = join(root, 'pack')
    const outDir = join(root, 'out')
    const cli = (...args: string[]) => {
      const result = spawnSync(process.execPath, [harness.SELF, ...args, '--pack-dir', pack], {
        encoding: 'utf8',
        env: { ...process.env, REPLAY_TEST_NODE: process.execPath, REPLAY_TEST_DB: sqlite },
        timeout: 60_000,
      })
      assert.ifError(result.error)
      return result
    }
    const promoted = cli('promote', '--runs-dir', runs)
    assert.equal(promoted.status, harness.EXIT.PASS, promoted.stderr)
    const replay = cli('replay', '--farm-dir', root, '--foundry-dir', foundry, '--out-dir', outDir)
    const report = JSON.parse(readFileSync(join(outDir, 'replay-delta.json'), 'utf8'))
    assert.equal(report.llmWire['appa-twin']?.served, 1, replay.stdout + replay.stderr)
    assert.equal(replay.status, harness.EXIT.REGRESSION, replay.stdout + replay.stderr)
    assert.deepEqual(report.failures, ['appa-twin:twin_fp_unknown'])
    assert.equal(harness.readManifest(pack).targets['appa-twin'].baseline.confirmed, null)
    assert.equal(report.targets[0].confirmedBefore, null)
    assert.equal(report.targets[0].confirmedAfter, null)
    assert.equal(report.targets[0].confirmedDelta, null)
    assert.equal(report.totals.confirmedBefore, null)
    assert.equal(report.totals.confirmedAfter, null)
    assert.equal(report.totals.cleanTwinFp, null)
  })
})
