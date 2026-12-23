/**
 * A reused `--out-dir` must never score the previous run's fallback DB
 * (`<out-dir>/scans/<target>/data/kovo.sqlite`) when this scan writes none: the real farm-script
 * child (bash shim on the default bounded exec) runs, and the Synth-LLM edge is the only fake.
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { main, PACK_SCHEMA } from '../scripts/warm-farm-cassette-replay.mjs'

function fixture(scanBody: string) {
  const root = mkdtempSync(join(tmpdir(), 'wfcr-stale-'))
  const pack = join(root, 'pack')
  mkdirSync(join(pack, 'app-a'), { recursive: true })
  writeFileSync(join(pack, 'app-a', 'app-a.jsonl'), '\n')
  const manifest = {
    schema: PACK_SCHEMA,
    targets: { 'app-a': { kind: 'vuln', files: ['app-a.jsonl'], baseline: null } },
  }
  writeFileSync(join(pack, 'manifest.json'), JSON.stringify(manifest))
  const foundry = join(root, 'foundry')
  mkdirSync(join(foundry, 'scripts'), { recursive: true })
  const farm = join(foundry, 'scripts', 'warm-oss-farm.sh')
  const dry = `for a in "$@"; do [ "$a" = --dry-run ] && { echo '{"origin":"http://127.0.0.1:9"}'; exit 0; }; done`
  writeFileSync(farm, `#!/usr/bin/env bash\n${dry}\n${scanBody}\n`)
  chmodSync(farm, 0o700)
  const out = join(root, 'out')
  const staleDb = join(out, 'scans', 'app-a', 'data', 'kovo.sqlite')
  mkdirSync(join(out, 'scans', 'app-a', 'data'), { recursive: true })
  writeFileSync(staleDb, 'previous-run-db')
  writeFileSync(`${staleDb}-wal`, 'previous-run-wal')
  const argv = ['replay', '--pack-dir', pack, '--farm-dir', root, '--foundry-dir', foundry]
  return { root, out, staleDb, argv: [...argv, '--out-dir', out, '--targets', 'app-a'] }
}

const deps = (scored: string[]) => ({
  write: () => {},
  stderr: () => {},
  topology: { nodes: {} },
  startReplayLlm: async () => ({
    telemetry: () => ({
      served: 1,
      remaining: 0,
      unmatched: 0,
      outOfOrder: 0,
      droppedCalls: 0,
      secretLeaksDetected: 0,
      sseStreamsCompleted: 1,
    }),
    close: async () => {},
  }),
  deathMap: async (dir: string) => {
    scored.push(dir)
    return { confirmed: 0, rejectedTop: null }
  },
})

test('reused --out-dir: a scan that writes no DB fails replay_db_missing instead of scoring the stale DB', async () => {
  const f = fixture('exit 0')
  try {
    const scored: string[] = []
    const code = await main(f.argv, deps(scored))
    assert.equal(code, 1)
    assert.equal(existsSync(f.staleDb), false, 'stale fallback DB cleared before the scan')
    assert.equal(existsSync(`${f.staleDb}-wal`), false, 'stale WAL sidecar cleared')
    assert.deepEqual(scored, [], 'no DB is scored for the failed target')
    assert.equal(existsSync(join(f.out, 'app-a', 'kovo.sqlite')), false)
  } finally {
    rmSync(f.root, { recursive: true, force: true })
  }
})

test('reused --out-dir: a DB the scan writes at the fallback path is still copied and scored', async () => {
  const write =
    'for a in "$@"; do [ -n "$o" ] && { d="$a"; o=; }; [ "$a" = --out-dir ] && o=1; done'
  const f = fixture(`${write}\nmkdir -p "$d/data" && printf fresh > "$d/data/kovo.sqlite"`)
  try {
    const scored: string[] = []
    await main(f.argv, deps(scored))
    assert.deepEqual(scored, [join(f.out, 'app-a')])
    assert.equal(existsSync(join(f.out, 'app-a', 'kovo.sqlite')), true)
  } finally {
    rmSync(f.root, { recursive: true, force: true })
  }
})
