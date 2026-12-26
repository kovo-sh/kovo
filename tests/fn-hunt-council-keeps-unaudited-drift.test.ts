/**
 * A post-council recall hunt audits only the folders its council touched, so recording it must not discard the drift of
 * every other recall folder. Real `next-council-gate.mjs` CLI over a real git repo and ledger.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'

const GATE = resolve(import.meta.dirname, '../scripts/next-council-gate.mjs')
const at = (minutes: number) =>
  new Date(Date.parse('2026-01-01T00:00:00Z') + minutes * 60_000).toISOString()

/** A repo whose recall folders were all last audited at its base commit. */
function world(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'fn-hunt-drift-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const env = { PATH: process.env.PATH, HOME: dir, KOVO_STATE_DIR: dir, KOVO_CACHE_DIR: dir }
  const git = (args: string[], minutes = 0) =>
    execFileSync('git', ['-c', 'user.email=qa@example.test', '-c', 'user.name=qa', ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...env, GIT_AUTHOR_DATE: at(minutes), GIT_COMMITTER_DATE: at(minutes) },
    }).trim()
  const commit = (file: string, minutes: number, text = 'one\ntwo\n') => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), text)
    git(['add', '.'], minutes)
    git(['commit', '-qm', `change ${file}`], minutes)
    return git(['rev-parse', 'HEAD'])
  }
  const cli = (args: string[]) =>
    JSON.parse(
      execFileSync(process.execPath, [GATE, ...args], { cwd: repo, env, encoding: 'utf8' }),
    )
  const pool = join(dir, 'pool.json')
  const nodes = [{ name: 'w1', online: true, headroom: { effectiveFreeRatio: 0.9 } }]
  writeFileSync(pool, JSON.stringify({ nodes }))
  const gate = (minutes: number) => {
    const flags = ['--red-lock', join(dir, 'red.lock'), '--fn-hunt-drift-commits', '2']
    const { fnHunt } = cli(['--json', '--pool-json', pool, '--now', at(minutes), ...flags])
    const subdirs = fnHunt.shards?.map((s: { subdir: string }) => s.subdir)
    return { why: fnHunt.trigger ?? fnHunt.reason, subdirs, slug: fnHunt.slug, sha: fnHunt.sha }
  }
  type Hunt = ReturnType<typeof gate>
  const record = ({ slug, sha, subdirs }: Hunt, minutes: number) =>
    cli([
      ...['--record-fn-hunt', slug, '--sha', sha, '--now', at(minutes)],
      ...['--subdirs', subdirs.join(',')],
    ])
  const council = (id: string, sha: string, minutes: number) => {
    const done = { id, topic: 'debt:x', status: 'completed', landedShas: [sha] }
    cli(['--record-proposal', JSON.stringify(done), '--now', at(minutes)])
  }
  git(['init', '-q', '-b', 'main'])
  const base = commit('src/server/runtime/reverted.ts', 0)
  cli(['--record-fn-hunt', 'first', '--sha', base, '--now', at(0)])
  return { commit, cli, gate, record, council }
}

test('a council hunt keeps the drift of the folders it did not audit', t => {
  const w = world(t)
  w.commit('src/server/runtime/a.ts', 1)
  w.commit('src/server/runtime/b.ts', 2)
  w.council('C1', w.commit('src/server/engine/a.ts', 3), 4)

  const council = w.gate(60)
  assert.deepEqual([council.why, council.subdirs], ['post_council', ['engine']])
  w.record(council, 61)

  const drift = w.gate(62)
  assert.deepEqual([drift.why, drift.subdirs], ['drift', ['runtime']], 'engine was just audited')
  w.record(drift, 63)
  assert.equal(w.gate(64).why, 'no_hunt_due', 'every folder is audited')
})

test('audited and net-zero folders do not count toward the drift threshold', t => {
  const w = world(t)
  w.commit('src/server/engine/a.ts', 1)
  w.council('C1', w.commit('src/server/engine/b.ts', 2), 3)
  w.record(w.gate(60), 61)
  w.commit('src/server/runtime/reverted.ts', 62, 'changed\n')
  w.commit('src/server/runtime/reverted.ts', 63)
  w.commit('src/server/verify/a.ts', 64)
  assert.equal(w.gate(65).why, 'no_hunt_due')
  w.commit('src/server/engine/c.ts', 66)
  const drift = w.gate(67)
  assert.deepEqual([drift.why, drift.subdirs?.toSorted()], ['drift', ['engine', 'verify']])
})

test('a hunt recorded without its folders moves no baseline; a malformed folder is refused', t => {
  const w = world(t)
  w.commit('src/server/runtime/a.ts', 1)
  const head = w.commit('src/server/runtime/b.ts', 2)
  w.cli(['--record-fn-hunt', 'C1', '--sha', head, '--now', at(3)])
  assert.equal(w.gate(4).why, 'drift')
  assert.throws(
    () => w.cli(['--record-fn-hunt', 'C2', '--sha', head, '--subdirs', 'src/server/runtime']),
    /--subdirs must be/,
  )
})
