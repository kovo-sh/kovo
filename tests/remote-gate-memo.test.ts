/**
 * GATE-25S-FIX a: gate check memo PASSes cross hosts with the remote gate script (remote-gate-memo.mts). Loopback:
 * the coordinator memo and the "node" memo are two dirs; the generated POSIX sh lines run under a real `sh` against a
 * real checkout. A coordinator PASS for the gated tree lands in the node memo (and hits there); a PASS the node's gate
 * records rides back on stderr and installs in the coordinator memo; an entry for another tree never ships back.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { GATE_TSC_MEMO, openGateMemo, type MemoCheck } from '../scripts/lib/gate-memo.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  REMOTE_GATE_MEMO_MARKER,
  remoteGateMemoEntries,
  remoteGateMemoPullLines,
  remoteGateMemoSeedLines,
  takeRemoteGateMemoLine,
} from '../scripts/lib/remote-gate-memo.mts'

const root = mkdtempSync(join(resolveKovoTmpDir(), 'remote-gate-memo-'))
after(() => rmSync(root, { recursive: true, force: true }))
const coordinator = { ...process.env, KOVO_GATE_MEMO_DIR: join(root, 'coordinator-memo') }
const node = { ...process.env, KOVO_GATE_MEMO_DIR: join(root, 'node-memo') }
const git = (cwd: string, ...args: string[]) =>
  execFileSync(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@e', '-c', 'commit.gpgsign=false', ...args],
    { cwd, encoding: 'utf8' },
  ).trim()

const repo = join(root, 'repo')
mkdirSync(repo)
git(repo, 'init', '--quiet')
writeFileSync(join(repo, 'a.txt'), 'one\n')
git(repo, 'add', '.')
git(repo, 'commit', '--quiet', '-m', 'one')
const sha = git(repo, 'rev-parse', 'HEAD')
const STATIC: MemoCheck = { id: 'static:check-x:000000000000', scope: 'tree' }

/** Run sh `lines` as the remote gate script would (REMOTE_TMP + WT set), with the node's memo env. */
function runRemote(lines: readonly string[]) {
  const tmp = join(root, 'remote-tmp')
  mkdirSync(tmp, { recursive: true })
  const r = spawnSync('sh', ['-c', ['set -eu', ...lines].join('\n')], {
    env: { ...node, REMOTE_TMP: tmp, WT: repo },
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stderr.split('\n').filter(Boolean)
}

test('ship: a coordinator PASS for the gated tree is a hit on the node', () => {
  openGateMemo(repo, sha, coordinator)!.pass(GATE_TSC_MEMO)
  const entries = remoteGateMemoEntries(repo, sha, coordinator)
  assert.equal(entries.length, 1)
  assert.equal(openGateMemo(repo, sha, node)!.hit(GATE_TSC_MEMO), false)
  runRemote(remoteGateMemoSeedLines(entries))
  assert.equal(openGateMemo(repo, sha, node)!.hit(GATE_TSC_MEMO), true)
})

test("pull: the node gate's new PASS rides back and hits on the coordinator; shipped ones do not echo", () => {
  const seed = remoteGateMemoSeedLines(remoteGateMemoEntries(repo, sha, coordinator))
  // The "gate" in between: the node records one new PASS.
  const lib = join(process.cwd(), 'scripts/lib/gate-memo.mts')
  const record = `m.openGateMemo(process.env.WT, '${sha}', process.env).pass(${JSON.stringify(STATIC)})`
  const gate = `node -e ${JSON.stringify(`import('${lib}').then(m => ${record})`)}`
  const stderr = runRemote([...seed, gate, ...remoteGateMemoPullLines()])
  const pulled = stderr.filter(l => l.startsWith(REMOTE_GATE_MEMO_MARKER))
  assert.equal(pulled.length, 1, stderr.join('\n'))
  assert.equal(openGateMemo(repo, sha, coordinator)!.hit(STATIC), false)
  assert.equal(takeRemoteGateMemoLine(pulled[0]!, coordinator), 'installed')
  assert.equal(openGateMemo(repo, sha, coordinator)!.hit(STATIC), true)
})

test('a malformed pulled line is rejected; any other stderr line is not a memo line', () => {
  assert.equal(
    takeRemoteGateMemoLine(`${REMOTE_GATE_MEMO_MARKER}{"key":1}`, coordinator),
    'malformed',
  )
  assert.equal(takeRemoteGateMemoLine('worker-gate: PASS', coordinator), null)
})
