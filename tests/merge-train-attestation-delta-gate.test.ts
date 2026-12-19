/**
 * Merge-train delta reuse of a PRE_ENQUEUE_CHECK attestation (scripts/lib/pre-enqueue-tree-attestation.mts).
 *
 * Real git repo with real `src/` + `tests/` files (the merge gate's own graph selector runs on the tip checkout) and a
 * stub `scripts/worker-gate.sh --print-plan` (a real bash child). Pins: an exact tree still hits; main moving (or a
 * coalesced branch) outside the kernel reduces the gate to the attested residual plus the delta's closure + always-on
 * suites (`GATE_TREE_CACHE_DELTA`), shipped by merge-batch's default gate; a kernel, lockfile or deleted-test delta,
 * an attestation of a branch the tip does not merge, or no attestation at all misses fail-closed.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  recordTreeAttestation,
  resolveAttestedGate,
  type TreeGit,
} from '../scripts/lib/pre-enqueue-tree-attestation.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts/merge-batch.mjs')).href)
const GATE = 'bash scripts/worker-gate.sh'
const CANARY = 'tests/sys-contract-canary.test.ts'
const STUB_GATE = `#!/usr/bin/env bash
[[ "$1" == "--print-plan" ]] && { cat scripts/plan.json; exit 0; }
exit 3
`
const REQUIRED = ['tests/a.test.ts', 'tests/b.test.ts', CANARY]
const ATTESTED_RAN = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts', CANARY]

function sh(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'tree-attest-delta-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const env = { KOVO_STATE_DIR: join(root, 'state') }
  const files: Record<string, string> = {
    'scripts/worker-gate.sh': STUB_GATE,
    'scripts/plan.json': JSON.stringify({
      mode: 'graph',
      fastTestMode: 'scoped',
      scopedTestFiles: REQUIRED,
    }),
    'scripts/kernel-manifest.json': '{"version":1,"files":["src/kernel.ts"]}\n',
    'src/lib.ts': 'export const lib = 1\n',
    'src/other.ts': 'export const other = 1\n',
    'tests/a.test.ts': "import { lib } from '../src/lib.ts'\nvoid lib\n",
    'tests/b.test.ts': "import { other } from '../src/other.ts'\nvoid other\n",
    'tests/c.test.ts': 'export {}\n',
    'tests/d.test.ts': 'export {}\n',
    'tests/e.test.ts': 'export {}\n',
    [CANARY]: 'export {}\n',
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  sh(repo, 'init', '-q', '-b', 'main')
  sh(repo, 'add', '-A')
  sh(repo, 'commit', '-q', '-m', 'base')
  const base = sh(repo, 'rev-parse', 'main')
  const commitOn = (branch: string, from: string, edits: Record<string, string | null>) => {
    sh(repo, 'checkout', '-q', '-B', branch, from)
    for (const [rel, text] of Object.entries(edits)) {
      if (text === null) sh(repo, 'rm', '-q', rel)
      else {
        mkdirSync(dirname(join(repo, rel)), { recursive: true })
        writeFileSync(join(repo, rel), text)
      }
    }
    sh(repo, 'add', '-A')
    sh(repo, 'commit', '-q', '-m', branch)
    const sha = sh(repo, 'rev-parse', 'HEAD')
    sh(repo, 'checkout', '-q', '--detach')
    return sha
  }
  /** Merge commit of `tips` onto `onto` (merge-tree + commit-tree, as merge-batch buildTip builds it). */
  const merge = (onto: string, ...tips: string[]) => {
    let head = onto
    for (const tip of tips) {
      const tree = sh(repo, 'merge-tree', '--write-tree', head, tip).split('\n')[0]!
      head = sh(repo, 'commit-tree', tree, '-p', head, '-p', tip, '-m', 'm')
    }
    return head
  }
  const git: TreeGit = (cwd, args) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
    return { ok: r.status === 0, out: (r.stdout ?? '').trim() }
  }
  /** Branch `name` editing src/other.ts, attested as merged onto `base` with ATTESTED_RAN. */
  const attest = (name: string) => {
    const head = commitOn(name, base, { 'src/other.ts': `export const other = '${name}'\n` })
    const r = recordTreeAttestation(
      {
        git,
        repoRoot: repo,
        baseSha: base,
        mergedSha: merge(base, head),
        branch: name,
        headSha: head,
        selection: 'scoped: graph',
        ran: ATTESTED_RAN,
      },
      { env },
    )
    assert.equal(r.recorded, true, JSON.stringify(r))
    return head
  }
  const resolveOn = (baseSha: string, tipSha: string) =>
    resolveAttestedGate({ repo, baseSha, tipSha, baseRef: 'main', git }, { env })
  return { repo, env, base, commitOn, merge, attest, resolveOn }
}

describe('merge train delta reuse of a pre-enqueue attestation', () => {
  test('an exact attested tree still hits the exact path', async t => {
    const s = setup(t)
    const b1 = s.attest('b1')
    const r = await s.resolveOn(s.base, s.merge(s.base, b1))
    assert.equal(r.hit, true, r.line)
    assert.ok(r.line.startsWith('GATE_TREE_CACHE_HIT '), r.line)
  })

  test('main moved outside the kernel: the gate runs the attested residual + delta closure + always-on', async t => {
    const s = setup(t)
    const b1 = s.attest('b1')
    const main2 = s.commitOn('main', s.base, { 'src/lib.ts': 'export const lib = 2\n' })
    const tip = s.merge(main2, b1)
    const r = await s.resolveOn(main2, tip)
    assert.equal(r.hit, true, r.line)
    assert.ok(r.line.startsWith('GATE_TREE_CACHE_DELTA files=1 selected=2 '), r.line)
    if (!r.hit) return
    // b.test.ts is attested and the src/lib.ts delta cannot reach it; a (closure) + the canary (always-on) re-run.
    assert.deepEqual(r.files, ['tests/a.test.ts', CANARY])
    assert.deepEqual(
      [r.skipped, r.residual, r.entry.branch],
      [1, ['tests/a.test.ts', CANARY], 'b1'],
    )

    // A coalesced second branch is a delta too; an attestation of a branch the tip never merged is not a candidate.
    const b2 = s.commitOn('b2', s.base, { 'src/lib.ts': 'export const lib = 3\n' })
    const both = await s.resolveOn(s.base, s.merge(s.base, b1, b2))
    assert.ok(both.line.startsWith('GATE_TREE_CACHE_DELTA files=1 selected=2 '), both.line)
    const stray = await s.resolveOn(s.base, s.merge(s.base, b2))
    assert.equal(stray.hit, false)
    assert.ok(
      stray.line.endsWith('delta=no_ticket_attestation:missing reason=no_attestation'),
      stray.line,
    )

    // merge-batch's default gate ships the delta command to the placed gate.
    const saved = Object.fromEntries(
      ['KOVO_STATE_DIR', 'KOVO_GATE_CACHE_BYPASS', 'KOVO_MERGE_BATCH_GATE_CMD'].map(k => [
        k,
        process.env[k],
      ]),
    )
    t.after(() => {
      for (const [k, v] of Object.entries(saved))
        v === undefined ? delete process.env[k] : (process.env[k] = v)
    })
    process.env.KOVO_STATE_DIR = s.env.KOVO_STATE_DIR
    delete process.env.KOVO_GATE_CACHE_BYPASS
    delete process.env.KOVO_MERGE_BATCH_GATE_CMD
    const pick = { action: 'place', local: false, host: 'w9', leaseId: 'L9' }
    const calls: string[][] = []
    const lists: string[] = []
    const gate = mb.makeDefaultGate(
      { repo: s.repo, base: 'main', remoteGate: 'auto', stateDir: dirname(s.repo), dryRun: false },
      {
        spawnSync: (_c: string, argv: string[]) =>
          argv.includes('pick')
            ? { status: 0, stdout: JSON.stringify(pick) }
            : { status: 0, stdout: '' },
        renewLease: () => {},
        runLogged: async (_c: string, a: string[]) => {
          calls.push(a)
          lists.push(readFileSync(a[a.indexOf('--shard-files-from') + 1]!, 'utf8'))
          return 0
        },
      },
    )
    const g = await gate({
      baseSha: main2,
      tipSha: tip,
      label: 'lbl',
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
      hint: 'any',
    })
    assert.equal(g.ok, true)
    const args = calls[0]!
    // The base gate command + the residual as a staged list file (remote-gate scp's it), never a csv argument.
    assert.equal(args[args.indexOf('--gate-cmd') + 1], GATE)
    assert.deepEqual(lists, [`${r.files.join('\n')}\n`])
  })

  test('a kernel, lockfile or deleted-test delta and a missing attestation miss to the full gate', async t => {
    const s = setup(t)
    const b1 = s.commitOn('b1', s.base, { 'src/other.ts': "export const other = 'x'\n" })
    const none = await s.resolveOn(s.base, s.merge(s.base, b1))
    assert.equal(none.hit, false)
    assert.ok(
      none.line.endsWith('delta=no_ticket_attestation:missing reason=no_attestation'),
      none.line,
    )

    const attested = s.attest('b2')
    const cases: Array<[Record<string, string | null>, string]> = [
      [
        { 'src/server/kernel/oracle.ts': 'export {}\n' },
        'kernel_delta:src/server/kernel/oracle.ts',
      ],
      [{ 'package-lock.json': '{}\n' }, 'lockfile_delta:package-lock.json'],
      [{ 'tests/d.test.ts': null }, 'deleted_test_delta:tests/d.test.ts'],
    ]
    for (const [edits, why] of cases) {
      const moved = s.commitOn('main', s.base, edits)
      const r = await s.resolveOn(moved, s.merge(moved, attested))
      assert.equal(r.hit, false, r.line)
      assert.ok(r.line.endsWith(` delta=${why} reason=no_attestation`), r.line)
    }
  })
})
