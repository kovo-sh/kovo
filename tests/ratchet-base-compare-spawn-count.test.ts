/**
 * `enforceBaseRatchet` answers the work-tree probe and the base-ref probe with ONE `git rev-parse`, so a full base
 * comparison (probe + `ls-tree` + `cat-file`) leaves room under the run-static-checks SPAWN-CEILING for a caller's own
 * git call (check-unwired's `Allow-unwired-ticket:` trailer `git log`). Every verdict the two separate probes gave
 * (ok / raised, absent, not-a-checkout, unresolved base ref, `.git`-dir root, git fault) is preserved.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { enforceBaseRatchet } from '../scripts/lib/ratchet-base-compare.ts'
import { installSpawnMeter, spawnCeilingBreach } from '../scripts/lib/static-check-spawn-meter.mts'

const meter = installSpawnMeter()

function repo(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ratchet-spawn-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  mkdirSync(root)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: root, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 't@example.com')
  git('config', 'user.name', 't')
  git('config', 'commit.gpgsign', 'false')
  writeFileSync(join(root, 'baseline.json'), '{"n":1}\n')
  git('add', 'baseline.json')
  git('commit', '-q', '-m', 'base')
  return { dir, root, base: git('rev-parse', 'HEAD') }
}

const gate = (root: string, baseRef: string, rel = 'baseline.json') => {
  meter.take()
  const result = enforceBaseRatchet<{ n: number }>({
    root,
    baselineRel: rel,
    candidate: { n: 2 },
    parse: text => JSON.parse(text) as { n: number },
    compare: (b, c) => (c.n > b.n ? [`n ${b.n} -> ${c.n}`] : []),
    baseRef,
  })
  return { ...result, spawns: meter.take() }
}

test('a full base comparison leaves room for check-unwired trailer git log under the spawn ceiling', t => {
  const { root, base } = repo(t)
  const raised = gate(root, base)
  assert.equal(raised.exitCode, 1, JSON.stringify(raised))
  assert.match(raised.messages.join('\n'), /n 1 -> 2/)
  // Probe + ls-tree + cat-file, plus check-unwired's own trailer `git log`.
  assert.equal(spawnCeilingBreach('scripts/check-unwired.ts', raised.spawns + 1), null)
  assert.equal(raised.spawns, 3, 'one rev-parse answers both the work-tree and the base-ref probe')
})

test('the combined probe keeps every verdict of the two separate probes', t => {
  const { dir, root, base } = repo(t)
  const absent = gate(root, base, 'missing.json')
  assert.deepEqual(
    [absent.exitCode, absent.messages],
    [0, []],
    'a baseline the base predates is absent',
  )

  const missingRef = gate(root, 'refs/heads/zz-gone')
  assert.equal(missingRef.exitCode, 2)
  assert.match(missingRef.messages.join('\n'), /refs\/heads\/zz-gone does not resolve to a commit/)
  assert.equal(missingRef.spawns, 1)

  const plain = join(dir, 'not-a-repo')
  mkdirSync(plain)
  const outside = gate(plain, base)
  assert.deepEqual(
    [outside.exitCode, outside.messages],
    [0, []],
    'a non-git root has no base to compare',
  )

  const gitDir = gate(join(root, '.git'), base)
  assert.deepEqual([gitDir.exitCode, gitDir.messages], [0, []], 'inside .git is not a work tree')
  const gitDirMissing = gate(join(root, '.git'), 'refs/heads/zz-gone')
  assert.equal(gitDirMissing.exitCode, 0, 'a `false` work-tree line wins over an unresolved ref')
})

test('a faulted combined probe inside a checkout fails closed, never not-a-checkout', t => {
  const { dir, root, base } = repo(t)
  const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(
    join(bin, 'git'),
    [
      '#!/bin/sh',
      'case "$*" in *--is-inside-work-tree*) echo "fatal: injected fault" >&2; exit 128 ;; esac',
      `exec "${realGit}" "$@"`,
      '',
    ].join('\n'),
  )
  chmodSync(join(bin, 'git'), 0o755)
  const saved = process.env.PATH
  process.env.PATH = `${bin}${delimiter}${saved ?? ''}`
  try {
    const probe = gate(root, base)
    assert.equal(probe.exitCode, 2, JSON.stringify(probe))
    assert.match(
      probe.messages.join('\n'),
      /is-inside-work-tree failed: exited 128: fatal: injected fault/,
    )
  } finally {
    process.env.PATH = saved
  }
})
