/**
 * The GHA-timeout local re-run (`verifyLocalFiles`) decides main-red.lock, so it runs every timed-out file on the
 * pinned node (`prefer-mise-node.sh`, the selection the gate runners and the CI_ONLY rung use), never on whatever
 * node PATH resolves first. Real git, real bash and the real selector; PATH shims stand in for an off-pin `node`
 * (whose `--select` names the pinned install) and for `npx` (which passes only under the pinned node).
 */
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { verifyLocalFiles } from '../scripts/lib/ci-heal-local-verify.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const { defaultExec } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href
)) as { defaultExec: (cmd: string, args: string[], opts?: object) => any }

const FILE = 'tests/slow.test.ts'
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-pinned-node-'))
  roots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'tests'), { recursive: true })
  writeFileSync(join(root, FILE), '// timed out on GHA\n')
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd: root,
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'run head')
  const head = git('rev-parse', 'HEAD')

  // The pinned install: a real node. The off-pin node PATH resolves first: its `--select` names the pinned install.
  const pinned = join(dir, 'pinned-bin')
  const offPin = join(dir, 'off-pin-bin')
  const shims = join(dir, 'shims')
  for (const d of [pinned, offPin, shims]) mkdirSync(d)
  symlinkSync(process.execPath, join(pinned, 'node'))
  const sh = (path: string, body: string) =>
    writeFileSync(path, `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  sh(
    join(offPin, 'node'),
    `if [ "$2" = --select ]; then echo '${pinned}'; exit 0; fi\nexec '${process.execPath}' "$@"`,
  )
  // The test command records the node it ran under and passes only on the pinned one.
  const seen = join(dir, 'node-seen')
  sh(
    join(shims, 'npx'),
    `n="$(command -v node)"; echo "$n" > '${seen}'\n` +
      `[ "$n" = '${join(pinned, 'node')}' ] || exit 1\nprintf 'ℹ tests 1\\nℹ pass 1\\n'`,
  )
  const env = { ...process.env, PATH: `${shims}:${offPin}:${process.env.PATH}` }
  return { root, head, env, seen, pinnedNode: join(pinned, 'node') }
}

test('a GHA-timed-out file re-runs on the pinned node, not the off-pin node PATH resolves first', () => {
  const fx = fixture()
  const calls: string[][] = []
  const r = verifyLocalFiles({
    exec: (cmd, args, opts) => {
      calls.push([cmd, ...args])
      return defaultExec(cmd, args, { ...opts, env: fx.env })
    },
    root: fx.root,
    headSha: fx.head,
    files: [FILE],
    maxFiles: 5,
    placement: { kind: 'local' },
  })
  assert.equal(readFileSync(fx.seen, 'utf8').trim(), fx.pinnedNode, 'ran on an off-pin node')
  assert.equal(r.verdict, 'local_green', JSON.stringify(r))
  const run = calls.find(c => c.includes('npx'))!
  assert.deepEqual(run.slice(0, 5), [
    'bash',
    '-c',
    '. "$1" && prefer_mise_node && shift && exec "$@"',
    'ci-heal-pinned-node',
    join(REPO_ROOT, 'scripts', 'lib', 'prefer-mise-node.sh'),
  ])
})
