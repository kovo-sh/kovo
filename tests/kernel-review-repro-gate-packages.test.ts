/**
 * The kernel repro gate never reads a missing package as "not reproduced" (which turns a rejecting finding into a note): on
 * every route a worktree without its packages ends the gate before it judges anything. Real gate processes.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { gateSessionFindings } from '../scripts/lib/kernel-review-repro-gate-cli.mts'
import { packJson } from '../scripts/lib/pool-op-wire.mts'

const ROOT = resolve(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts/lib/kernel-review-repro-gate-cli.mts')
const PARKED = JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'n1'] })
const ORACLE = 'src/oracle.ts'

/** A worktree whose oracle needs `zod`; `packages` is what its node_modules holds (null: there is none). */
function gate(t: TestContext, packages: 'installed' | 'incomplete' | null) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'repro-packages-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const worktree = join(root, 'wt')
  mkdirSync(join(worktree, 'src'), { recursive: true })
  const git = (...args: string[]) => {
    const ident = ['-c', 'user.name=t', '-c', 'user.email=t@t']
    return execFileSync('git', ['-C', worktree, ...ident, ...args], { encoding: 'utf8' }).trim()
  }
  git('init', '-q', '-b', 'main')
  const lock = {
    packages: { '': {}, 'node_modules/zod': {}, 'node_modules/other-os': { optional: true } },
  }
  writeFileSync(join(worktree, '.gitignore'), 'node_modules\n')
  writeFileSync(join(worktree, 'package-lock.json'), JSON.stringify(lock))
  git('add', '-A')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(
    join(worktree, ORACLE),
    "import { z } from 'zod'\nexport const confirms = (v: unknown) => z.number().safeParse(v).success\n",
  )
  git('add', '-A')
  git('commit', '-qm', 'oracle')
  const modules = join(worktree, 'node_modules')
  if (packages === 'installed') symlinkSync(realpathSync(join(ROOT, 'node_modules')), modules)
  if (packages === 'incomplete') mkdirSync(modules)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ KOVO_TMPDIR: root, KOVO_COMPUTE_POOL: PARKED },
    KOVO_WORKER_MEM_CAP: '0', // without NODE_TEST_CONTEXT the gate would create real scopes on this host
  }
  delete env.NODE_TEST_CONTEXT
  const reproScript = (from: string) =>
    `const { confirms } = await import(process.argv[2] + '/${from}')\n` +
    'console.log(JSON.stringify({ confirmed: confirms(200) }))\n'
  const request = (from = ORACLE) => {
    const claim = { file: ORACLE, line: 2, summary: 'confirms', classification: 'new_oracle_fp' }
    const findings = [{ ...claim, reproScript: reproScript(from) }]
    return { approved: true, findings, worktree, base, logDir: join(root, 'log') }
  }
  /** The merge host under the operator break-glass: the gate runs here. */
  const here = (from?: string) =>
    gateSessionFindings(request(from), {
      env: { ...env, KOVO_ALLOW_LOCAL_HEAVY: '1' },
      spawnSync,
    })
  const spawn = (args: string[], input: string) =>
    spawnSync(process.execPath, [CLI, ...args], { cwd: worktree, env, input, encoding: 'utf8' })
  return { request, here, spawn }
}

test('without node_modules every route ends without an answer', t => {
  const g = gate(t, null)
  const local = g.here()
  assert.equal(local.kind, 'fault', JSON.stringify(local))
  assert.match(local.kind === 'fault' ? local.detail : '', /has no node_modules: no repro can run/)
  const { worktree: _wt, ...input } = g.request()
  const routes = {
    stdin: g.spawn([], JSON.stringify(g.request())),
    'pool node': g.spawn([packJson({ tree: null, input })], ''),
  }
  for (const [route, r] of Object.entries(routes)) {
    assert.notEqual(r.status, 0, route)
    assert.equal(r.stdout, '', route)
    assert.match(r.stderr, /has no node_modules/, route)
  }
})

test('a script that fails while a required package is not installed is a fault, not a note', t => {
  const r = gate(t, 'incomplete').here()
  assert.equal(r.kind, 'fault', JSON.stringify(r))
  assert.match(r.kind === 'fault' ? r.detail : '', /node_modules\/zod is not installed: no answer/)
  assert.doesNotMatch(r.kind === 'fault' ? r.detail : '', /other-os/)
})

test('with every package installed the finding blocks, and a wrong path in the script stays its own mistake', t => {
  const g = gate(t, 'installed')
  const found = g.here()
  assert.equal(found.kind === 'gated' && found.blocking.length, 1, JSON.stringify(found))
  const wrong = g.here('src/no-such-file.ts')
  assert.equal(wrong.kind === 'gated' && wrong.notes.length, 1, JSON.stringify(wrong))
})
