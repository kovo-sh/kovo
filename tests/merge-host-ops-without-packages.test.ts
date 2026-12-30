/**
 * The operations that parse, format or replay, asked for from a checkout without `node_modules` (the merge host): a pool
 * node's answer equals the answer of a checkout that has the packages, and with no node free every one is a typed "no
 * verdict", never a clean result. Real scripts, real git, real parser and formatter; only the pool scheduler is replaced,
 * at its process edge (helpers/merge-host-ops.mts).
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { promisify } from 'node:util'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const REPO = resolve(import.meta.dirname, '..')
const KERNEL = 'src/server/kernel/oracle.ts'
const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-merge-host-')))
after(() => rmSync(root, { recursive: true, force: true }))
const host = join(root, 'host')
const dev = join(root, 'dev')
/** One clone per concurrent driver: an operation may write its node's checkout, as a pool job writes its own worktree. */
const nodes = ['n0', 'n1'].map(d => join(root, d))
const env = hermeticHostEnv(root, {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
})
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { env, encoding: 'utf8' }).trim()
const write = (files: Record<string, string>) => {
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(dirname(join(host, file)), { recursive: true })
    writeFileSync(join(host, file), text)
  }
}
const commit = (msg: string) => {
  git(host, 'add', '-A')
  git(host, 'commit', '-qm', msg)
  return git(host, 'rev-parse', 'HEAD')
}

/** `host` (this code, no packages), and clones of it with this checkout's packages. */
function checkouts(): { base: string; head: string } {
  // The scripts, the budget modules they load, and what the formatter pin and the parser options are read from.
  const used = ['scripts', 'src/server/core/budgets', 'src/server/core/fx']
  for (const f of [...used, 'package.json', '.oxfmtrc.json', 'tsconfig.json'])
    cpSync(join(REPO, f), join(host, f), { recursive: true })
  git(host, 'init', '-q', '-b', 'main')
  write({
    '.gitignore': 'node_modules\n',
    'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [KERNEL] }),
    [KERNEL]: 'export const confirms = (status: number): boolean => status === 200\n',
    'src/server/engine/a.ts':
      "import { confirms } from '../kernel/oracle.ts'\n\nexport const a = /x+/.test(String(confirms(1)))\n",
    'src/server/engine/b.ts':
      "import { a } from './a.ts'\n\nexport interface B {\n  ok: boolean\n  error?: string\n}\nexport const b = a\n",
    'tests/a.test.ts':
      "import test from 'node:test'\nimport { b } from '../src/server/engine/b.ts'\n\ntest('b', () => void b)\n",
    'tests/k.test.ts': "import test from 'node:test'\n\ntest('nothing', () => {})\n",
  })
  const base = commit('base')
  git(host, 'branch', 'side')
  write({
    [KERNEL]: 'export const confirms = (status: number): boolean => status < 300\n',
    'src/server/kernel/added.ts':
      "import { z } from 'zod'\n\nexport const confirms = (v: unknown) => z.number().safeParse(v).success\n",
    'src/drift.ts': 'export const drift = {a:1,\n  b:"x"}\n',
    'docs/drift.md': '# t\n\n*  one\n*  two\n',
    'tests/parked.test.ts': "import test from 'node:test'\n\ntest.todo('later')\n",
  })
  const head = commit('head')
  git(host, 'checkout', '-q', 'side')
  write({ [KERNEL]: 'export const confirms = (status: number): boolean => status === 201\n' })
  commit('side')
  git(host, 'checkout', '-q', '--detach', head)
  git(host, 'branch', '-f', 'main', base)
  for (const clone of [...nodes, dev]) {
    git(root, '-c', 'advice.detachedHead=false', 'clone', '-q', '--shared', host, clone)
    git(clone, 'branch', '-f', 'main', base)
    git(clone, 'branch', '-f', 'side', 'origin/side')
    symlinkSync(realpathSync(join(REPO, 'node_modules')), join(clone, 'node_modules'))
  }
  return { base, head }
}

const { base, head } = checkouts()
const PARKED = JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'n1'] })
type Answers = Record<string, Record<string, unknown>>
const ask = async (
  checkout: string,
  pool: string,
  shard: string,
  extra: Record<string, string>,
): Promise<Answers> => {
  const driver = join(REPO, 'tests/helpers/merge-host-ops.mts')
  const cache = mkdtempSync(join(root, 'cache-'))
  const args = [driver, checkout, pool, base, head, shard]
  const { stdout } = await promisify(execFile)(process.execPath, args, {
    cwd: checkout,
    env: { ...env, KOVO_CACHE_DIR: cache, ...extra },
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  return JSON.parse(stdout.replaceAll(checkout, '<repo>')) as Answers
}

const parked = { KOVO_COMPUTE_POOL: PARKED }
const [here, none, ...parts] = await Promise.all([
  ask(dev, 'none', '0/1', { KOVO_POOL_REMOTE: '1' }),
  ask(host, 'none', '0/1', parked),
  ...nodes.map((node, i) => ask(host, node, `${i}/${nodes.length}`, parked)),
])
const remote: Answers = Object.assign({}, ...parts)

test('a host without packages gets the answer of a checkout that has them, from a pool node', () => {
  assert.ok(!existsSync(join(host, 'node_modules')))
  assert.ok(Object.keys(here).length > 10)
  for (const op of Object.keys(here)) {
    assert.equal(here[op]!.threw, undefined, `${op}: ${JSON.stringify(here[op])}`)
    assert.deepEqual(remote[op], here[op], op)
  }
})

test('the answers are the operations own, not empty shells', () => {
  assert.deepEqual(here['kernel-behaviour'], [KERNEL])
  assert.deepEqual(here['kernel-stale']!.files, [KERNEL])
  assert.match(JSON.stringify(here['kernel-packet']), /src\/server\/engine\/a\.ts/)
  assert.match(String(here.turn0), /export const a/)
  assert.match(String((here['repro-gate']!.blocking as string[])[0]), /P0 new_oracle_fp/)
  assert.match(JSON.stringify(here['oxfmt-fix']), /src\/drift\.ts.*docs\/drift\.md/)
  assert.match(JSON.stringify(here['signoff-digest']), /tests\/parked\.test\.ts/)
})

test('with no node free every operation is a typed no verdict: a kernel check throws, nothing reads as clean', () => {
  const unplaced = { threw: 'KernelCheckUnplacedError' }
  for (const op of ['kernel-behaviour', 'kernel-stale'])
    assert.equal(none[op]!.threw, unplaced.threw, op)
  assert.equal(none['repro-gate']!.kind, 'fault')
  assert.equal(none['kernel-packet']!.kind, 'unavailable')
  assert.equal(none['lease-caller-gap']!.kind, 'unavailable')
  assert.equal(none.requires!.kind, 'unreadable')
  for (const op of ['test-reach', 'kernel-tests', 'bl-debt', 'adt-debt'])
    assert.equal(none[op]!.kind, 'no_verdict', op)
  for (const op of ['turn0', 'signoff-digest'])
    assert.match(String(none[op]!.message), /infrastructure/, op)
  assert.equal((none['oxfmt-fix']!.r as { at: string }).at, 'infrastructure')
  assert.equal(none['oxfmt-fix']!.written, '')
})
