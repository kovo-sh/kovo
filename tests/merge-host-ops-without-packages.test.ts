/**
 * The operations that parse or replay, asked for from a checkout without `node_modules` (the merge host): a pool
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
const nodes = ['n0', 'n1', 'n2', 'n3'].map(d => join(root, d))
const env = hermeticHostEnv(root, {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  // The parser is compiled once, not by every child.
  NODE_COMPILE_CACHE: join(root, 'compile-cache'),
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

/** `host`: this code, no packages. */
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
    'src/table.ts': "export const table = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j']\n",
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
    'tests/parked.test.ts': "import test from 'node:test'\n\ntest.todo('later')\n",
  })
  const head = commit('head')
  git(host, 'checkout', '-q', 'side')
  write({ [KERNEL]: 'export const confirms = (status: number): boolean => status === 201\n' })
  commit('side')
  // The host stands on main, and main's code is what a pool node answers with.
  git(host, 'checkout', '-q', 'main')
  return { base, head }
}
const run = promisify(execFile)
/** `dir`, now a clone of `host` with this checkout's packages. */
async function clone(dir: string): Promise<string> {
  await run('git', ['-C', root, 'clone', '-q', '--shared', host, dir], { env })
  await run('git', ['-C', dir, 'branch', '-f', 'side', 'origin/side'], { env })
  symlinkSync(realpathSync(join(REPO, 'node_modules')), join(dir, 'node_modules'))
  return dir
}

/** A repository the stale-script sweep reads: a script no one calls, one loaded by directory, one under a shared test. */
function sweptRepo(): void {
  const files = {
    'scripts/idle.mts': "import { argv } from 'node:process'\nconsole.log(argv.length)\n",
    'scripts/plugins/a.mts': 'export const a = 1\n',
    'scripts/tested.mts': 'export const t = 1\n',
    'src/live.ts': 'export const live = 1\n',
    'src/load.ts':
      "import { readdirSync } from 'node:fs'\nfor (const f of readdirSync('scripts/plugins')) await import(f)\n",
    'tests/t.test.ts': "import '../scripts/tested.mts'\nimport '../src/live.ts'\n",
  }
  const swept = join(root, 'swept')
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(dirname(join(swept, file)), { recursive: true })
    writeFileSync(join(swept, file), text)
  }
  git(swept, 'init', '-q', '-b', 'main')
  git(swept, 'add', '-A')
  git(swept, 'commit', '-qm', 'swept')
}

sweptRepo()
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
  const { stdout } = await run(process.execPath, args, {
    cwd: checkout,
    env: { ...env, KOVO_CACHE_DIR: cache, ...extra },
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  return JSON.parse(stdout.replaceAll(checkout, '<repo>')) as Answers
}

const parked = { KOVO_COMPUTE_POOL: PARKED }
// Every operation is independent of the others, so each checkout answers its share as soon as it stands.
const inShards = async (of: number, one: (shard: string, i: number) => Promise<Answers>) =>
  Object.assign(
    {},
    ...(await Promise.all(Array.from({ length: of }, (_, i) => one(`${i}/${of}`, i)))),
  )
const developer = clone(dev)
const [here, none, remote]: Answers[] = await Promise.all([
  inShards(2, async s => ask(await developer, 'none', s, { KOVO_POOL_REMOTE: '1' })),
  ask(host, 'none', '0/1', parked),
  inShards(nodes.length, async (s, i) => ask(host, await clone(nodes[i]!), s, parked)),
])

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
  assert.deepEqual(here['file-kinds'], ['data-table', 'code-module'])
  const swept = here['stale-sweep'] as unknown as { path: string; caller: string; at: number }[]
  assert.deepEqual(
    swept.map(s => [s.path, s.caller, s.at]),
    [
      ['scripts/idle.mts', null, 1],
      ['scripts/plugins/a.mts', 'directory swept:src/load.ts', 0],
      ['scripts/tested.mts', 'shared test swept:tests/t.test.ts', 0],
    ],
  )
  assert.match(JSON.stringify(here['signoff-digest']), /tests\/parked\.test\.ts/)
})

test('with no node free every operation is a typed no verdict: a kernel check throws, nothing reads as clean', () => {
  const unplaced = { threw: 'KernelCheckUnplacedError' }
  for (const op of ['kernel-behaviour', 'kernel-stale'])
    assert.equal(none[op]!.threw, unplaced.threw, op)
  assert.equal(none['repro-gate']!.kind, 'fault')
  assert.equal(none['kernel-packet']!.kind, 'unavailable')
  assert.equal(none['lease-caller-gap']!.kind, 'unavailable')
  assert.deepEqual([none.requires!.kind, none.requires!.cause], ['no_verdict', 'capacity'])
  for (const op of ['test-reach', 'kernel-tests', 'bl-debt', 'adt-debt', 'file-kinds'])
    assert.equal(none[op]!.kind, 'no_verdict', op)
  for (const op of ['turn0', 'signoff-digest'])
    assert.match(String(none[op]!.message), /infrastructure/, op)
  assert.match(String(none['stale-sweep']!.message), /no verdict \(infrastructure\)/)
})
