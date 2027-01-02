/**
 * Which Docker suites a diff runs, asked on a host without `node_modules` (the merge host): the real picker gets the answer of
 * a pool node, equal to that of a checkout with the packages, and without one it gives no answer, never "no suite". Real
 * scripts, real git, real parser; only the pool scheduler is replaced, at its process edge.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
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
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(import.meta.dirname, '..')
const root = realpathSync(mkdtempSync(join(tmpdir(), 'suite-pick-host-')))
after(() => rmSync(root, { recursive: true, force: true }))
const host = join(root, 'host')
/** The checkout with the packages: a developer's, and the pool node's. */
const node = join(root, 'node')
const env = hermeticHostEnv(root, { NODE_COMPILE_CACHE: join(root, 'compiled') })
const git = (cwd: string, ...args: string[]): string => {
  const id = ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
  return execFileSync('git', ['-C', cwd, ...id, ...args], { env, encoding: 'utf8' }).trim()
}

const LOADER = 'tests/loader-docker.test.ts'
const FIDELITY = 'tests/docker-boundary-fidelity.test.ts'
const WIPE = 'tests/attorney-sandbox-wipe-docker.test.ts'
/** In the place of `pool-scheduler.mjs`: a command for a node runs in `node`; NODE_DOWN = no node answers. */
const SCHEDULER = `import { spawnSync } from 'node:child_process'
export * from './pool-scheduler-real.mjs'
function main(args) {
  if (process.env.NODE_DOWN) return { status: 1, stderr: 'no node answers', stdout: '' }
  if (args[0] === 'pick')
    return { status: 0, stderr: '', stdout: JSON.stringify({ action: 'place', node: 'n1', host: 'n1' }) }
  if (args[0] !== 'remote-exec') return { status: 0, stderr: '', stdout: '{}' }
  const env = { ...process.env, KOVO_POOL_REMOTE: '1' }
  const cmd = args[args.indexOf('--cmd') + 1]
  const r = spawnSync('sh', ['-c', cmd], { cwd: ${JSON.stringify(node)}, env, encoding: 'utf8' })
  return { status: r.status ?? 1, stderr: r.stderr + r.stdout, stdout: '{}' }
}
if (import.meta.main) {
  const { status, stderr, stdout } = main(process.argv.slice(2))
  process.stderr.write(stderr)
  process.stdout.write(stdout)
  process.exitCode = status
}
`

for (const dir of ['scripts', 'src/server/core', 'src/server/interlock', 'package.json'])
  cpSync(join(ROOT, dir), join(host, dir), { recursive: true })
cpSync(join(ROOT, 'scripts/pool-scheduler.mjs'), join(host, 'scripts/pool-scheduler-real.mjs'))
const files = {
  '.gitignore': 'node_modules\n',
  'scripts/pool-scheduler.mjs': SCHEDULER,
  // What it loads takes the parser to tell.
  [LOADER]: `/**\n * @landing-docker-images x:1\n */
import { join, resolve } from 'node:path'
const SRC = resolve(import.meta.dirname, '..', 'app')
const load = (file: string) => import(join(SRC, file))
await load('copy.mjs')
`,
  'app/copy.mjs': '',
  [FIDELITY]: '',
  [WIPE]: '',
}
for (const [file, text] of Object.entries(files)) {
  mkdirSync(dirname(join(host, file)), { recursive: true })
  writeFileSync(join(host, file), text)
}
git(host, 'init', '-q', '-b', 'main')
// The pool serves only a repository that holds the first commit of this one.
const objects = git(ROOT, 'rev-parse', '--path-format=absolute', '--git-path', 'objects')
writeFileSync(join(host, '.git/objects/info/alternates'), `${objects}\n`)
git(host, 'add', '-A')
git(host, 'commit', '-qm', 'main')
const tip = git(host, 'rev-parse', 'HEAD')
git(root, 'clone', '-q', '--shared', host, node)
symlinkSync(realpathSync(join(ROOT, 'node_modules')), join(node, 'node_modules'))

const PARKED = JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'n1'] })
function pick(
  checkout: string,
  changed: readonly string[],
  extra: Record<string, string>,
  at = tip,
) {
  const argv = [join(checkout, 'scripts/lib/docker-suite-pick.mts'), '--repo', checkout]
  argv.push('--boundary', FIDELITY, '--pool', WIPE, '--base', at, '--tip', at)
  return spawnSync(process.execPath, argv, {
    input: changed.join('\n'),
    encoding: 'utf8',
    env: { ...env, ...extra },
  })
}

test('a host without packages gets the answer of a pool node', () => {
  assert.ok(!existsSync(join(host, 'node_modules')))
  for (const [changed, row] of [
    ['docs/a.md', ''],
    ['app/copy.mjs', `tagged\t${LOADER}\tx:1\tapp/copy.mjs\n`],
  ] as const) {
    const asked = pick(host, [changed], { KOVO_COMPUTE_POOL: PARKED })
    assert.deepEqual([asked.status, asked.stdout], [0, row], asked.stderr)
    const here = pick(node, [changed], { KOVO_POOL_REMOTE: '1' })
    assert.deepEqual([here.status, here.stdout], [0, row], here.stderr)
  }
})

test('a parked host with packages answers itself: no node is asked', () => {
  const r = pick(node, ['app/copy.mjs'], { KOVO_COMPUTE_POOL: PARKED, NODE_DOWN: '1' })
  assert.deepEqual([r.status, r.stdout], [0, `tagged\t${LOADER}\tx:1\tapp/copy.mjs\n`], r.stderr)
})

test('the refusal of a lab fork diff without a tagged suite keeps its own exit', () => {
  git(host, 'rm', '-q', LOADER)
  git(host, 'commit', '-qm', 'untagged')
  const none = git(host, 'rev-parse', 'HEAD')
  git(host, 'reset', '-q', '--hard', tip)
  git(node, 'fetch', '-q', host, none)
  const r = pick(host, ['src/server/lab-runner.ts'], { KOVO_COMPUTE_POOL: PARKED }, none)
  assert.deepEqual([r.status, r.stdout], [3, ''], r.stderr)
})

test('without an answer of a node there is none here: not "no suite", and not the refusal', () => {
  const r = pick(host, ['docs/a.md'], { KOVO_COMPUTE_POOL: PARKED, NODE_DOWN: '1' })
  assert.deepEqual([r.status, r.stdout], [1, ''], r.stderr)
  assert.match(r.stderr, /docker-suite-pick: /)
})
