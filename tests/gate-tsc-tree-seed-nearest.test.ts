/**
 * Rung-1 (<5s) real-process guards for `scripts/lib/gate-tsc-tree-seed.sh` `tsc_tree_seed_install` (sourced by a bash
 * harness exactly as worker-gate.sh does, with the real `scripts/lib/tsc-seed.mts` installer and real git history):
 *   - an exact base-tree seed is installed and logged as `seeded from base tree`;
 *   - an exact miss installs the NEAREST seeded first-parent ancestor tree (not an older one, not an unrelated newer
 *     one) and logs `seeded from nearest tree <12> (ancestor distance N)`;
 *   - a rejected nearest seed falls back to the next seeded ancestor;
 *   - with no ancestor seed the install misses (exit 1, the gate's seed chain then runs tsc cold), installing nothing.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const TREE_SEED_SH = join(ROOT, 'scripts/lib/gate-tsc-tree-seed.sh')
const TSC_SEED = join(ROOT, 'scripts/lib/tsc-seed.mts')

function put(path: string, content: string) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content)
}

/** Fixture repo with a 4-commit first-parent history c0..c3 plus a side commit off c3, and a seed cache dir. */
function fixture(t: TestContext) {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const dir = realpathSync(mkdtempSync(join(base, 'tree-seed-nearest-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  put(join(repo, 'node_modules/typescript/package.json'), JSON.stringify({ version: '5.9.3' }))
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  put(join(repo, '.gitignore'), '/node_modules/\n/.kovo/\n')
  const commits: string[] = []
  for (let i = 0; i < 4; i++) {
    put(join(repo, 'source.ts'), `export const value = ${i}\n`)
    git('add', '-A')
    git('-c', 'user.name=Gate', '-c', 'user.email=gate@example.com', 'commit', '-qm', `c${i}`)
    commits.push(git('rev-parse', 'HEAD'))
  }
  git('checkout', '-q', '-b', 'side')
  put(join(repo, 'side.ts'), 'export const side = 1\n')
  git('add', '-A')
  git('-c', 'user.name=Gate', '-c', 'user.email=gate@example.com', 'commit', '-qm', 'side')
  const side = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  const cacheDir = join(dir, 'tsc-cache')
  const treeOf = (rev: string) => git('rev-parse', `${rev}^{tree}`)
  /** Publish a seed for `rev`'s tree exactly as a green gate on this node would (real `.origin.json` sidecar). */
  const seed = (rev: string, marker: string) => {
    const from = join(repo, '.kovo/pub.tsbuildinfo')
    put(from, JSON.stringify({ version: '5.9.3', fileNames: ['../source.ts'], marker }))
    const to = join(cacheDir, 'gate-tsc-trees', `${treeOf(rev)}.tsbuildinfo`)
    execFileSync('node', [TSC_SEED, 'publish', '--root', repo, '--from', from, '--to', to])
    return to
  }
  const install = (baseRef: string) => {
    const harness = [
      'set -u',
      `ROOT=${JSON.stringify(repo)}`,
      'TSC_LOCAL_BUILDINFO="$ROOT/.kovo/tsc.tsbuildinfo"',
      `tsc_seed_buildinfo() { node ${JSON.stringify(TSC_SEED)} install --root "$ROOT" --local "$TSC_LOCAL_BUILDINFO" "$1" >/dev/null; }`,
      `source ${JSON.stringify(TREE_SEED_SH)}`,
      'tsc_tree_seed_install',
    ].join('\n')
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      TSC_CACHE_DIR: cacheDir,
      KOVO_GATE_BASE_REF: baseRef,
    }
    delete env.NODE_TEST_CONTEXT
    const r = spawnSync('bash', ['-c', harness], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: 4_000,
    })
    if (r.error) throw r.error
    const local = join(repo, '.kovo/tsc.tsbuildinfo')
    const marker = existsSync(local) ? JSON.parse(readFileSync(local, 'utf8')).marker : null
    return { status: r.status, output: `${r.stdout}${r.stderr}`, marker }
  }
  return { commits, side, seed, install, treeOf }
}

test('exact base-tree seed is installed', t => {
  const { commits, seed, install, treeOf } = fixture(t)
  seed(commits[3]!, 'exact')
  seed(commits[2]!, 'parent')
  const r = install(commits[3]!)
  assert.equal(r.status, 0, r.output)
  assert.equal(r.marker, 'exact')
  assert.match(r.output, new RegExp(`seeded from base tree ${treeOf(commits[3]!).slice(0, 12)}`))
})

test('exact miss installs the nearest seeded first-parent ancestor, not an older or unrelated seed', t => {
  const { commits, side, seed, install, treeOf } = fixture(t)
  seed(commits[0]!, 'oldest')
  seed(commits[1]!, 'nearest')
  seed(side, 'unrelated-newer')
  const r = install(commits[3]!)
  assert.equal(r.status, 0, r.output)
  assert.equal(r.marker, 'nearest')
  const tree = treeOf(commits[1]!).slice(0, 12)
  assert.match(r.output, new RegExp(`seeded from nearest tree ${tree} \\(ancestor distance 2\\)`))
})

test('a rejected nearest seed falls back to the next seeded ancestor', t => {
  const { commits, seed, install } = fixture(t)
  seed(commits[0]!, 'oldest')
  const nearest = seed(commits[2]!, 'nearest')
  writeFileSync(nearest, readFileSync(nearest, 'utf8').replace('nearest', 'tampered')) // origin_stale
  const r = install(commits[3]!)
  assert.equal(r.status, 0, r.output)
  assert.equal(r.marker, 'oldest')
  assert.match(r.output, /rejected; trying the next ancestor/)
  assert.match(r.output, /\(ancestor distance 3\)/)
})

test('no ancestor seed misses (the gate then runs tsc cold) and installs nothing', t => {
  const { commits, side, seed, install } = fixture(t)
  seed(side, 'unrelated-newer')
  const r = install(commits[3]!)
  assert.equal(r.status, 1, r.output)
  assert.equal(r.marker, null)
  assert.match(
    r.output,
    /no tree seed for base [0-9a-f]{12} \(cache miss; continuing the seed chain\)/,
  )
})
