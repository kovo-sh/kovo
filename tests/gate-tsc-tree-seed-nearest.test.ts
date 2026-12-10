/**
 * Rung-1 (<5s) real-process guards for the tsc seed precedence (`scripts/lib/gate-tsc-tree-seed.sh`
 * `tsc_seed_select`, sourced by a bash harness exactly as worker-gate.sh does, with the real
 * `scripts/lib/tsc-seed.mts` installer, real git history, and the shipped seed + `.sha` stamp staged by the real
 * `scripts/lib/remote-tsc-seed.mts` stageTscSeeds):
 *   - an exact base-tree seed beats any ancestor, from the node store or the stamped shipped seed;
 *   - between ancestors the closer one wins across sources (a tie prefers the node's own seed);
 *   - a shipped seed without a stamp, or whose lock hash differs from this checkout's node_modules, is never ranked;
 *   - a rejected nearest seed falls back to the next candidate; with none the selection misses;
 *   - the node's own stamped main seed ($TSC_CACHE_FILE) is ranked too (`exact-main` / `ancestor-main`); a main seed
 *     whose stamp lacks or mismatches the lock hash is not exact;
 *   - tsc_seed_publish_stamped (worker-gate's local gate-cache / main-seed publish) writes a rankable stamp;
 *   - worker-gate's tsc_prepare_buildinfo prints exactly one `typecheck: seed=` line per gate.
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
import { stageTscSeeds } from '../scripts/lib/remote-tsc-seed.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const TREE_SEED_SH = join(ROOT, 'scripts/lib/gate-tsc-tree-seed.sh')
const TSC_SEED = join(ROOT, 'scripts/lib/tsc-seed.mts')
const GATE_SH = readFileSync(join(ROOT, 'scripts/worker-gate.sh'), 'utf8')
/** worker-gate.sh's real tsc seed section (buildinfo validity .. tsc_prepare_buildinfo), evaluated verbatim. */
const GATE_SEED_SECTION = GATE_SH.slice(
  GATE_SH.indexOf('tsc_buildinfo_valid() {'),
  GATE_SH.indexOf('run_typecheck_incremental() {'),
)
/** worker-gate.sh's real tsc_publish_buildinfo, evaluated verbatim. */
const GATE_PUBLISH_FN = GATE_SH.slice(
  GATE_SH.indexOf('tsc_publish_buildinfo() {'),
  GATE_SH.indexOf('\n}\n', GATE_SH.indexOf('tsc_publish_buildinfo() {')) + 3,
)

function put(path: string, content: string) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content)
}

type Outcome = { status: number | null; output: string; marker: string | null; kind: string }

/** Fixture repo with a 4-commit first-parent history c0..c3, a node tree-seed store, and a shipped-seed dir. */
function fixture(t: TestContext) {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const dir = realpathSync(mkdtempSync(join(base, 'tsc-seed-precedence-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  put(join(repo, 'node_modules/typescript/package.json'), JSON.stringify({ version: '5.9.3' }))
  put(join(repo, 'node_modules/.package-lock.json'), '{"lockfileVersion":3,"nm":1}\n')
  put(join(repo, 'worker/node_modules/.package-lock.json'), '{"lockfileVersion":3,"wnm":1}\n')
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  put(join(repo, '.gitignore'), 'node_modules/\n/.kovo/\n')
  const commits: string[] = []
  for (let i = 0; i < 4; i++) {
    put(join(repo, 'source.ts'), `export const value = ${i}\n`)
    git('add', '-A')
    git('-c', 'user.name=Gate', '-c', 'user.email=gate@example.com', 'commit', '-qm', `c${i}`)
    commits.push(git('rev-parse', 'HEAD'))
  }
  const nodeCache = join(dir, 'node-cache')
  const hostCache = join(dir, 'host-cache')
  const shipDir = join(dir, 'ship')
  mkdirSync(shipDir, { recursive: true })
  const shipped = join(shipDir, 'seed-tsc.tsbuildinfo')
  const treeOf = (rev: string) => git('rev-parse', `${rev}^{tree}`)
  const publish = (to: string, marker: string, sha?: string) => {
    const from = join(repo, '.kovo/pub.tsbuildinfo')
    put(from, JSON.stringify({ version: '5.9.3', fileNames: ['../source.ts'], marker }))
    const shaArgs = sha ? ['--sha', sha] : []
    execFileSync('node', [
      TSC_SEED,
      'publish',
      '--root',
      repo,
      '--from',
      from,
      '--to',
      to,
      ...shaArgs,
    ])
  }
  /** A green gate on this node published `rev`'s tree into the node store. */
  const seedLocal = (rev: string, marker: string) => {
    const to = join(nodeCache, 'gate-tsc-trees', `${treeOf(rev)}.tsbuildinfo`)
    publish(to, marker)
    return to
  }
  /** The coordinator's main seed for `rev` (stamped unless `stamped: false`), staged exactly as it is shipped. */
  const ship = (rev: string, marker: string, stamped = true) => {
    publish(join(hostCache, 'main.tsbuildinfo'), marker, stamped ? rev : undefined)
    const r = stageTscSeeds(shipDir, { KOVO_TSC_CACHE_DIR: hostCache })
    assert.deepEqual(
      r.staged.map(s => [s.slot, s.stamped]),
      [['main', stamped]],
    )
    return shipped
  }
  const run = (baseRef: string, script: string): Outcome => {
    const harness = [
      'set -u',
      `ROOT=${JSON.stringify(repo)}`,
      `TSC_CACHE_DIR=${JSON.stringify(nodeCache)}`,
      `TSC_CACHE_FILE=${JSON.stringify(join(nodeCache, 'main.tsbuildinfo'))}`,
      `TSC_GATE_CACHE_FILE=${JSON.stringify(shipped)}`,
      'TSC_LOCAL_BUILDINFO="$ROOT/.kovo/tsc.tsbuildinfo"',
      `TSC_SEED_MTS=${JSON.stringify(TSC_SEED)}`,
      'TSC_SEEDED=0',
      'fixture_ships() { return 0; }',
      GATE_PUBLISH_FN,
      `source ${JSON.stringify(TREE_SEED_SH)}`,
      script,
    ].join('\n')
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      KOVO_GATE_BASE_REF: baseRef,
      KOVO_POOL_OFF: '1',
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
    const kind = /^kind=(.*)$/m.exec(r.stdout)?.[1] ?? ''
    return { status: r.status, output: `${r.stdout}${r.stderr}`, marker, kind }
  }
  const select = (baseRef: string) =>
    run(
      baseRef,
      [
        `tsc_seed_buildinfo() { node ${JSON.stringify(TSC_SEED)} install --root "$ROOT" --local "$TSC_LOCAL_BUILDINFO" "$1" >/dev/null; }`,
        'tsc_seed_select; rc=$?',
        'echo "kind=${TSC_SEED_KIND:-}:${TSC_SEED_DIST:-}:${TSC_SEED_TREE:-}"',
        'exit $rc',
      ].join('\n'),
    )
  const prepare = (baseRef: string) => run(baseRef, `${GATE_SEED_SECTION}\ntsc_prepare_buildinfo`)
  const mainSeed = join(nodeCache, 'main.tsbuildinfo')
  /** A green gate on this node published `rev` via the real tsc_seed_publish_stamped into `to`. */
  const publishStamped = (to: string, rev: string, marker: string) => {
    put(
      join(repo, '.kovo/tsc.tsbuildinfo'),
      JSON.stringify({ version: '5.9.3', fileNames: ['../source.ts'], marker }),
    )
    const r = run(rev, `tsc_seed_publish_stamped ${JSON.stringify(to)} ${rev}`)
    assert.equal(r.status, 0, r.output)
    rmSync(join(repo, '.kovo/tsc.tsbuildinfo'), { force: true })
  }
  return {
    commits,
    seedLocal,
    ship,
    select,
    prepare,
    treeOf,
    shipped,
    mainSeed,
    publish,
    publishStamped,
  }
}

test('exact local beats an ancestor local seed', t => {
  const { commits, seedLocal, select, treeOf } = fixture(t)
  seedLocal(commits[2]!, 'parent')
  seedLocal(commits[3]!, 'exact')
  const r = select(commits[3]!)
  assert.equal(r.status, 0, r.output)
  assert.equal(r.marker, 'exact')
  assert.equal(r.kind, `exact-local:0:${treeOf(commits[3]!)}`)
})

test('an exact stamped shipped seed beats an ancestor local seed', t => {
  const { commits, seedLocal, ship, select } = fixture(t)
  seedLocal(commits[2]!, 'local-parent')
  ship(commits[3]!, 'shipped-exact')
  const r = select(commits[3]!)
  assert.equal(r.status, 0, r.output)
  assert.equal(r.marker, 'shipped-exact')
  assert.match(r.kind, /^exact-shipped:0:/)
})

test('the closer ancestor wins between sources; an exact tie prefers the node seed', t => {
  const { commits, seedLocal, ship, select } = fixture(t)
  seedLocal(commits[0]!, 'local-far')
  ship(commits[2]!, 'shipped-near')
  let r = select(commits[3]!)
  assert.equal(r.marker, 'shipped-near', r.output)
  assert.match(r.kind, /^ancestor-shipped:1:/)
  seedLocal(commits[2]!, 'local-near')
  ship(commits[0]!, 'shipped-far')
  r = select(commits[3]!)
  assert.equal(r.marker, 'local-near', r.output)
  assert.match(r.kind, /^ancestor-local:1:/)
  seedLocal(commits[3]!, 'local-exact')
  ship(commits[3]!, 'shipped-exact')
  r = select(commits[3]!)
  assert.equal(r.marker, 'local-exact', r.output)
  assert.match(r.kind, /^exact-local:0:/)
})

test('a shipped seed without a stamp is never ranked (below exact local; unranked alone)', t => {
  const { commits, seedLocal, ship, select } = fixture(t)
  ship(commits[3]!, 'shipped-unstamped', false)
  let r = select(commits[3]!)
  assert.equal(r.status, 1, r.output)
  assert.equal(r.marker, null)
  seedLocal(commits[3]!, 'local-exact')
  r = select(commits[3]!)
  assert.equal(r.marker, 'local-exact', r.output)
  assert.match(r.kind, /^exact-local:0:/)
})

test('a lock-hash mismatch makes the shipped seed non-exact', t => {
  const { commits, seedLocal, ship, select, shipped } = fixture(t)
  ship(commits[3]!, 'shipped-exact')
  const stamp = readFileSync(`${shipped}.sha`, 'utf8')
  assert.match(stamp, /^[0-9a-f]{40}\nlock=[0-9a-f]{64}\n$/)
  writeFileSync(`${shipped}.sha`, stamp.replace(/lock=.*/, `lock=${'0'.repeat(64)}`))
  seedLocal(commits[1]!, 'local-ancestor')
  const r = select(commits[3]!)
  assert.equal(r.marker, 'local-ancestor', r.output)
  assert.match(r.kind, /^ancestor-local:2:/)
  assert.match(r.output, /shipped seed lock hash differs from this checkout \(non-exact\)/)
})

test('a rejected nearest seed falls back to the next candidate; none misses', t => {
  const { commits, seedLocal, select } = fixture(t)
  assert.equal(select(commits[3]!).status, 1)
  seedLocal(commits[0]!, 'oldest')
  const nearest = seedLocal(commits[2]!, 'nearest')
  writeFileSync(nearest, readFileSync(nearest, 'utf8').replace('nearest', 'tampered')) // origin_stale
  const r = select(commits[3]!)
  assert.equal(r.marker, 'oldest', r.output)
  assert.match(r.kind, /^ancestor-local:3:/)
  assert.match(r.output, /local seed for tree [0-9a-f]{12} rejected; trying the next candidate/)
})

test('tsc_prepare_buildinfo prints exactly one seed line (ranked, unranked gate cache, cold)', t => {
  const { commits, ship, prepare } = fixture(t)
  const lines = (o: Outcome) => o.output.split('\n').filter(l => l.startsWith('typecheck: seed='))
  let r = prepare(commits[3]!)
  assert.deepEqual(lines(r), ['typecheck: seed=cold distance=-1 tree=-'], r.output)
  ship(commits[3]!, 'shipped-unstamped', false)
  r = prepare(commits[3]!)
  assert.deepEqual(lines(r), ['typecheck: seed=gate-cache distance=-1 tree=-'], r.output)
  ship(commits[2]!, 'shipped-parent')
  r = prepare(commits[3]!)
  assert.equal(r.marker, 'shipped-parent')
  assert.equal(lines(r).length, 1, r.output)
  assert.match(lines(r)[0]!, /^typecheck: seed=ancestor-shipped distance=1 tree=[0-9a-f]{12}$/)
})

test('a stamped main seed at the exact base beats an ancestor tree-store seed', t => {
  const { commits, seedLocal, select, publishStamped, mainSeed, treeOf } = fixture(t)
  seedLocal(commits[2]!, 'local-parent')
  publishStamped(mainSeed, commits[3]!, 'main-exact')
  const r = select(commits[3]!)
  assert.equal(r.status, 0, r.output)
  assert.equal(r.marker, 'main-exact')
  assert.equal(r.kind, `exact-main:0:${treeOf(commits[3]!)}`)
})

test('a distance tie prefers the tree store over the main seed; an ancestor main seed is ranked by distance', t => {
  const { commits, seedLocal, select, publishStamped, mainSeed } = fixture(t)
  seedLocal(commits[0]!, 'local-far')
  publishStamped(mainSeed, commits[2]!, 'main-near')
  let r = select(commits[3]!)
  assert.equal(r.marker, 'main-near', r.output)
  assert.match(r.kind, /^ancestor-main:1:/)
  seedLocal(commits[2]!, 'local-near')
  r = select(commits[3]!)
  assert.equal(r.marker, 'local-near', r.output)
  assert.match(r.kind, /^ancestor-local:1:/)
})

test('a main seed with a mismatched or missing lock hash is not exact', t => {
  const { commits, seedLocal, select, publishStamped, publish, mainSeed } = fixture(t)
  publishStamped(mainSeed, commits[3]!, 'main-exact')
  const stamp = readFileSync(`${mainSeed}.sha`, 'utf8')
  writeFileSync(`${mainSeed}.sha`, stamp.replace(/lock=.*/, `lock=${'0'.repeat(64)}`))
  seedLocal(commits[1]!, 'local-ancestor')
  let r = select(commits[3]!)
  assert.equal(r.marker, 'local-ancestor', r.output)
  assert.match(r.kind, /^ancestor-local:2:/)
  assert.match(r.output, /main seed lock hash differs from this checkout \(non-exact\)/)
  publish(mainSeed, 'main-no-lock', commits[3]!) // a commit-only stamp (no `lock=` line)
  assert.equal(readFileSync(`${mainSeed}.sha`, 'utf8'), `${commits[3]!}\n`)
  r = select(commits[3]!)
  assert.equal(r.marker, 'local-ancestor', r.output)
  assert.match(r.kind, /^ancestor-local:2:/)
})

test('a locally published gate cache gets a rankable stamp', t => {
  const { commits, select, publishStamped, shipped } = fixture(t)
  publishStamped(shipped, commits[3]!, 'gate-cache')
  assert.match(
    readFileSync(`${shipped}.sha`, 'utf8'),
    new RegExp(`^${commits[3]!}\\nlock=[0-9a-f]{64}\\n$`),
  )
  const r = select(commits[3]!)
  assert.equal(r.marker, 'gate-cache', r.output)
  assert.match(r.kind, /^exact-shipped:0:/)
})

test('tsc_prepare_buildinfo prints one seed line for a ranked main seed', t => {
  const { commits, prepare, publishStamped, mainSeed } = fixture(t)
  publishStamped(mainSeed, commits[3]!, 'main-exact')
  const r = prepare(commits[3]!)
  const lines = r.output.split('\n').filter(l => l.startsWith('typecheck: seed='))
  assert.equal(r.marker, 'main-exact', r.output)
  assert.equal(lines.length, 1, r.output)
  assert.match(lines[0]!, /^typecheck: seed=exact-main distance=0 tree=[0-9a-f]{12}$/)
})
