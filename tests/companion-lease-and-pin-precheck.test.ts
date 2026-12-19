/**
 * VELOCITY-3X-LEVERS a: pre-dispatch companion lease expansion (kovo-dispatch-dag-lease.mjs) and the mechanical pin
 * pre-check of the default pre-enqueue scope (pre-enqueue-check.mts `testScope`).
 * - A leased implement node that edits an oracle spec / kernel oracle / kernel invariant, or adds a kernel oracle,
 *   gets its free companion pin / registry files appended to its lease before spawn (COMPANION_LEASE_PRE_DISPATCH_ADDED).
 * - A companion another active registry worker or a sibling DAG node holds is refused (…_SKIPPED reason=held), and
 *   an unreadable registry admits nothing.
 * - Real process: `kovo-dispatch.mjs --dag --dry-run` prints the expanded lease; the real pre-enqueue check runs the
 *   matching mechanical pin suites under a `mechanical-pin:` selection.
 */
import { after, describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { PASSING_TEST, preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

type Rec = Record<string, any>
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const lease = await load('scripts/lib/kovo-dispatch-dag-lease.mjs')

const SPEC_PIN = 'tests/oracle-spec-registry-split-parity.test.ts'
const CENSUS = 'tests/outcome-enabling-site-census.test.ts'
const LATTICE = 'tests/verification-lead-lattice-and-admission.test.ts'
const PATH_PARITY = 'tests/path-parity.test.ts'
const REJECT_REGISTRY = 'src/server/verify/leads/reject-codes/registry.ts'
const REJECT_LATTICE = 'src/server/verify/leads/reject-lattice.ts'
const EXISTING_ORACLE = 'src/server/kernel/oracles/existing-oracle.ts'
const SPEC = 'src/server/verify/coding-prove/oracle-spec-rows.ts'
const COMPANIONS = [SPEC_PIN, CENSUS, LATTICE, REJECT_REGISTRY, REJECT_LATTICE]

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function repoFixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-companion-lease-')))
  roots.push(root)
  const repo = join(root, 'repo')
  const git = (cwd: string, ...a: string[]) =>
    execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    })
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  for (const f of [...COMPANIONS, EXISTING_ORACLE, SPEC, 'README.md']) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), 'export {}\n')
  }
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const state = join(root, 'state')
  mkdirSync(state)
  const env = { ...process.env, KOVO_STATE_DIR: state }
  /** An active registry worker in its own worktree of this repository that touched `files`. */
  const holder = (key: string, files: string[]) => {
    const wt = join(root, `wt-${key}`)
    git(repo, 'worktree', 'add', '-q', '-b', `agents/${key}`, wt, 'main')
    for (const f of files) writeFileSync(join(wt, f), 'export const held = 1\n')
    const workers = {
      [key]: { status: 'running', pid: process.pid, worktree: wt, mode: 'implement', stream: key },
    }
    writeFileSync(join(state, 'worker-registry.json'), JSON.stringify({ version: 1, workers }))
  }
  return { root, repo, env, state, holder }
}

const node = (id: string, globs: string[]) => ({
  id,
  dependsOn: [],
  lease: globs,
  job: { mode: 'implement', stream: id },
})

function expand(fx: ReturnType<typeof repoFixture>, nodes: Rec[]) {
  const lines: string[] = []
  const say = (l: string) => lines.push(l)
  const out = lease.orderConcurrentLeases(nodes, Error, {
    repoRoot: fx.repo,
    env: fx.env,
    say,
  })
  return { out: out as Rec[], lines }
}

describe('pre-dispatch companion lease expansion', () => {
  test('free companions are appended per trigger; input nodes stay untouched', () => {
    const fx = repoFixture()
    const nodes = [
      node('spec', [SPEC]),
      node('edit-oracle', [EXISTING_ORACLE]),
      node('new-oracle', ['src/server/kernel/oracles/brand-new.ts']),
    ]
    // A sibling editing an existing oracle and one adding a new one both want the census pin: one writer per file.
    const { out, lines } = expand(fx, nodes)
    assert.deepEqual(out[0].lease, [SPEC, SPEC_PIN])
    assert.deepEqual(out[1].lease, [EXISTING_ORACLE, CENSUS])
    assert.deepEqual(out[2].lease, [
      'src/server/kernel/oracles/brand-new.ts',
      REJECT_REGISTRY,
      REJECT_LATTICE,
      LATTICE,
    ])
    assert.deepEqual(nodes[0].lease, [SPEC])
    assert.ok(
      lines.includes(
        `[kovo-dispatch] COMPANION_LEASE_PRE_DISPATCH_ADDED job=spec files=${SPEC_PIN}`,
      ),
    )
    assert.ok(
      lines.some(l =>
        l.includes(`SKIPPED job=new-oracle files=${CENSUS} reason=held holders=edit-oracle`),
      ),
      lines.join('\n'),
    )
    // Idempotent: the expanded DAG still passes the disjointness check and admits nothing new.
    const again = expand(fx, out)
    assert.deepEqual(again.out, out)
    assert.ok(!again.lines.some(l => l.includes('_ADDED')), again.lines.join('\n'))
  })

  test('an existing oracle edit is not an add: no reject registry / lattice companions', () => {
    const fx = repoFixture()
    const { out } = expand(fx, [node('a', [EXISTING_ORACLE])])
    assert.deepEqual(out[0].lease, [EXISTING_ORACLE, CENSUS])
  })

  test('a companion another active registry worker holds is refused (lease isolation)', () => {
    const fx = repoFixture()
    fx.holder('other-job', [SPEC_PIN])
    const { out, lines } = expand(fx, [node('spec', [SPEC])])
    assert.deepEqual(out[0].lease, [SPEC])
    assert.ok(
      lines.some(l =>
        l.includes(
          `COMPANION_LEASE_PRE_DISPATCH_SKIPPED job=spec files=${SPEC_PIN} reason=held holders=other-job`,
        ),
      ),
      lines.join('\n'),
    )
  })

  test('a companion inside a sibling lease is refused; an unreadable registry admits nothing', () => {
    const fx = repoFixture()
    const sibling = node('pins', ['tests/oracle-spec-*.test.ts'])
    const held = expand(fx, [node('spec', [SPEC]), sibling])
    assert.deepEqual(held.out[0].lease, [SPEC])
    writeFileSync(join(fx.state, 'worker-registry.json'), '{not json')
    const broken = expand(fx, [node('spec', [SPEC])])
    assert.deepEqual(broken.out[0].lease, [SPEC])
    assert.ok(
      broken.lines.some(l => l.endsWith('reason=registry_unreadable')),
      broken.lines.join('\n'),
    )
  })

  test('real process: kovo-dispatch --dag --dry-run prints the expanded lease', () => {
    const fx = repoFixture()
    const brief = join(fx.root, 'brief.md')
    writeFileSync(
      brief,
      'Tighten the oracle spec rows and keep the registry split parity pin green.\n',
    )
    const dagFile = join(fx.root, 'dag.json')
    writeFileSync(
      dagFile,
      JSON.stringify([{ stream: 'spec-job', promptFile: brief, lease: [SPEC] }]),
    )
    const r = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs'),
        '--dag',
        dagFile,
        '--pool',
        'local',
        '--dry-run',
      ],
      {
        cwd: fx.repo,
        env: {
          ...fx.env,
          KOVO_GATE_STATE_DIR: fx.state,
          KOVO_WORKTREES_DIR: join(fx.root, 'worktrees'),
          HOME: fx.root,
          KOVO_POOL_OFF: '1',
          CI: '',
        },
        encoding: 'utf8',
        timeout: 20_000,
      },
    )
    const out = `${r.stdout}\n${r.stderr}`
    assert.equal(r.status, 0, out)
    assert.match(
      out,
      /COMPANION_LEASE_PRE_DISPATCH_ADDED job=spec-job files=tests\/oracle-spec-registry-split-parity/,
    )
    assert.ok(out.includes(`lease=${SPEC},${SPEC_PIN}`), out)
  })
})

describe(
  'pre-enqueue check runs the mechanical pin suites (real git + runner)',
  { concurrency: true },
  () => {
    /** Knobs over `hermeticHostEnv` (which drops ambient `KOVO_*`, so the default case runs the impacted tests). */
    const ENV: Record<string, string> = {
      KOVO_NO_FLAKE_RETRY: '1',
      KOVO_FAST_TEST_TIMINGS: '0',
      KOVO_PRE_ENQUEUE_STATIC_CHECKS: '0',
    }
    /** The opt-out: the floor suites run alone (`static-only` when there are none). */
    const STATIC_ONLY_ENV = { ...ENV, KOVO_PRE_ENQUEUE_RUN_TESTS: '0' }
    /**
     * `runPreEnqueueCheck` of `name` (one commit editing `file` on top of the pin suites), each case on its own fixture
     * repo. The check is synchronous (spawnSync all the way down), so it runs in a child node process (same function,
     * same `deps.env`) to let the cases overlap; the result comes back as JSON. The child and its `deps.env` share one
     * case-owned `hermeticHostEnv`: the nested fast-test runner otherwise queues on the host test-slot pool the parent
     * gate runner fills (and shares its scratch worktrees, state dir and tsc memo), timing the case out under load.
     */
    const check = async (
      t: TestContext,
      name: string,
      file: string,
      knobs: Record<string, string> = STATIC_ONLY_ENV,
    ) => {
      const repo = preEnqueueRepo()
      t.after(() => repo.dispose())
      const env = hermeticHostEnv(join(repo.root, 'host'), knobs)
      repo.commit(
        Object.fromEntries([SPEC_PIN, CENSUS, LATTICE, PATH_PARITY].map(p => [p, PASSING_TEST])),
        'pin suites',
      )
      repo.git('checkout', '-q', '-b', name, 'main')
      const sha = repo.commit({ [file]: file.endsWith('.ts') ? 'export {}\n' : '{}\n' })
      repo.git('checkout', '-q', 'main')
      const out = join(repo.root, 'result.json')
      const input = { repoRoot: repo.repo, branch: name, sha, skip: false }
      const r = await spawnAsync(
        t,
        process.execPath,
        [
          '--input-type=module',
          '-e',
          `const [, url, args, out] = process.argv
const { runPreEnqueueCheck } = await import(url)
const { input, env } = JSON.parse(args)
const { writeFileSync } = await import('node:fs')
writeFileSync(out, JSON.stringify(runPreEnqueueCheck(input, { env })))`,
          pathToFileURL(join(REPO_ROOT, 'scripts/lib/pre-enqueue-check.mts')).href,
          JSON.stringify({ input, env }),
          out,
        ],
        { cwd: process.cwd(), env, signal: t.signal },
      )
      assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
      return JSON.parse(readFileSync(out, 'utf8')) as Rec
    }

    test('by default the pin suites ride on top of the impacted selection', async t => {
      const r = await check(t, 'agents/spec-default', SPEC, ENV)
      assert.equal(r.ok, true, JSON.stringify(r))
      assert.ok(r.ran.includes(SPEC_PIN), JSON.stringify(r.ran))
      assert.match(r.selection, /; mechanical-pin: 1 suite\(s\)$/)
    })

    test('an oracle-spec edit runs the registry split parity pin', async t => {
      const r = await check(t, 'agents/spec', SPEC)
      assert.equal(r.ok, true, JSON.stringify(r))
      assert.deepEqual(r.ran, [SPEC_PIN])
      assert.equal(r.selection, 'mechanical-pin: 1 suite(s)')
    })

    test('a tests/parity edit runs path-parity + lattice + site census', async t => {
      const r = await check(t, 'agents/parity', 'tests/parity/corpus/fixture-case.json')
      assert.equal(r.ok, true, JSON.stringify(r))
      assert.deepEqual(r.ran, [CENSUS, PATH_PARITY, LATTICE])
      assert.equal(r.selection, 'mechanical-pin: 3 suite(s)')
    })

    test('an unrelated edit stays static-only', async t => {
      const r = await check(t, 'agents/plain', 'src/plain.ts')
      assert.equal(r.ok, true, JSON.stringify(r))
      assert.deepEqual(r.ran ?? [], [])
      assert.equal(r.selection, 'static-only')
    })
  },
)
