/**
 * PROOF-GT-BLITZ-NOW a: a high-fan-in census test (one that imports or scans >= HIGH_FANIN_CENSUS_MIN_SOURCES
 * distinct `src/` files) is never auto-added as an exclusive pre-dispatch companion lease
 * (COMPANION_LEASE_SKIPPED_HIGH_FANIN), so unrelated parallel jobs never queue behind one holder. Narrow 1:1 unit
 * tests still auto-expand, and a lease naming a census test explicitly keeps it. Real git repos, the real dispatch
 * lease expansion, and the real `kovo-dispatch.mjs --dag --dry-run` process.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, describe, test } from 'node:test'
import {
  HIGH_FANIN_CENSUS_MIN_SOURCES,
  companionFanInSplitter,
} from '../scripts/lib/companion-lease-discovery.mts'
import { REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'

type LeaseNode = { id: string; lease: string[] }
const dagLease = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag-lease.mjs')).href
)) as {
  orderConcurrentLeases(nodes: object[], err: ErrorConstructor, ctx: object): LeaseNode[]
}

const CENSUS = 'tests/outcome-enabling-site-census.test.ts'
const LATTICE = 'tests/verification-lead-lattice-and-admission.test.ts'
const ORACLE = 'src/server/kernel/oracles/existing-oracle.ts'
const NEW_ORACLE = 'src/server/kernel/oracles/brand-new.ts'
const HELPER = 'src/server/util/helper.ts'
const UNIT = 'tests/helper.test.ts'
const WIDE = 'tests/wide-contract.test.ts'
const N = HIGH_FANIN_CENSUS_MIN_SOURCES

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

/** A repo whose census test scans `src/server/kernel` (N oracle files) and whose wide test imports N modules. */
function repoFixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-high-fanin-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const oracles = Array.from({ length: N }, (_, i) => `src/server/kernel/oracles/o${i}.ts`)
  const mods = Array.from({ length: N }, (_, i) => `src/server/mods/m${i}.ts`)
  const files: Record<string, string> = {
    'scripts/kernel-manifest.json': JSON.stringify({ files: [ORACLE] }),
    [ORACLE]: 'export const o = 1\n',
    [HELPER]: 'export const helper = 1\n',
    ...Object.fromEntries([...oracles, ...mods].map(f => [f, 'export const x = 1\n'])),
    [CENSUS]:
      "import { join } from 'node:path'\nconst ROOT = '..'\n" +
      "export const dir = join(ROOT, 'src', 'server', 'kernel')\nexport const p = 'src/server/kernel'\n",
    [LATTICE]: "import { o } from '../src/server/kernel/oracles/o0.ts'\nexport const t = o\n",
    [UNIT]: "import { helper } from '../src/server/util/helper.ts'\nexport const t = helper\n",
    [WIDE]:
      mods.map((m, i) => `import { x as x${i} } from '../${m}'`).join('\n') +
      `\nimport { helper } from '../src/server/util/helper.ts'\nexport const t = [helper, x0]\n`,
    'src/server/verify/leads/reject-codes/registry.ts': 'export {}\n',
    'src/server/verify/leads/reject-lattice.ts': 'export {}\n',
  }
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, p)), { recursive: true })
    writeFileSync(join(repo, p), body)
  }
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const state = join(root, 'state')
  mkdirSync(state)
  return { root, repo, state, env: { ...process.env, KOVO_STATE_DIR: state } }
}

const node = (id: string, lease: string[]) => ({
  id,
  dependsOn: [],
  lease,
  job: { mode: 'implement', stream: id },
})

function expand(fx: ReturnType<typeof repoFixture>, nodes: object[]) {
  const lines: string[] = []
  const out = dagLease.orderConcurrentLeases(nodes, Error, {
    repoRoot: fx.repo,
    env: fx.env,
    say: (l: string) => lines.push(l),
  })
  return { out, lines }
}

describe('companionFanInSplitter', () => {
  test('measures direct src fan-in through imports and scanned directories', () => {
    const fx = repoFixture()
    const split = companionFanInSplitter(fx.repo)([UNIT, CENSUS, WIDE, LATTICE, HELPER])
    assert.deepEqual(split, {
      kind: 'split',
      keep: [HELPER, UNIT, LATTICE],
      highFanIn: [CENSUS, WIDE],
    })
  })

  test('an unreadable src index admits no test candidate and names the cause', () => {
    const split = companionFanInSplitter(join(tmpdir(), 'kovo-no-such-repo'))([UNIT, HELPER])
    assert.equal(split.kind, 'unreadable')
    assert.deepEqual(split.kind === 'unreadable' && [split.keep, split.unmeasured], [
      [HELPER],
      [UNIT],
    ])
  })
})

describe('pre-dispatch companion expansion skips high-fan-in census tests', () => {
  test('1:1 unit importers still auto-expand; census and wide importers are skipped', () => {
    const fx = repoFixture()
    const { out, lines } = expand(fx, [node('helper', [HELPER]), node('oracle', [ORACLE])])
    assert.deepEqual(out[0].lease, [HELPER, UNIT], lines.join('\n'))
    assert.deepEqual(out[1].lease, [ORACLE], 'the census companion is never auto-leased')
    assert.ok(
      lines.includes(`[kovo-dispatch] COMPANION_LEASE_SKIPPED_HIGH_FANIN job=helper files=${WIDE}`),
      lines.join('\n'),
    )
    assert.ok(
      lines.includes(
        `[kovo-dispatch] COMPANION_LEASE_SKIPPED_HIGH_FANIN job=oracle files=${CENSUS}`,
      ),
      lines.join('\n'),
    )
  })

  test('two unrelated kernel jobs both run without one holding the census test', () => {
    const fx = repoFixture()
    const { out, lines } = expand(fx, [node('a', [ORACLE]), node('b', [NEW_ORACLE])])
    assert.ok(!out.some(n => n.lease.includes(CENSUS)), lines.join('\n'))
    assert.ok(!lines.some(l => l.includes(`files=${CENSUS} reason=held`)), lines.join('\n'))
    assert.ok(out[1].lease.includes(LATTICE), 'a narrow companion still expands')
  })

  test('a lease that names the census test explicitly keeps it', () => {
    const fx = repoFixture()
    const { out } = expand(fx, [node('census', [ORACLE, CENSUS])])
    assert.deepEqual(out[0].lease, [ORACLE, CENSUS])
  })

  test('real process: kovo-dispatch --dag --dry-run logs the skip and keeps the lease narrow', () => {
    const fx = repoFixture()
    const brief = join(fx.root, 'brief.md')
    writeFileSync(brief, 'Tighten the helper and keep its unit test green.\n')
    const dagFile = join(fx.root, 'dag.json')
    writeFileSync(
      dagFile,
      JSON.stringify([{ stream: 'helper-job', promptFile: brief, lease: [HELPER] }]),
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
    assert.ok(out.includes(`COMPANION_LEASE_SKIPPED_HIGH_FANIN job=helper-job files=${WIDE}`), out)
    assert.ok(out.includes(`lease=${HELPER},${UNIT}`), out)
  })
})
