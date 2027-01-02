/**
 * Which Docker suites a diff runs before it lands (scripts/lib/docker-suite-pick.mts): each one when the diff is about it,
 * and one that GitHub does not run on `main` by its wide path rule too. The real script in a process of its own, over a
 * small repo with a workflow, and over this checkout's own commit for the real suites. It starts no suite.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { landingNeedsDocker } from '../scripts/lib/docker-landing-lane.mts'

const ROOT = resolve(import.meta.dirname, '..')
const PICKER = join(ROOT, 'scripts/lib/docker-suite-pick.mts')
const FIDELITY = 'tests/docker-boundary-fidelity.test.ts'
const WIPE = 'tests/attorney-sandbox-wipe-docker.test.ts'
const PLAIN = 'tests/plain-docker.test.ts'
const KVM = 'tests/guest.test.ts'
const PODMAN = 'tests/podman.test.ts'
const TREE = 'tests/tree-docker.test.ts'
const UNNAMED_TREE = 'tests/other-tree-docker.test.ts'
const LOADER = 'tests/loader-docker.test.ts'
const FORK_FILE = 'src/server/runtime/lab/lab-fork-pg-server.ts'

const header = (...tags: string[]) => `/**\n${tags.map(t => ` * @landing-${t}\n`).join('')} */\n`
const WORKFLOW = `jobs:
  docker-smoke:
    steps:
      - name: with the switch
        env:
          KOVO_REQUIRE_DOCKER_TESTS: '1'
        run: |
          node --test ${TREE}
          node --test ${KVM}
          # node --test ${UNNAMED_TREE}
      - name: without it, where a suite may skip
        run: node --test ${UNNAMED_TREE}
  plain-docker-suites:
    steps:
      - name: Run them
        env:
          KOVO_REQUIRE_DOCKER_TESTS: '1'
        run: |
          suites="$(node scripts/lib/mac-docker-suites.mts)"
`
const FILES: Readonly<Record<string, string>> = {
  '.github/workflows/verify.yml': WORKFLOW,
  [PLAIN]: `${header('docker-images x:1')}import {
  used,
} from '../src/server/runtime/lab/used.ts'
import type { Shape } from '../src/server/runtime/lab/shape.ts'
import { rig } from './helpers/rig.ts'
const late = await import('../src/server/runtime/late.ts')
`,
  [KVM]: `${header('docker-images x:1', 'requires-kvm')}import '../src/server/only-the-guest.ts'\n`,
  [PODMAN]: header('docker-images x:1', 'requires-podman'),
  [LOADER]: `${header('docker-images x:1')}import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
const SRC = resolve(import.meta.dirname, '..', 'packages', 'app', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { copy } = await cli('copy.mjs')
`,
  'packages/app/src/copy.mjs': "import './inner.mjs'\n",
  'packages/app/src/inner.mjs': '',
  'packages/app/src/unnamed.mjs': '',
  [TREE]: header('docker-images x:1 kovo-worker:tree'),
  [UNNAMED_TREE]: header('docker-images kovo-worker:tree'),
  [FIDELITY]: "import '../src/server/runtime/sandbox/worker-backend.ts'\n",
  [WIPE]: '',
  'worker/Dockerfile':
    'FROM x AS tools\nFROM x\nCOPY --from=tools /out/a /a\nCOPY --chmod=0644 package.json \\\n  bridge.ts ./\nCOPY lib/*.ts /lib/\n',
}

const repo = mkdtempSync(join(tmpdir(), 'suite-pick-'))
after(() => rmSync(repo, { recursive: true, force: true }))
function git(...args: string[]): string {
  const id = ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
  const r = spawnSync('git', ['-C', repo, ...id, ...args], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}
/** A commit that holds FILES with `over`; null removes a file. */
function commit(over: Readonly<Record<string, string | null>> = {}): string {
  for (const [file, text] of Object.entries({ ...FILES, ...over })) {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    if (text === null) rmSync(join(repo, file), { force: true })
    else writeFileSync(join(repo, file), text)
  }
  git('add', '-A')
  git('commit', '-q', '--allow-empty', '-m', 'c')
  return git('rev-parse', 'HEAD')
}
git('init', '-q')
const base = commit()

function pick(at: string, args: readonly string[], changed: readonly string[] = []) {
  const argv = [PICKER, '--repo', at, '--boundary', FIDELITY, '--pool', WIPE, ...args]
  const r = spawnSync(process.execPath, argv, { input: changed.join('\n'), encoding: 'utf8' })
  const rows = r.stdout
    .split('\n')
    .filter(Boolean)
    .map(l => l.split('\t'))
  return { status: r.status, rows, stderr: r.stderr }
}
function suitesFor(changed: readonly string[], tip = base, from = base): readonly string[] {
  const got = pick(repo, ['--base', from, '--tip', tip], changed)
  assert.equal(got.status, 0, got.stderr)
  return got.rows.map(row => row[1]!).sort()
}
/** The suites that GitHub does not run and that share the lab fork rule. */
const KEPT = [KVM, UNNAMED_TREE, PODMAN].sort()

describe('a suite that GitHub runs', () => {
  test('a runtime file that no suite imports starts none', () => {
    assert.deepEqual(suitesFor(['src/server/runtime/lab/other.ts', 'src/server/runtime/x.ts']), [])
  })

  test('each file it imports itself starts it alone, a type-only import does not', () => {
    const imported = [
      'src/server/runtime/lab/used.ts',
      'src/server/runtime/late.ts',
      'tests/helpers/rig.ts',
    ]
    for (const file of imported) assert.deepEqual(suitesFor([file]), [PLAIN], file)
    assert.deepEqual(suitesFor(['src/server/runtime/lab/shape.ts']), [])
    assert.deepEqual(suitesFor(['src/server/runtime/sandbox/worker-backend.ts']), [FIDELITY])
  })

  test('the row names the group, the images and the paths that start it', () => {
    const files = ['docs/a.md', 'tests/helpers/rig.ts', 'src/server/runtime/late.ts']
    assert.deepEqual(pick(repo, ['--base', base, '--tip', base], files).rows, [
      ['tagged', PLAIN, 'x:1', 'tests/helpers/rig.ts,src/server/runtime/late.ts'],
    ])
  })

  test('a lab fork file does not start it, nor does a file only another suite imports', () => {
    assert.deepEqual(suitesFor([FORK_FILE]), KEPT)
  })

  test('a file that goes into the worker image starts the suites on that image; any other worker file none', () => {
    for (const file of ['Dockerfile', '.dockerignore', 'package.json', 'bridge.ts', 'lib/a.ts'])
      assert.deepEqual(suitesFor([`worker/${file}`]), [WIPE, FIDELITY, UNNAMED_TREE, TREE], file)
    assert.deepEqual(suitesFor(['worker/protocol.ts', 'worker/out/a']), [])
  })

  test('the shipped image, compose and seccomp files start the boundary suite', () => {
    for (const file of ['Dockerfile', 'docker-compose.yml', 'docker/chromium-seccomp.json'])
      assert.deepEqual(suitesFor([file]), [FIDELITY], file)
  })

  test('an import that the diff adds, and a suite that it deletes, count', () => {
    const moved = commit({ [PLAIN]: `${header('docker-images x:1')}import '../src/new.ts'\n` })
    assert.deepEqual(suitesFor(['src/new.ts'], moved), [PLAIN])
    const gone = commit({ [PLAIN]: null })
    assert.ok(suitesFor([PLAIN], gone).includes(PLAIN))
  })
})

test('a tagged suite that ends in .test.mjs counts like any other', () => {
  const suite = 'tests/stand-in.test.mjs'
  const tip = commit({ [suite]: `${header('docker-images y:1')}import './helpers/stand-in.mjs'\n` })
  assert.deepEqual(suitesFor(['tests/helpers/stand-in.mjs'], tip), [suite])
  commit({ [suite]: null })
})

describe('a file that a suite loads by a name put together at run time', () => {
  test('starts it, and a neighbour or what that file imports does not', () => {
    assert.deepEqual(suitesFor(['packages/app/src/copy.mjs']), [LOADER])
    assert.deepEqual(suitesFor(['packages/app/src/unnamed.mjs', 'packages/app/src/inner.mjs']), [])
  })

  test('is any file when the code does not tell the name', () => {
    const text = `${header('docker-images x:1')}await import(process.env['ENTRY']!)\n`
    const tip = commit({ [LOADER]: text })
    assert.deepEqual(suitesFor(['docs/a.md'], tip), [LOADER])
    assert.deepEqual(suitesFor(['docs/a.md'], base, tip), [LOADER], 'at the base alone too')
  })
})

describe('a kernel file', () => {
  const ORACLE = 'src/server/kernel/oracles/one.ts'
  const chain = {
    'tests/helpers/prover.ts': "import { prove } from '../../src/server/prove.ts'\n",
    'src/server/prove.ts': "export { verdict as prove } from './kernel/index.ts'\n",
    'src/server/kernel/index.ts': "export * from './oracles/one.ts'\n",
    [ORACLE]: 'export const verdict = 1\n',
    'src/server/kernel/oracles/two.ts': '',
  }
  const asking = (suite: string) =>
    commit({ ...chain, [suite]: `${FILES[suite]}import './helpers/prover.ts'\n` })

  test('starts a suite that GitHub does not run and that leads to it, however far', () => {
    const tip = asking(KVM)
    assert.deepEqual(suitesFor([ORACLE], tip), [KVM])
    assert.deepEqual(suitesFor([ORACLE], base, tip), [KVM], 'a diff that cuts the link too')
    assert.deepEqual(suitesFor(['src/server/kernel/oracles/two.ts'], tip), [])
    assert.deepEqual(
      suitesFor(['src/server/prove.ts'], tip),
      [],
      'only the kernel counts so far off',
    )
  })

  test('does not start a suite that GitHub runs, nor one that only takes a type', () => {
    assert.deepEqual(suitesFor([ORACLE], asking(PLAIN)), [])
    const typed = {
      ...chain,
      'src/server/prove.ts': "import type { V } from './kernel/index.ts'\n",
    }
    const tip = commit({ ...typed, [KVM]: `${FILES[KVM]}import './helpers/prover.ts'\n` })
    assert.deepEqual(suitesFor([ORACLE], tip), [])
  })

  test('starts a suite on whose way a file loads one that the code does not tell', () => {
    const tip = commit({
      ...{ ...chain, 'src/server/prove.ts': "await import(process.env['ENTRY']!)\n" },
      [KVM]: `${FILES[KVM]}import './helpers/prover.ts'\n`,
    })
    assert.deepEqual(suitesFor([ORACLE], tip), [KVM])
  })
})

describe('the two suites that were red on main, over the real files', () => {
  const real = (file: string): readonly string[] => {
    const got = pick(ROOT, ['--base', 'HEAD', '--tip', 'HEAD'], [file])
    assert.equal(got.status, 0, got.stderr)
    return got.rows.map(row => row[1]!)
  }

  test('a changed oracle starts the VM wiring suites, and no suite that never asks the kernel', () => {
    const picked = real('src/server/kernel/oracles/tenancy-handle-squat.ts')
    for (const db of ['sqlite', 'mysql', 'prod'])
      assert.ok(picked.includes(`tests/lab-vm-snapshot-${db}-wiring.test.ts`), `${picked}`)
    assert.ok(!picked.includes('tests/ffr-warm-resets-pg-docker.test.ts'), `${picked}`)
  })

  test('a changed file of the lab copy starts the suite that loads it through a helper of its own', () => {
    const suite = 'tests/lab-mounted-data-docker.test.ts'
    assert.ok(real('packages/cli/src/lab-vm.mjs').includes(suite))
  })
})

describe('a suite that GitHub does not run keeps its rule', () => {
  test('a lab fork file or any tagged suite starts those that need KVM or Podman, or that no step requires', () => {
    assert.deepEqual(suitesFor([FORK_FILE]), KEPT)
    assert.deepEqual(suitesFor([KVM]), KEPT)
    assert.deepEqual(suitesFor([PLAIN]), [...KEPT, PLAIN].sort())
  })

  test('a file that it imports itself starts it alone', () => {
    assert.deepEqual(suitesFor(['src/server/only-the-guest.ts']), [KVM])
  })

  test('a container reuse file starts the wipe suite, and so does what its worker image is built from', () => {
    for (const file of ['src/server/engine/coding-swarm/seam-workspace.ts', WIPE])
      assert.deepEqual(suitesFor([file]), [WIPE], file)
    assert.ok(suitesFor(['worker/bridge.ts']).includes(WIPE))
  })

  test('a suite that the workflow no longer runs goes back to it in the same diff', () => {
    const tip = commit({
      '.github/workflows/verify.yml': WORKFLOW.replace('$(node scripts/lib/mac-docker', '$(x'),
    })
    assert.deepEqual(suitesFor([FORK_FILE], tip), [...KEPT, PLAIN, LOADER].sort())
  })

  test('a KVM tag that the diff drops still counts', () => {
    const tip = commit({ [KVM]: header('docker-images x:1') })
    assert.ok(suitesFor([FORK_FILE], tip).includes(KVM))
  })
})

describe('a landing that moves a file away is asked about its old name too', () => {
  for (const [from, to] of [
    ['packages/app/src/copy.mjs', 'packages/app/src/moved.mjs'],
    ['worker/Dockerfile', 'docker/worker.Dockerfile'],
  ] as const)
    test(from, () => {
      const before = commit()
      const tip = commit({ [from]: null, [to]: FILES[from]! })
      // What git says by itself: one file, under its new name.
      assert.equal(git('diff', '--name-only', before, tip), to)
      assert.deepEqual(landingNeedsDocker(repo, before, tip, process.env), {
        kind: 'conclusive',
        value: 'needs_docker',
      })
      git('rm', '-q', to)
    })
})

test('a lab fork diff with no tagged suite is refused, and an unknown commit gets no answer', () => {
  const none = commit(
    Object.fromEntries([PLAIN, KVM, PODMAN, TREE, UNNAMED_TREE, LOADER].map(f => [f, null])),
  )
  const refused = pick(repo, ['--base', none, '--tip', none], [FORK_FILE])
  assert.deepEqual([refused.status, refused.rows], [3, []], refused.stderr)
  assert.deepEqual(suitesFor(['docs/a.md'], none, none), [])
  const lost = pick(repo, ['--base', 'f'.repeat(40), '--tip', base], [FORK_FILE])
  assert.ok(lost.status !== 0 && lost.status !== 3, lost.stderr)
})

test('GitHub runs every real suite, except those that need KVM or Podman and the wipe suite', () => {
  const { status, rows, stderr } = pick(ROOT, ['--list', 'HEAD'])
  assert.equal(status, 0, stderr)
  const args = ['-C', ROOT, 'grep', '-l', '-E', '^ \\* @landing-requires-(kvm|podman)$', 'HEAD']
  const needs = spawnSync('git', [...args, '--', 'tests/*.test.ts', 'tests/*.test.mjs'], {
    encoding: 'utf8',
  })
  const special = needs.stdout
    .split('\n')
    .filter(Boolean)
    .map(l => l.slice('HEAD:'.length))
  assert.ok(special.length > 0, needs.stderr)
  const at = (place: string) => rows.filter(r => r[0] === place).map(r => r[1]!)
  assert.deepEqual(at('before_landing').sort(), [...special, WIPE].sort())
  assert.ok(at('github').includes(FIDELITY))
  assert.ok(at('github').includes('tests/e2e-tiers-lab-containers-docker.test.ts'))
})
