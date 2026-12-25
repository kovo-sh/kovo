/**
 * scripts/stale-script-sweep.mts as a real process over throwaway git repos. The clock is the commit date of the merge
 * that lands the beacons; the system dir is injected; `ssh` is a shim that runs the remote command in a per-host HOME.
 * One sweep covers many repos, so the cases share a few runs and each asserts its own script's verdict.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { pathToFileURL } from 'node:url'

const SCRIPTS = resolve(import.meta.dirname, '../scripts')
const SWEEP = join(SCRIPTS, 'stale-script-sweep.mts')
const DAY = 86_400_000
const NOW = Date.now()
const TOOL =
  "// Prints alpha | beta.\nimport { argv } from 'node:process'\nconsole.log('ran', argv.length)\n"

const root = mkdtempSync(join(tmpdir(), 'stale-sweep-'))
const state = join(root, 'state')
const system = join(root, 'system')
const ssh = join(root, 'ssh-shim')
const ledger = join(state, 'script-usage.jsonl')
after(() => rmSync(root, { recursive: true, force: true }))

const put = (dir: string, files: Record<string, string>): void => {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true })
    writeFileSync(join(dir, path), text)
  }
}
put(root, {
  'ssh-shim':
    `#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\n` +
    `[ -d "${root}/hosts/$2" ] || { echo "no route to $2" >&2; exit 255; }\nHOME="${root}/hosts/$2" exec sh -c "$3"\n`,
  'state/.keep': '',
  'system/other.service': '[Service]\nExecStart=node %h/app-a/scripts/by-systemd.mts\n',
  'elsewhere/linked.service': '[Service]\nExecStart=node %h/app-a/scripts/by-linked-unit.mts\n',
  'elsewhere/drop-in/override.conf': '[Service]\nExecStart=node %h/app-a/scripts/by-drop-in.mts\n',
  'elsewhere/wrapper': '#!/bin/sh\nexec node ~/app-a/scripts/by-wrapper.mts "$@"\n',
  'hosts/node-a/.keep': '',
})
chmodSync(ssh, 0o755)
/** Every sweep below runs over these links, so the cases that expect `due` also prove that none of them blocks. */
for (const [link, target] of Object.entries({
  'system/linked.service': join(root, 'elsewhere/linked.service'),
  'system/other.service.d': '../elsewhere/drop-in',
  'system/wrapper': '../elsewhere/wrapper',
  'system/chained': '../elsewhere/hop',
  'elsewhere/hop': join(root, 'app-a/scripts/by-chain.mts'),
  'elsewhere/drop-in/cycle': '../../system',
  'system/dangling.service': join(root, 'elsewhere/gone.service'),
  'system/masked.service': '/dev/null',
}))
  symlinkSync(target, join(root, link))

/** NODE_TEST_CONTEXT is dropped, so a beacon run by a case behaves like one run by a person. */
function env(at = NOW, nodes = ['node-a']): NodeJS.ProcessEnv {
  const { NODE_TEST_CONTEXT: _, ...rest } = process.env
  const date = new Date(at).toISOString()
  return {
    ...rest,
    GIT_AUTHOR_NAME: 'qa',
    GIT_AUTHOR_EMAIL: 'qa@example.test',
    GIT_AUTHOR_DATE: date,
    GIT_COMMITTER_NAME: 'qa',
    GIT_COMMITTER_EMAIL: 'qa@example.test',
    GIT_COMMITTER_DATE: date,
    KOVO_STATE_DIR: state,
    KOVO_CACHE_DIR: join(root, 'cache'),
    KOVO_SSH_BIN: ssh,
    KOVO_COMPUTE_POOL: JSON.stringify(['local', ...nodes].map(name => ({ name }))),
  }
}
const git = (repo: string, at: number, ...args: string[]): string =>
  execFileSync('git', args, { cwd: join(root, repo), env: env(at), encoding: 'utf8' }).trim()
function commit(repo: string, at: number, files: Record<string, string>): void {
  put(join(root, repo), files)
  git(repo, at, 'add', '-A')
  git(repo, at, 'commit', '-qm', 'change')
}
function repo(name: string, files: Record<string, string>): string {
  mkdirSync(join(root, name))
  git(name, NOW, 'init', '-q', '-b', 'main')
  commit(name, NOW - 40 * DAY, files)
  return name
}

interface Verdict {
  state: string
  path: string
  beacon?: string
  reason?: string
  dueAt?: string
  reasons?: string[]
  also?: string[]
}
interface Report {
  repo: string
  watch: Verdict[]
  due: Verdict[]
  held: Verdict[]
  unwatch: Verdict[]
  applied: { branch: string; commits: { sha: string }[] } | null
}
class Sweep {
  readonly repos: Report[]
  constructor(repos: readonly string[], flags: readonly string[] = [], nodes?: string[]) {
    const args = [
      ...repos.flatMap(r => ['--repo', join(root, r)]),
      '--system-dir',
      system,
      '--json',
    ]
    const r = spawnSync(process.execPath, [SWEEP, ...args, ...flags], {
      env: env(NOW, nodes),
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    this.repos = (JSON.parse(r.stdout) as { repos: Report[] }).repos
  }
  all(): Verdict[] {
    return this.repos.flatMap(r => [...r.watch, ...r.due, ...r.held, ...r.unwatch])
  }
  of(path: string): Verdict | undefined {
    return this.all().find(v => v.path === path)
  }
  state(path: string): string | undefined {
    return this.of(path)?.state
  }
  held(path: string, reason: RegExp): void {
    assert.equal(this.state(path), 'held', JSON.stringify(this.of(path)))
    assert.match(this.of(path)!.reasons!.join('; '), reason)
  }
}

describe('static callers', () => {
  let sweep: Sweep
  before(() => {
    repo('app-a', {
      'src/live.ts': 'export const live = 1\n',
      'src/load.ts':
        "import { readdirSync } from 'node:fs'\nconst DIR = join(ROOT, 'scripts', 'plugins')\n" +
        'for (const f of readdirSync(DIR)) await import(join(DIR, f))\n',
      'src/lint.ts': "readdirSync('scripts')\n",
      'src/run.ts':
        'spawn(node, [`scripts/${name}`])\nspawn(node, [`scripts/bench-${name}.mts`])\n',
      Makefile: 'all:\n\tfor f in scripts/jobs/*.sh; do sh $$f; done\n',
      'scripts/idle.mts': TOOL,
      'scripts/by-sibling.mts': TOOL,
      'scripts/by-systemd.mts': TOOL,
      'scripts/by-linked-unit.mts': TOOL,
      'scripts/by-drop-in.mts': TOOL,
      'scripts/by-wrapper.mts': TOOL,
      'scripts/by-chain.mts': TOOL,
      'scripts/bench-x.mts': TOOL,
      'scripts/plugins/one.mts': TOOL,
      'scripts/jobs/two.sh': 'echo two\n',
      'scripts/kept.sh': '#!/bin/sh\n# @keep-rare: yearly key rotation\necho\n',
      'scripts/kept-empty.sh': '#!/bin/sh\n# @keep-rare:\necho\n',
      'archive/plans/old.md': 'Run `scripts/archived-doc.mts`.\n',
      'docs/archive/ops.md': 'Run `scripts/live-doc.mts`.\n',
      'scripts/archived-doc.mts': TOOL,
      'scripts/live-doc.mts': TOOL,
      'scripts/shared.mts': TOOL,
      'scripts/tested.mts': TOOL,
      'scripts/fast-test-timings.json': '{"files":{"scripts/idle.mts":1}}\n',
      'tests/shared.test.ts': "import '../scripts/shared.mts'\nimport '../src/live.ts'\n",
      'tests/tested.test.ts': "import '../scripts/tested.mts'\n",
    })
    repo('app-b', { 'routines/weekly.json': '{"run":"node ../app-a/scripts/by-sibling.mts"}\n' })
    sweep = new Sweep(['app-a', 'app-b'])
  })
  const alive = (path: string): void => assert.equal(sweep.of(path), undefined, path)

  it('nothing calls it (a generated census does not count): watch', () =>
    assert.deepEqual(sweep.of('scripts/idle.mts'), {
      state: 'watch',
      path: 'scripts/idle.mts',
      beacon: 'plant',
      dueAt: null,
    }))
  it('a mention in a sibling repo is a caller', () => alive('scripts/by-sibling.mts'))
  it('a systemd unit is a caller', () => alive('scripts/by-systemd.mts'))
  it('a symlinked unit, drop-in directory or wrapper is a caller; a link cycle ends', () => {
    alive('scripts/by-linked-unit.mts')
    alive('scripts/by-drop-in.mts')
    alive('scripts/by-wrapper.mts')
    alive('scripts/by-chain.mts')
  })
  it('a dynamically loaded directory, or a partial name at the script root, is a caller', () => {
    alive('scripts/plugins/one.mts')
    alive('scripts/jobs/two.sh')
    alive('scripts/bench-x.mts')
  })
  it('@keep-rare keeps a script only with a reason', () => {
    alive('scripts/kept.sh')
    assert.equal(sweep.state('scripts/kept-empty.sh'), 'watch')
  })
  it('a doc under the top-level archive/ does not hold; any other doc does', () => {
    assert.equal(sweep.state('scripts/archived-doc.mts'), 'watch')
    sweep.held('scripts/live-doc.mts', /^doc-reference: app-a:docs\/archive\/ops\.md$/)
  })
  it('a test that also covers a live module is a caller; a dedicated one is not', () => {
    alive('scripts/shared.mts')
    assert.equal(sweep.state('scripts/tested.mts'), 'watch')
  })
})

describe('beacon attribution', () => {
  const HELPER = 'scripts/lib/script-beacon.mts'
  const beaconed = (from: string) => `import '${from}' // [stale-watch]\n`
  const at = join(root, 'loads')
  const entry = 'scripts/entry.mts'
  const spec = 'scripts/evals/spec.mts'
  before(() => {
    repo('loads', {
      [HELPER]: readFileSync(join(SCRIPTS, 'lib/script-beacon.mts'), 'utf8'),
      'scripts/pre.mjs': beaconed('./lib/script-beacon.mts'),
      'scripts/pre two.mjs': beaconed('./lib/script-beacon.mts'),
      [entry]: `${beaconed('./lib/script-beacon.mts')}console.log('ran')\n`,
      [spec]: beaconed('../lib/script-beacon.mts'),
      'scripts/runner.mts':
        "const arg = process.argv.at(-1)!\nawait import(new URL(arg.slice(arg.indexOf('=') + 1), `file://${process.cwd()}/`).href)\n",
      'scripts/hidden.mts': "await import('./evals/spec.mts')\n",
      'tests/plain.test.mjs': "import { it } from 'node:test'\nit('passes', () => {})\n",
      'tests/entry.test.mjs':
        "import assert from 'node:assert/strict'\nimport { spawnSync } from 'node:child_process'\nimport { it } from 'node:test'\n" +
        `it('spawns', () => {\n  const r = spawnSync(process.execPath, ['${entry}'], { encoding: 'utf8' })\n` +
        "  assert.deepEqual([r.status, r.stdout, r.stderr], [0, 'ran\\n', ''])\n})\n",
    })
  })

  let runCount = 0
  /** Distinct ledger paths of one `node ...args` in the repo. */
  function used(args: readonly string[], extra: NodeJS.ProcessEnv = {}) {
    const own = join(root, 'load-state', String(runCount++))
    const { NODE_OPTIONS: _, ...base } = env()
    const r = spawnSync(process.execPath, args, {
      cwd: at,
      env: { ...base, KOVO_STATE_DIR: own, ...extra },
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stdout + r.stderr)
    const file = join(own, 'script-usage.jsonl')
    const rows = existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n') : []
    const paths = rows.map(row => (JSON.parse(row) as { path: string }).path)
    return { rows: paths.toSorted(), paths: [...new Set(paths)].toSorted(), stderr: r.stderr }
  }
  const TEST = ['--test', 'tests/plain.test.mjs']
  const url = (path: string) => pathToFileURL(join(at, path)).href

  it('a preload under node --test is a use of the preloaded script', () => {
    for (const flags of [
      ['--import', './scripts/pre.mjs'],
      [`--import=${url('scripts/pre.mjs')}`],
      ['-r', join(at, 'scripts/pre.mjs')],
      ['--require', './scripts/pre.mjs'],
      ['--no-warnings', '--loader', './scripts/pre.mjs'],
      ['--no-warnings', '--experimental-loader=./scripts/pre.mjs'],
    ])
      assert.deepEqual(used([...flags, ...TEST]).paths, ['scripts/pre.mjs'], flags.join(' '))
  })
  it('a preload through NODE_OPTIONS, quoted or not, is a use', () => {
    const viaEnv = (options: string) => used(TEST, { NODE_OPTIONS: options }).paths
    assert.deepEqual(viaEnv('--no-warnings --import ./scripts/pre.mjs'), ['scripts/pre.mjs'])
    assert.deepEqual(viaEnv(`--require "${join(at, 'scripts/pre two.mjs')}"`), [
      'scripts/pre two.mjs',
    ])
  })
  it('a script a runner loads by argument is named, in either flag form', () => {
    for (const args of [['--spec', spec], [`--spec=${spec}`], ['--spec', url(spec)]])
      assert.deepEqual(used(['scripts/runner.mts', ...args]).rows, [spec], args.join(' '))
  })
  it('every named script gets one row and one stderr line', () => {
    const run = used(['--import', './scripts/pre.mjs', entry, '--spec', spec, `--again=${spec}`])
    assert.deepEqual(run.rows, [entry, spec, 'scripts/pre.mjs'].toSorted())
    assert.equal(run.stderr.match(/^\[stale-watch\] /gm)?.length, 3, run.stderr)
  })
  it('a dedicated test that spawns the script is not a use', () =>
    assert.deepEqual(used(['--test', 'tests/entry.test.mjs']).rows, []))
  it('an unnamed dynamic import stays unattributed; unrelated arguments name nothing', () =>
    assert.deepEqual(used(['scripts/hidden.mts', 'scripts', HELPER, 'tests/plain.test.mjs']).rows, [
      '*',
    ]))

  it('--apply refreshes a stale helper copy without planting a beacon', () => {
    const kept = '// @keep-rare: yearly\nconsole.log(1)\n'
    repo('old-helper', { [HELPER]: '// old\n', 'scripts/kept.mts': kept })
    repo('no-helper', { 'scripts/kept.mts': kept })
    const { repos } = new Sweep(['old-helper', 'no-helper'], ['--apply'])
    const [old, none] = repos.map(r => r.applied!)
    assert.equal(none!.branch, null)
    assert.equal(old!.commits.length, 1)
    const show = (...args: string[]) => git('old-helper', NOW, 'show', ...args)
    assert.equal(show('--name-only', '--format=', old!.branch), HELPER)
    assert.equal(
      show(`${old!.branch}:${HELPER}`),
      readFileSync(join(SCRIPTS, 'lib/script-beacon.mts'), 'utf8').trim(),
    )
  })
})

describe('beacon lifecycle', () => {
  const REPOS = ['land-6d', 'land-10d', 'land-15d', 'by-import', 'runs']
  const runs: Record<string, { cmd: string; mark: string; text: string }> = {
    'scripts/run-js.mts': {
      cmd: process.execPath,
      mark: '//',
      text: "import { argv } from 'node:process'\nconsole.log('ran', argv.length)\nprocess.exitCode = 7\n",
    },
    'scripts/run-sh.sh': {
      cmd: 'sh',
      mark: '#',
      text: '#!/bin/sh\n# Shell.\nset -eu\necho ran 2\nexit 7\n',
    },
    'scripts/run-py.py': {
      cmd: 'python3',
      mark: '#',
      text:
        '"""Doc."""\nfrom __future__ import annotations\nimport sys\nprint("ran", 2)\n' +
        'assert __doc__ == "Doc."\nsys.exit(7)\n',
    },
  }
  // Hand-formatted on purpose: only the entries may change.
  const BASELINE = `{
  "files": {
    "scripts/solo.mjs": { "n": [1, 2] },
    "scripts/live.mts":   1,
    "tests/solo.test.ts": 2
  },
  "deep": [{ "only": ["scripts/solo.d.mts"] }],
  "list": ["scripts/a.mts", "scripts/solo.mjs", "scripts/solo.mjs.map/x", "scripts/used-long-ago.mts"]
}
`
  const PRUNED = `{
  "files": {
    "scripts/live.mts":   1
  },
  "deep": [{ "only": [] }],
  "list": ["scripts/a.mts", "scripts/solo.mjs.map/x"]
}
`
  const OTHER_BASELINE = '{"b":1,   "a":["other/scripts/solo.mjs"]}'
  let sweep: Sweep
  let mainBefore: string

  const date = (daysAgo: number): string => new Date(NOW - daysAgo * DAY).toISOString().slice(0, 10)
  const archived = (path: string): string => {
    const { branch } = sweep.repos.find(r => r.repo === 'land-15d')!.applied!
    const table = git('land-15d', NOW, 'show', `${branch}:scripts/archived-scripts.md`)
    return table.split('\n').find(line => line.startsWith(`${path} |`))!
  }

  before(() => {
    repo('land-6d', { 'scripts/six.mts': TOOL })
    repo('land-10d', {
      'scripts/ten.mts': TOOL,
      'scripts/ten-tested.mts': TOOL,
      'tests/ten.test.ts': "import '../scripts/ten-tested.mts'\n",
    })
    repo('land-15d', {
      'docs/ops.md': 'Run `scripts/in-doc.mts`.\n',
      'scripts/in-doc.mts': TOOL,
      'scripts/solo.mjs': '/** Solo | tool. */\nexport const solo = 1\n',
      'scripts/solo.d.mts': 'export declare const solo: number\n',
      'tests/solo.test.ts': "import '../scripts/solo.mjs'\n",
      'scripts/used-here.mts': TOOL,
      'scripts/used-there.mts': TOOL,
      'scripts/used-long-ago.mts': TOOL,
      'scripts/odd-entry.mts': TOOL,
      'scripts/leased.mts': TOOL,
      'scripts/edited.sh': 'echo\n',
      'scripts/edited-long-ago.sh': '# Edited.\necho\n',
      'scripts/one-baseline.json': BASELINE,
      'scripts/other-baseline.json': OTHER_BASELINE,
      'scripts/odd-baseline.json': '{ "keys": ["scripts/odd-entry.mts::main"] }\n',
      'scripts/gains-caller.mts': TOOL,
    })
    repo('by-import', { 'scripts/imported.mts': TOOL })
    repo('runs', {
      ...Object.fromEntries(Object.entries(runs).map(([path, { text }]) => [path, text])),
      'scripts/state-dir-reads-baseline.json':
        '{"version":1,"files":{"scripts/lib/script-beacon.mts":1}}\n',
    })

    // Beacons are committed today; the clock must follow the merge into main, back-dated per repo.
    const planted = new Sweep(REPOS, ['--apply'])
    const age: Record<string, number> = { 'land-6d': 6, 'land-10d': 10 }
    for (const { repo: name, applied } of planted.repos) {
      assert.equal(applied!.commits.length, 1)
      const at = NOW - (age[name] ?? 15) * DAY
      git(name, at, 'merge', '-q', '--no-ff', '-m', 'land beacons', applied!.branch)
      git(name, at, 'branch', '-q', '-D', applied!.branch)
    }

    const row = (path: string, days = 1) =>
      `${JSON.stringify({ path, repo: 'land-15d', ts: new Date(NOW - days * DAY).toISOString(), host: 'qa' })}\n`
    writeFileSync(ledger, row('scripts/used-here.mts') + row('scripts/used-long-ago.mts', 8))
    put(root, { 'hosts/node-a/.config/kovo/script-usage.jsonl': row('scripts/used-there.mts') })
    const imported = spawnSync(process.execPath, ['-e', "import('./scripts/imported.mts')"], {
      cwd: join(root, 'by-import'),
      env: env(),
    })
    assert.equal(imported.status, 0)

    const append = (path: string) => ({
      [path]: `${readFileSync(join(root, 'land-15d', path), 'utf8')}echo more\n`,
    })
    commit('land-15d', NOW - 9 * DAY, append('scripts/edited-long-ago.sh'))
    commit('land-15d', NOW - DAY, {
      ...append('scripts/edited.sh'),
      'package.json': '{"scripts":{"x":"node scripts/gains-caller.mts"}}\n',
    })
    git('land-15d', NOW, 'worktree', 'add', '-q', '-b', 'agents/x', join(root, 'worker'))
    put(join(root, 'worker'), { 'scripts/leased.mts': 'console.log(1)\n' })
    mainBefore = git('land-15d', NOW, 'rev-parse', 'main')
    sweep = new Sweep(REPOS, ['--apply'])
  })

  it('the window is 7 days, or 14 when a test mentions the script', () => {
    assert.equal(sweep.state('scripts/six.mts'), 'watch')
    assert.equal(sweep.state('scripts/ten.mts'), 'due')
    assert.equal(sweep.state('scripts/ten-tested.mts'), 'watch')
    assert.equal(sweep.state('scripts/solo.mjs'), 'due')
  })
  it('a doc mention holds the script', () =>
    sweep.held('scripts/in-doc.mts', /^doc-reference: land-15d:docs\/ops\.md$/))
  it('a recent use on this host or a pool host holds the script and keeps the beacon', () => {
    const { branch } = sweep.repos.find(r => r.repo === 'land-15d')!.applied!
    for (const path of ['scripts/used-here.mts', 'scripts/used-there.mts']) {
      assert.deepEqual(sweep.of(path), {
        state: 'held',
        path,
        beacon: 'none',
        reasons: [`used ${date(1)}`],
      })
      assert.match(git('land-15d', NOW, 'show', `${branch}:${path}`), /\[stale-watch\]/)
    }
  })
  it('a use older than the window no longer holds', () => {
    assert.equal(sweep.state('scripts/used-long-ago.mts'), 'due')
    assert.match(archived('scripts/used-long-ago.mts'), new RegExp(`\\| ${date(8)} \\|`))
  })
  it('a script that gained a caller loses its beacon', () =>
    assert.equal(sweep.state('scripts/gains-caller.mts'), 'unwatch'))
  it('an active lease holds the script', () =>
    sweep.held('scripts/leased.mts', /^active-lease: scripts\/leased\.mts$/))
  it('an edit restarts the clock; the script is due one window later', () => {
    assert.equal(sweep.state('scripts/edited.sh'), 'watch')
    const dueAt = Date.parse(sweep.of('scripts/edited.sh')!.dueAt!)
    assert.equal(dueAt, Math.floor((NOW + 6 * DAY) / 1000) * 1000)
    assert.equal(sweep.state('scripts/edited-long-ago.sh'), 'due')
    assert.match(archived('scripts/edited-long-ago.sh'), new RegExp(`none since ${date(9)}`))
  })
  it('a baseline mention that is not an entry of the path holds the script', () =>
    sweep.held('scripts/odd-entry.mts', /^baseline-entry: scripts\/odd-baseline\.json$/))
  it('a beaconed module run through another entry point holds the script', () =>
    sweep.held('scripts/imported.mts', /^unattributed-use$/))

  it('an unreadable host or a torn ledger row blocks every deletion', () => {
    const down = new Sweep(REPOS, [], ['node-a', 'node-down'])
    down.held('scripts/ten.mts', /ledger-unreadable: node-down \(no route/)
    down.held('scripts/solo.mjs', /ledger-unreadable: node-down/)
    const text = readFileSync(ledger, 'utf8')
    writeFileSync(ledger, `${text}{"path":"scr`)
    const torn = new Sweep(REPOS)
    writeFileSync(ledger, text)
    torn.held('scripts/ten.mts', /ledger-unreadable: local \(malformed/)
    assert.deepEqual(
      [...down.repos, ...torn.repos].flatMap(r => r.due),
      [],
    )
  })

  it('a dangling link and a masked unit do not block', () => {
    for (const link of ['dangling.service', 'masked.service'])
      assert.ok(lstatSync(join(system, link)).isSymbolicLink())
    assert.equal(sweep.state('scripts/ten.mts'), 'due')
  })
  const blocks = (target: string, code: RegExp): void => {
    const link = join(system, 'unreadable.service')
    symlinkSync(target, link)
    try {
      const blocked = new Sweep(REPOS)
      blocked.held('scripts/ten.mts', code)
      assert.deepEqual(
        blocked.repos.flatMap(r => r.due),
        [],
      )
    } finally {
      rmSync(link)
    }
  }
  it('a link that resolves only to itself blocks every deletion', () =>
    blocks('unreadable.service', /system-unreadable: .*unreadable\.service: ELOOP/))
  it(
    'an unreadable link target blocks every deletion',
    { skip: process.getuid?.() === 0 && 'root reads every file' },
    () => {
      put(root, { 'elsewhere/secret.service': '[Service]\n' })
      chmodSync(join(root, 'elsewhere/secret.service'), 0)
      blocks('../elsewhere/secret.service', /system-unreadable: .*unreadable\.service: EACCES/)
    },
  )

  it('--apply deletes the script, its test, declaration and baseline entries; the archive row restores it', () => {
    const { applied } = sweep.repos.find(r => r.repo === 'land-15d')!
    const [, deletion, archive] = applied!.commits.map(c => c.sha)
    assert.equal(applied!.commits.length, 3)
    assert.equal(git('land-15d', NOW, 'rev-parse', 'main'), mainBefore)
    assert.equal(git('land-15d', NOW, 'status', '--porcelain'), '')
    assert.deepEqual(
      git('land-15d', NOW, 'show', '--name-only', '--format=', deletion!).split('\n'),
      [
        'scripts/edited-long-ago.sh',
        'scripts/one-baseline.json',
        'scripts/solo.d.mts',
        'scripts/solo.mjs',
        'scripts/used-long-ago.mts',
        'tests/solo.test.ts',
      ],
    )
    assert.equal(git('land-15d', NOW, 'rev-parse', applied!.branch), archive)
    const also = ['scripts/solo.d.mts', 'tests/solo.test.ts']
    const row = archived('scripts/solo.mjs')
    assert.equal(
      row,
      `scripts/solo.mjs | none since ${date(15)} | ${deletion} | Solo / tool. (also: ${also.join(', ')})`,
    )

    git('land-15d', NOW, 'checkout', '-q', applied!.branch)
    assert.ok(!existsSync(join(root, 'land-15d/scripts/solo.mjs')))
    const text = (path: string) => readFileSync(join(root, 'land-15d', path), 'utf8')
    assert.equal(text('scripts/one-baseline.json'), PRUNED)
    assert.equal(text('scripts/other-baseline.json'), OTHER_BASELINE)

    const listed = /\(also: (.*)\)$/.exec(row)![1]!.split(', ')
    git('land-15d', NOW, 'checkout', `${deletion}^`, '--', 'scripts/solo.mjs', ...listed)
    for (const path of ['scripts/solo.mjs', ...also])
      assert.equal(text(path).trim(), git('land-15d', NOW, 'show', `main:${path}`), path)
  })

  for (const [path, { cmd, mark }] of Object.entries(runs))
    it(`${path}: logs the run, stays off stdout, keeps the exit code, is off under NODE_TEST_CONTEXT`, () => {
      const own = join(root, 'run-state', path)
      const run = (extra: NodeJS.ProcessEnv) =>
        spawnSync(cmd, [path], {
          cwd: join(root, 'runs'),
          env: { ...env(), KOVO_STATE_DIR: own, ...extra },
          encoding: 'utf8',
        })
      const quiet = run({ NODE_TEST_CONTEXT: 'child-v8' })
      assert.deepEqual([quiet.status, quiet.stdout, quiet.stderr], [7, 'ran 2\n', ''])
      assert.ok(!existsSync(own))

      const loud = run({})
      assert.deepEqual([loud.status, loud.stdout], [7, 'ran 2\n'])
      const keep = `add a caller or "${mark} @keep-rare: <reason>" to keep it`
      assert.equal(
        loud.stderr,
        `[stale-watch] ${path} has no caller and is due for deletion; ${keep}\n`,
      )
      const row = JSON.parse(readFileSync(join(own, 'script-usage.jsonl'), 'utf8')) as Record<
        string,
        string
      >
      assert.deepEqual([row.path, row.repo], [path, 'runs'])
      assert.ok(row.host && !Number.isNaN(Date.parse(row.ts!)))

      const blocked = run({ KOVO_STATE_DIR: '/dev/null/state' })
      assert.deepEqual([blocked.status, blocked.stdout], [7, 'ran 2\n'])
    })

  it('check-state-dir-reads exempts the planted shell line only byte for byte', () => {
    const check = () =>
      spawnSync(process.execPath, [
        join(SCRIPTS, 'check-state-dir-reads.mts'),
        '--root',
        join(root, 'runs'),
      ]).status
    assert.equal(check(), 0)
    const file = join(root, 'runs/scripts/run-sh.sh')
    writeFileSync(file, readFileSync(file, 'utf8').replace('|| :', '|| : ; true'))
    assert.equal(check(), 1)
  })
})

it('--apply without --repo is a usage error', () =>
  assert.equal(spawnSync(process.execPath, [SWEEP, '--apply'], { env: env() }).status, 2))
