/**
 * scripts/stale-script-sweep.mts end to end over throwaway git repos: caller rules, the beacon clock read from the
 * first-parent history of `main`, fail-closed holds, and the three `--apply` commits. Only the outer edges are faked:
 * the clock, the system dir, and an `ssh` shim that runs the remote command in a per-host HOME.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { isShellBeacon } from '../scripts/lib/stale-sweep-beacon.mts'
import type { Verdict } from '../scripts/lib/stale-sweep-plan.mts'
import { main } from '../scripts/stale-script-sweep.mts'

const SWEEP = resolve(import.meta.dirname, '../scripts/stale-script-sweep.mts')
const DAY = 86_400_000
const T0 = Date.parse('2026-01-05T00:00:00Z')
const TOOL = 'scripts/alpha-tool.mts'
const TOOL_TEXT =
  "// Prints alpha | beta.\nimport { argv } from 'node:process'\nconsole.log('alpha', argv.length)\n"

const root = mkdtempSync(join(tmpdir(), 'stale-sweep-'))
after(() => rmSync(root, { recursive: true, force: true }))

const ssh = join(root, 'ssh-shim')
writeFileSync(
  ssh,
  `#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\n[ -d "${root}/hosts/$2" ] || { echo "no route to $2" >&2; exit 255; }\n` +
    `HOME="${root}/hosts/$2" exec sh -c "$3"\n`,
)
chmodSync(ssh, 0o755)
mkdirSync(join(root, 'hosts', 'node-a'), { recursive: true })

type Files = Record<string, string>
const put = (dir: string, files: Files): void => {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true })
    writeFileSync(join(dir, path), text)
  }
}

let serial = 0
interface Report {
  verdicts: Verdict[]
  branch: string | null
  commits: { sha: string; subject: string }[]
}

class Sandbox {
  readonly dir = join(root, `case-${serial++}`)
  readonly state = join(this.dir, 'state')
  readonly system = join(this.dir, 'system')
  nodes = ['node-a']

  constructor() {
    mkdirSync(this.state, { recursive: true })
    mkdirSync(this.system)
  }
  /** NODE_TEST_CONTEXT is dropped so a beacon run by a test case behaves like one run by a person. */
  env(at = T0): NodeJS.ProcessEnv {
    const { NODE_TEST_CONTEXT: _, ...rest } = process.env
    const date = new Date(at).toISOString()
    return {
      ...rest,
      ...{ GIT_AUTHOR_NAME: 'qa', GIT_AUTHOR_EMAIL: 'qa@example.test', GIT_AUTHOR_DATE: date },
      ...{
        GIT_COMMITTER_NAME: 'qa',
        GIT_COMMITTER_EMAIL: 'qa@example.test',
        GIT_COMMITTER_DATE: date,
      },
      ...{ KOVO_STATE_DIR: this.state, KOVO_CACHE_DIR: join(this.dir, 'cache'), KOVO_SSH_BIN: ssh },
      KOVO_COMPUTE_POOL: JSON.stringify(['local', ...this.nodes].map(name => ({ name }))),
    }
  }
  git(repo: string, at: number, ...args: string[]): string {
    return execFileSync('git', args, { cwd: repo, env: this.env(at), encoding: 'utf8' }).trim()
  }
  repo(name: string, files: Files): string {
    const dir = join(this.dir, name)
    put(dir, files)
    this.git(dir, T0, 'init', '-q', '-b', 'main')
    this.commit(dir, T0, 'base')
    return dir
  }
  commit(repo: string, at: number, message: string): void {
    this.git(repo, at, 'add', '-A')
    this.git(repo, at, 'commit', '-qm', message)
  }
  sweep(repos: string[], at: number, ...flags: string[]): Report[] {
    let out = ''
    let err = ''
    const argv = [
      ...repos.flatMap(r => ['--repo', r]),
      '--system-dir',
      this.system,
      '--json',
      ...flags,
    ]
    // applyPlan commits with the ambient identity, so it is set process-wide for the call.
    const saved = { ...process.env }
    Object.assign(process.env, this.env(at))
    try {
      const code = main(argv, {
        env: this.env(at),
        now: () => at,
        out: t => void (out += t),
        err: t => void (err += t),
      })
      assert.equal(code, 0, err)
    } finally {
      for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key]
      Object.assign(process.env, saved)
    }
    type Raw = Record<Verdict['state'], Verdict[]> & {
      applied: { branch: string; commits: Report['commits'] } | null
    }
    return (JSON.parse(out) as { repos: Raw[] }).repos.map(r => ({
      verdicts: [...r.watch, ...r.due, ...r.held, ...r.unwatch],
      branch: r.applied?.branch ?? null,
      commits: r.applied?.commits ?? [],
    }))
  }
  verdict(repos: string[], at: number, path = TOOL): Verdict | undefined {
    return this.sweep(repos, at)[0]!.verdicts.find(v => v.path === path)
  }
  /** Plant beacons at T0 and merge the sweep branch one day later: the clock must start at the merge. */
  plant(repo: string): number {
    const [report] = this.sweep([repo], T0, '--apply')
    const landed = T0 + DAY
    this.git(repo, landed, 'merge', '-q', '--no-ff', '-m', 'land beacons', report!.branch!)
    return landed
  }
  used(path: string, repo: string, at: number): void {
    const row = { path, repo, ts: new Date(at).toISOString(), host: 'qa' }
    writeFileSync(join(this.state, 'script-usage.jsonl'), `${JSON.stringify(row)}\n`)
  }
}

const heldFor = (v: Verdict | undefined, reason: RegExp): void => {
  assert.equal(v?.state, 'held', JSON.stringify(v))
  assert.match(v.reasons.join('; '), reason)
}

describe('static callers', () => {
  it('a mention in a sibling repo is a caller; none anywhere is a watch', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', { [TOOL]: TOOL_TEXT })
    const sibling = s.repo('app-b', {
      'routines/weekly.json': '{"run":"node ../app-a/scripts/alpha-tool.mts"}\n',
    })
    assert.equal(s.verdict([repo], T0)?.state, 'watch')
    assert.equal(s.verdict([repo, sibling], T0), undefined)
  })

  it('a systemd unit is a caller', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', { [TOOL]: TOOL_TEXT })
    put(s.system, {
      'alpha.service': '[Service]\nExecStart=node %h/app-a/scripts/alpha-tool.mts\n',
    })
    assert.equal(s.verdict([repo], T0), undefined)
  })

  it('loading a directory calls every file in it; listing or spawning from the script root does not', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', {
      [TOOL]: TOOL_TEXT,
      'scripts/plugins/one.mts': TOOL_TEXT,
      'scripts/jobs/two.sh': 'echo two\n',
      'scripts/bench-x.mts': TOOL_TEXT,
      'src/load.ts':
        "import { readdirSync } from 'node:fs'\nimport { join } from 'node:path'\nconst DIR = join(ROOT, 'scripts', 'plugins')\n" +
        'for (const f of readdirSync(DIR)) await import(join(DIR, f))\n',
      'src/lint.ts': "readdirSync('scripts')\n",
      'src/run.ts':
        'spawn(node, [`scripts/${name}`])\nspawn(node, [`scripts/bench-${name}.mts`])\n',
      Makefile: 'all:\n\tfor f in scripts/jobs/*.sh; do sh $$f; done\n',
    })
    assert.deepEqual(
      s.sweep([repo], T0)[0]!.verdicts.map(v => v.path),
      [TOOL],
    )
  })

  it('@keep-rare needs a reason', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', {
      'scripts/kept.sh': '#!/bin/sh\n# @keep-rare: yearly key rotation\necho\n',
      'scripts/empty.sh': '#!/bin/sh\n# @keep-rare:\necho\n',
    })
    assert.deepEqual(
      s.sweep([repo], T0)[0]!.verdicts.map(v => v.path),
      ['scripts/empty.sh'],
    )
  })

  it('a shared test is a caller; a dedicated one is deleted with the script and its declaration', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', {
      'src/live.ts': 'export const live = 1\n',
      'scripts/shared.mts': TOOL_TEXT,
      'scripts/solo.mjs': '/** Solo tool. */\nexport const solo = 1\n',
      'scripts/solo.d.mts': 'export declare const solo: number\n',
      'tests/shared.test.ts': "import '../scripts/shared.mts'\nimport '../src/live.ts'\n",
      'tests/solo.test.ts': "import '../scripts/solo.mjs'\n",
    })
    const landed = s.plant(repo)
    // A test mentions it, so the window is 14 days.
    assert.equal(s.verdict([repo], landed + 13 * DAY, 'scripts/solo.mjs')?.state, 'watch')
    const [report] = s.sweep([repo], landed + 14 * DAY, '--apply')
    assert.deepEqual(
      report!.verdicts.map(v => [v.path, v.state]),
      [['scripts/solo.mjs', 'due']],
    )
    assert.deepEqual(
      s.git(repo, T0, 'show', '--name-only', '--format=', report!.commits[0]!.sha).split('\n'),
      ['scripts/solo.d.mts', 'scripts/solo.mjs', 'tests/solo.test.ts'],
    )
  })
})

describe('clock and holds', () => {
  it('an unmentioned script is due 7 days after the beacon landed on main', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', { [TOOL]: TOOL_TEXT })
    const landed = s.plant(repo)
    assert.equal(s.verdict([repo], landed + 7 * DAY - 1)?.state, 'watch')
    assert.equal(s.verdict([repo], landed + 7 * DAY)?.state, 'due')
  })

  it('a doc mention holds the script until the doc drops it', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', {
      [TOOL]: TOOL_TEXT,
      'docs/ops.md': 'Run `scripts/alpha-tool.mts`.\n',
    })
    const landed = s.plant(repo)
    heldFor(s.verdict([repo], landed + 30 * DAY), /^doc-reference: app-a:docs\/ops\.md$/)
    put(repo, { 'docs/ops.md': 'Nothing here.\n' })
    s.commit(repo, landed + 30 * DAY, 'drop doc')
    assert.equal(s.verdict([repo], landed + 30 * DAY)?.state, 'due')
  })

  it('a ledger row on this host or a pool host blocks deletion and removes the beacon', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', { [TOOL]: TOOL_TEXT })
    const landed = s.plant(repo)
    s.used(TOOL, 'app-a', landed + DAY)
    const [report] = s.sweep([repo], landed + 30 * DAY, '--apply')
    const [verdict] = report!.verdicts
    assert.equal(verdict?.state, 'unwatch')
    assert.match(verdict.reason, /^needs-caller-or-keep-rare/)
    assert.equal(s.git(repo, T0, 'show', `${report!.branch}:${TOOL}`), TOOL_TEXT.trim())

    rmSync(join(s.state, 'script-usage.jsonl'))
    const remote = join(root, 'hosts', 'node-used')
    const row = { path: TOOL, repo: 'app-a', ts: new Date(landed).toISOString(), host: 'node-used' }
    put(remote, { '.config/kovo/script-usage.jsonl': `${JSON.stringify(row)}\n` })
    s.nodes = ['node-a', 'node-used']
    assert.equal(s.verdict([repo], landed + 30 * DAY)?.state, 'unwatch')
  })

  it('an unreadable host, or a torn ledger row, blocks every deletion', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', { [TOOL]: TOOL_TEXT, 'scripts/beta.sh': 'echo beta\n' })
    const landed = s.plant(repo)
    s.nodes = ['node-a', 'node-down']
    for (const path of [TOOL, 'scripts/beta.sh'])
      heldFor(s.verdict([repo], landed + 30 * DAY, path), /ledger-unreadable: node-down \(no route/)
    s.nodes = ['node-a']
    writeFileSync(join(s.state, 'script-usage.jsonl'), '{"path":"scr')
    heldFor(s.verdict([repo], landed + 30 * DAY), /ledger-unreadable: local \(malformed/)
  })

  it('an active lease, or an edit after the beacon landed, holds the script', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', { [TOOL]: TOOL_TEXT, 'scripts/beta.sh': 'echo beta\n' })
    const landed = s.plant(repo)
    const worktree = join(s.dir, 'worker')
    s.git(repo, landed, 'worktree', 'add', '-q', '-b', 'agents/x', worktree)
    put(worktree, { [TOOL]: 'console.log(1)\n' })
    writeFileSync(
      join(repo, 'scripts/beta.sh'),
      `${readFileSync(join(repo, 'scripts/beta.sh'), 'utf8')}echo more\n`,
    )
    s.commit(repo, landed + DAY, 'edit beta')
    heldFor(s.verdict([repo], landed + 30 * DAY), /^active-lease: scripts\/alpha-tool\.mts$/)
    heldFor(s.verdict([repo], landed + 30 * DAY, 'scripts/beta.sh'), /^changed-after-beacon$/)
  })
})

describe('--apply', () => {
  it('commits beacons, deletions and archive rows on a new branch; the row restores the file', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', { [TOOL]: TOOL_TEXT })
    const landed = s.plant(repo)
    put(repo, { 'scripts/new-idle.sh': '#!/bin/sh\necho idle\n' })
    s.commit(repo, landed + DAY, 'add idle script')
    const before = s.git(repo, T0, 'rev-parse', 'main')

    const [report] = s.sweep([repo], landed + 7 * DAY, '--apply')
    assert.equal(report!.branch, 'agents/stale-scripts-20260113')
    assert.equal(report!.commits.length, 3)
    assert.equal(s.git(repo, T0, 'rev-parse', 'main'), before)
    assert.equal(s.git(repo, T0, 'status', '--porcelain'), '')

    const archive = s.git(repo, T0, 'show', `${report!.branch}:scripts/archived-scripts.md`)
    const deletion = report!.commits[1]!.sha
    assert.equal(
      archive.split('\n').at(-1),
      `${TOOL} | none since 2026-01-06 | ${deletion} | Prints alpha / beta.`,
    )

    s.git(repo, T0, 'checkout', '-q', report!.branch!)
    assert.ok(!existsSync(join(repo, TOOL)))
    s.git(repo, T0, 'checkout', `${deletion}^`, '--', TOOL)
    assert.match(readFileSync(join(repo, TOOL), 'utf8'), /console\.log\('alpha', argv\.length\)/)
  })
})

describe('beacons', () => {
  const scripts: Files = {
    [TOOL]:
      "import { argv } from 'node:process'\nconsole.log('ran', argv.length)\nprocess.exitCode = 7\n",
    'scripts/beta.sh': '#!/bin/sh\n# Beta.\nset -eu\necho ran 2\nexit 7\n',
    'scripts/gamma.py':
      '"""Gamma."""\nfrom __future__ import annotations\nimport sys\nprint("ran", 2)\nassert __doc__ == "Gamma."\nsys.exit(7)\n',
  }
  const runner: Files = {
    [TOOL]: process.execPath,
    'scripts/beta.sh': 'sh',
    'scripts/gamma.py': 'python3',
  }

  it('records the run, stays off stdout, keeps the exit code, and is off under NODE_TEST_CONTEXT', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', scripts)
    s.plant(repo)
    const ledger = join(s.state, 'script-usage.jsonl')
    for (const path of Object.keys(scripts)) {
      const run = (env: NodeJS.ProcessEnv) =>
        spawnSync(runner[path]!, [path], { cwd: repo, env, encoding: 'utf8' })

      const quiet = run({ ...s.env(), NODE_TEST_CONTEXT: 'child-v8' })
      assert.deepEqual([quiet.status, quiet.stdout, quiet.stderr], [7, 'ran 2\n', ''], path)
      assert.ok(!existsSync(ledger))

      const loud = run(s.env())
      assert.deepEqual([loud.status, loud.stdout], [7, 'ran 2\n'], loud.stderr)
      const mark = path === TOOL ? '//' : '#'
      const keep = `add a caller or "${mark} @keep-rare: <reason>" to keep it`
      assert.equal(
        loud.stderr,
        `[stale-watch] ${path} has no caller and is due for deletion; ${keep}\n`,
      )
      const row = JSON.parse(readFileSync(ledger, 'utf8')) as Record<string, string>
      assert.deepEqual([row.path, row.repo], [path, 'app-a'])
      assert.ok(row.host && !Number.isNaN(Date.parse(row.ts!)))
      rmSync(ledger)

      // An unwritable ledger must not change the script's result either.
      const blocked = run({ ...s.env(), KOVO_STATE_DIR: '/dev/null/state' })
      assert.deepEqual([blocked.status, blocked.stdout], [7, 'ran 2\n'], blocked.stderr)
    }
    const planted = readFileSync(join(repo, 'scripts/beta.sh'), 'utf8').split('\n')[2]!
    assert.ok(isShellBeacon(planted))
    assert.ok(!isShellBeacon(`${planted}; cat "$HOME/.config/kovo/x"`))
  })

  it('a beaconed module run through another entry point blocks deletion', () => {
    const s = new Sandbox()
    const repo = s.repo('app-a', { [TOOL]: TOOL_TEXT })
    const landed = s.plant(repo)
    const r = spawnSync(process.execPath, ['-e', `import('./${TOOL}')`], {
      cwd: repo,
      env: s.env(),
    })
    assert.equal(r.status, 0)
    heldFor(s.verdict([repo], Date.now() + DAY), /^unattributed-use$/)
    assert.ok(landed < Date.now())
  })
})

it('the real CLI prints a dry run, changes nothing, and refuses --apply without --repo', () => {
  const s = new Sandbox()
  const repo = s.repo('app-a', { [TOOL]: TOOL_TEXT })
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [SWEEP, ...args], { env: s.env(), encoding: 'utf8' })
  const dry = run('--repo', repo, '--system-dir', s.system)
  assert.equal(dry.status, 0, dry.stderr)
  assert.match(
    dry.stdout,
    /watch: 1\n {4}scripts\/alpha-tool\.mts {2}\(beacon to plant\)\n {2}due: 0/,
  )
  assert.equal(s.git(repo, T0, 'branch', '--format=%(refname:short)'), 'main')
  assert.equal(run('--apply').status, 2)
})
