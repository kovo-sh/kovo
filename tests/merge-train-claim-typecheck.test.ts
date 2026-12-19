/**
 * GATE-FAIL-SOURCES b: typecheck blame for the merge train (scripts/lib/merge-train-claim-typecheck.mts).
 *   - Units: tsc `--pretty false` error files + positions (fail closed on an unparsable line), and error file ->
 *     exactly one touching member (unmapped / shared files keep today's split).
 *   (scripts/merge-batch.mjs's typecheck / static-check ejection: merge-train-claim-typecheck-batch.test.ts,
 *   merge-batch-static-blame.test.ts.)
 *   - scripts/lib/merge-train-queued-recheck.mts (spawned for real): <base> + every queued ticket typechecked as ONE
 *     tree through the merged tree's own real `scripts/lib/incremental-tsc.mts` and the real compiler; the ticket
 *     calling an API the landed sibling changed settles STATIC_COLLISION, the unrelated ticket stays queued; a
 *     ticket whose error file a queued sibling broke is kept (the rest, re-typechecked without it, stays red).
 * Hermetic: temp git repos under the kovo tmp dir, a PATH-free `worker-gate.sh --print-parallelism` stub, no network.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  attributeTypecheckErrors,
  restTypecheckVerdict,
  type RestRegate,
  type RecheckTicket,
  tscErrorFiles,
} from '../scripts/lib/merge-train-claim-typecheck.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)
const RECHECK = join(ROOT, 'scripts', 'lib', 'merge-train-queued-recheck.mts')
const GIT_ENV: Record<string, string | undefined> = {
  ...process.env,
  GIT_AUTHOR_NAME: 'tc-test',
  GIT_AUTHOR_EMAIL: 'tc@test.local',
  GIT_COMMITTER_NAME: 'tc-test',
  GIT_COMMITTER_EMAIL: 'tc@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

const diag = (file: string) => `${file}(2,7): error TS2554: Expected 2 arguments, but got 1.`

describe('units', () => {
  test('tsc error files: every diagnostic names a repo file, else unparsable (fail closed)', () => {
    const ok = tscErrorFiles(
      `${diag('src/b.ts')}\n  continuation\n${diag('src/a.ts')}\n${diag('src/b.ts')}\n`,
    )
    assert.equal(ok.kind, 'files')
    if (ok.kind === 'files') {
      assert.deepEqual(ok.files, ['src/a.ts', 'src/b.ts'])
      assert.equal(ok.lines.get('src/b.ts')?.length, 2)
      assert.deepEqual(ok.at, [
        { file: 'src/b.ts', line: 2 },
        { file: 'src/a.ts', line: 2 },
        { file: 'src/b.ts', line: 2 },
      ])
    }
    assert.equal(tscErrorFiles('error TS5083: Cannot read file tsconfig.json.').kind, 'unparsable')
    assert.equal(tscErrorFiles(diag('/abs/x.ts')).kind, 'unparsable')
    assert.equal(tscErrorFiles(diag('../up.ts')).kind, 'unparsable')
    assert.equal(tscErrorFiles('typecheck: checkers=2\n').kind, 'unparsable')
  })

  test('attribution: one touching member each, else kept', () => {
    const m = (name: string, ...files: string[]) => ({
      member: name,
      name,
      touched: new Set(files),
    })
    const members = [m('a', 'src/a.ts'), m('b', 'src/b.ts', 'src/s.ts'), m('c', 'src/s.ts')]
    assert.deepEqual(attributeTypecheckErrors(['src/a.ts', 'src/b.ts'], members), {
      kind: 'eject',
      owners: [
        { member: 'a', files: ['src/a.ts'] },
        { member: 'b', files: ['src/b.ts'] },
      ],
    })
    assert.deepEqual(attributeTypecheckErrors(['src/a.ts', 'src/x.ts'], members), {
      kind: 'kept',
      reason: 'no member touches src/x.ts',
    })
    assert.deepEqual(attributeTypecheckErrors(['src/s.ts'], members), {
      kind: 'kept',
      reason: 'src/s.ts touched by b,c',
    })
  })
})

describe('rest re-typecheck (restTypecheckVerdict)', () => {
  const t = (id: string): RecheckTicket => ({
    id,
    branch: `agents/${id}`,
    sha: id.repeat(40),
    rev: `${id}rev`,
    files: [],
    conflicted: [],
  })
  const regate: RestRegate = {
    kind: 'regate',
    secs: 3,
    ejected: new Map([['B', 'typecheck errors in src/b.ts']]),
    owners: [t('B')],
    rest: [t('A')],
  }
  const ran = (rc: number | null, extra: Record<string, { rc: number; output: string }> = {}) => {
    const f = new Map(Object.entries({ 'tsc:rest:load': { rc: 0, output: '' }, ...extra }))
    if (rc !== null) {
      f.set('tsc:rest', { rc, output: rc ? diag('src/b.ts') : '' })
      f.set('tsc:rest:secs', { rc: 0, output: '2' })
    }
    return { kind: 'ran' as const, read: (k: string) => f.get(k) }
  }
  test('green rest ejects the candidates (wall time = group + rest)', () => {
    const v = restTypecheckVerdict(regate, ran(0))
    assert.equal(v.outcome, 'green')
    assert.deepEqual(v.tc, { kind: 'eject', secs: 5, ejected: regate.ejected })
  })
  test('red rest, failed re-check, unchecked rest: nobody ejected', () => {
    const red = restTypecheckVerdict(regate, ran(2))
    assert.equal(red.outcome, 'red')
    assert.equal(red.tc.kind, 'kept')
    assert.match(red.tc.kind === 'kept' ? red.tc.reason : '', /rest without agents\/B still fails/)
    assert.equal(restTypecheckVerdict(regate, ran(null)).outcome, 'error')
    const killed = restTypecheckVerdict(regate, ran(137))
    assert.deepEqual([killed.outcome, killed.tc.kind], ['error', 'kept'])
    const load = restTypecheckVerdict(
      regate,
      ran(0, { 'tsc:rest:load': { rc: 128, output: 'bad' } }),
    )
    assert.deepEqual([load.outcome, load.tc.kind], ['error', 'kept'])
    const none = restTypecheckVerdict(regate, { kind: 'unchecked', reason: 'unplaced: no node' })
    assert.deepEqual([none.outcome, none.tc.kind], ['unchecked', 'kept'])
  })
})

function gitIn(repo: string, env = GIT_ENV) {
  return (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
}

function commitFiles(repo: string, files: Record<string, string>, msg: string): string {
  const git = gitIn(repo)
  for (const [f, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), body)
  }
  git('add', '-A')
  git('commit', '-q', '-m', msg)
  return git('rev-parse', 'HEAD')
}

/** The merged tree's own typecheck entry + the static checks the recheck batch runs (copied from this checkout). */
const COPIED = [
  'scripts/check-clones.ts',
  'scripts/lib/path-aliases.ts',
  'scripts/path-moves.json',
  'scripts/check-oxfmt-changed.mjs',
  '.oxfmtrc.json',
  'scripts/lib/incremental-tsc.mts',
  'scripts/lib/tsc-seed.mts',
  'scripts/check-tsc-budget.ts',
]
const TSCONFIG = {
  compilerOptions: {
    strict: true,
    noEmit: true,
    module: 'nodenext',
    allowImportingTsExtensions: true,
    types: [],
  },
  include: ['src'],
}
/** `worker-gate.sh --print-parallelism` contract: the resolved plan JSON (the recheck reads `tscHeapMb`). */
const GATE_STUB = `#!/usr/bin/env bash\n[ "$1" = --print-parallelism ] || exit 2\necho '{"cpus":2,"tscHeapMb":2048}'\n`

type Entry = { branch: string; state: string; status: string | null; reason?: string }

/** A hermetic repo whose `base` commit holds `src` (+ the copied checks), a branch helper and the real recheck CLI. */
function recheckRepo(t: { after: (fn: () => void) => void }, src: Record<string, string>) {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-tc-recheck-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const queue = join(dir, 'state', 'queue.json')
  mkdirSync(repo, { recursive: true })
  for (const f of COPIED) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    copyFileSync(join(ROOT, f), join(repo, f))
  }
  symlinkSync(realpathSync(join(ROOT, 'node_modules')), join(repo, 'node_modules'))
  const git = gitIn(repo)
  git('init', '-q', '-b', 'main')
  const baseline = {
    version: 1,
    dir: 'src/server',
    minLines: 6,
    groups: [],
    ticketedSafetyPrimitiveDebt: [],
  }
  commitFiles(
    repo,
    {
      '.gitignore': '/node_modules\n/.kovo\n',
      'tsconfig.json': `${JSON.stringify(TSCONFIG, null, 2)}\n`,
      'package-lock.json': '{}\n',
      'scripts/worker-gate.sh': GATE_STUB,
      'scripts/clone-baseline.json': `${JSON.stringify(baseline, null, 2)}\n`,
      ...src,
    },
    'base',
  )
  git('branch', 'base')
  const shas: Record<string, string> = {}
  const branch = (name: string, files: Record<string, string>) => {
    git('checkout', '-q', '-b', name, 'base')
    shas[name] = commitFiles(repo, files, name)
    git('checkout', '-q', 'main')
  }
  const recheck = () => {
    for (const b of Object.keys(shas)) q.enqueueBranch({ branch: b, sha: shas[b] }, { file: queue })
    return spawnSync(
      process.execPath,
      [RECHECK, '--repo', repo, '--base', 'main', '--queue', queue],
      {
        cwd: repo,
        encoding: 'utf8',
        env: {
          ...GIT_ENV,
          KOVO_TMPDIR: join(dir, 'kovo-tmp'),
          KOVO_TSC_CACHE_DIR: join(dir, 'tsc-cache'),
        },
      },
    )
  }
  const ticket = (b: string): Entry => q.readQueue(queue).entries.find((e: Entry) => e.branch === b)
  return { repo, git, shas, branch, recheck, ticket }
}

test('queued recheck: <base> + queued group typechecked once; the caller of the changed API settles STATIC_COLLISION', t => {
  const { repo, git, shas, branch, recheck, ticket } = recheckRepo(t, {
    'src/server/label.ts': 'export function label(a: string): string {\n  return a\n}\n',
  })
  branch('agents/caller', {
    'src/server/use.ts': "import { label } from './label.ts'\n\nexport const used = label('x')\n",
  })
  branch('agents/unrelated', { 'src/server/other.ts': 'export const other = 2\n' })
  // The sibling that landed: `label` grew a required parameter (the queued caller is green alone on `base`).
  const main = commitFiles(
    repo,
    {
      'src/server/label.ts':
        'export function label(a: string, n: number): string {\n  return `${a}${n}`\n}\n',
    },
    'sibling landed',
  )
  const r = recheck()
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /clean=1 failed=1 skipped=0 error=0 unplaced=0 /)
  assert.match(r.stdout, / typecheck=eject typecheck_s=\d+ typecheck_group=2$/m)
  assert.match(
    r.stdout,
    /^QUEUED_RECHECK_TYPECHECK_REST GREEN owners=agents\/caller rest=agents\/unrelated typecheck=eject$/m,
  )
  const caller = ticket('agents/caller')
  assert.equal(caller.state, 'failed', r.stdout)
  assert.equal(caller.status, 'STATIC_COLLISION')
  const reason = String(caller.reason)
  assert.match(reason, /typecheck errors in src\/server\/use\.ts merged with /)
  assert.ok(reason.includes(main.slice(0, 12)), `names the landed main sha: ${reason}`)
  assert.match(reason, /sibling\(s\) agents\/unrelated@[0-9a-f]{12}/)
  assert.match(reason, /src\/server\/use\.ts\(3,\d+\): error TS\d+/)
  assert.equal(ticket('agents/unrelated').state, 'queued')
  assert.equal(ticket('agents/unrelated').status, null)
  assert.equal(
    git('rev-parse', 'agents/caller'),
    shas['agents/caller'],
    'the branch is never rewritten',
  )
  assert.equal(git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
})

test("queued recheck: a sibling broke the only-toucher's file; the rest stays red without it, nobody is ejected", t => {
  const { git, branch, recheck, ticket } = recheckRepo(t, {
    'src/server/label.ts': 'export const keep = 1\nexport const old = 2\n',
    'src/server/use.ts': "import { old } from './label.ts'\n\nexport const used = old\n",
  })
  // A drops `old` (use.ts imports it); B edits an unrelated line of use.ts: the error lands in use.ts (B only).
  branch('agents/drop-old', { 'src/server/label.ts': 'export const keep = 1\n' })
  branch('agents/edit-use', {
    'src/server/use.ts':
      "import { old } from './label.ts'\n\nexport const used = old\nexport const more = 3\n",
  })
  const r = recheck()
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /clean=2 failed=0 skipped=0 error=0 unplaced=0 /)
  assert.match(
    r.stdout,
    /^QUEUED_RECHECK_TYPECHECK_REST RED owners=agents\/edit-use rest=agents\/drop-old reason="rest without agents\/edit-use still fails/m,
  )
  assert.match(
    r.stdout,
    / typecheck=kept typecheck_s=\d+ typecheck_group=2 typecheck_reason="rest without /,
  )
  for (const b of ['agents/drop-old', 'agents/edit-use']) {
    assert.equal(ticket(b).state, 'queued', r.stdout)
    assert.equal(ticket(b).status, null)
  }
  assert.equal(git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
})
