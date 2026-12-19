/**
 * Queued-recheck group pre-check (merge-train-queued-recheck.mts + merge-train-group-precheck.mts): a member that
 * deletes a module <base> still imports, or that trips a static ratchet, is ejected STATIC_COLLISION before a batch
 * gate (after a green rest), while ambiguous blame stays `kept`, and the batch is placed in the merge-gate class.
 *
 * The CLI runs end to end on a temp repo whose tree carries its own fixture entries (the batch always runs the
 * tree's own `worker-gate.sh`, `incremental-tsc.mts`, `run-static-checks.ts`): a missing-relative-import "tsc" and
 * a `BANNED`-token ratchet stand in for the real ones. Local placement (node --test context, no pool).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  attributeTypecheckErrors,
  tscErrorFiles,
} from '../scripts/lib/merge-train-claim-typecheck.mts'
import {
  formatGroupPrecheck,
  type GroupPrecheckRow,
} from '../scripts/lib/merge-train-group-precheck.mts'
import { workloadClassOf } from '../scripts/lib/pool-admission-order.mts'
import { runBatchRemote } from '../scripts/lib/merge-train-queued-recheck.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queued-recheck.mts')
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)

/** Fixture tree entries: the batch runs these from the merged tree itself. */
const FIXTURE: Record<string, string> = {
  'tsconfig.json': '{}\n',
  'scripts/worker-gate.sh': [
    'case "$1" in',
    `  --print-parallelism) echo '{"tscHeapMb":null}' ;;`,
    `  --print-static-checks) printf 'fake ratchet\\tnode\\tscripts/fake-ratchet.mjs\\n' ;;`,
    'esac',
    '',
  ].join('\n'),
  // "tsc": every relative import of a root / lib / src .ts file must exist (tsc --pretty false grammar, exit 2).
  'scripts/lib/incremental-tsc.mts': `import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
const files = ['.', 'lib', 'src'].flatMap(d => existsSync(d) ? readdirSync(d).filter(f => f.endsWith('.ts')).map(f => join(d, f)) : [])
let bad = 0
for (const f of files) readFileSync(f, 'utf8').split('\\n').forEach((l, i) => {
  const m = /from '(\\.[^']+)'/.exec(l)
  if (m && !existsSync(join(dirname(f), m[1]))) {
    bad++
    console.log(f + '(' + (i + 1) + ',1): error TS2307: Cannot find module ' + "'" + m[1] + "'" + ' or its corresponding type declarations.')
  }
})
process.exit(bad ? 2 : 0)
`,
  'scripts/run-static-checks.ts': `import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
const specs = readFileSync(process.argv[process.argv.indexOf('--specs') + 1], 'utf8').split('\\n').filter(Boolean)
let failed = 0
for (const line of specs) {
  const [label, cmd, script, ...args] = line.split('\\t')
  const r = spawnSync(cmd === 'node' ? process.execPath : cmd, [script, ...args], { encoding: 'utf8' })
  process.stdout.write('\\n== ' + label + '\\n' + r.stdout)
  if (r.status !== 0) { failed++; process.stdout.write('FAILED: ' + label + ' (exit ' + r.status + ')\\n') }
}
process.exit(failed ? 1 : 0)
`,
  'scripts/fake-ratchet.mjs': `import { existsSync, readdirSync, readFileSync } from 'node:fs'
let bad = 0
for (const f of existsSync('src') ? readdirSync('src') : [])
  readFileSync('src/' + f, 'utf8').split('\\n').forEach((l, i) => { if (l.includes('BANNED')) { bad++; console.log('src/' + f + ':' + (i + 1) + ': banned token') } })
process.exit(bad ? 1 : 0)
`,
  'scripts/check-clones.ts': 'process.exit(0)\n',
  'scripts/check-oxfmt-changed.mjs': 'process.exit(0)\n',
  'lib/x.ts': 'export const x = 1\n',
  'y.ts': "import { x } from './lib/x.ts'\nexport const y = x\n",
  'src/a.ts':
    'export const a1 = 1\nexport const a2 = 2\nexport const a3 = 3\nexport const a4 = 4\n',
}

type Edit = Record<string, string | null>
interface Repo {
  readonly dir: string
  readonly queue: string
  readonly git: (...args: string[]) => string
}

function makeRepo(t: { after: (fn: () => void) => void }): Repo {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-group-precheck-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', HOME: dir }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 't@example.invalid')
  git('config', 'user.name', 't')
  apply(repo, FIXTURE)
  git('add', '-A')
  git('commit', '-qm', 'base')
  return { dir: repo, queue: join(dir, 'state', 'merge-train-queue.json'), git }
}

function apply(repo: string, edit: Edit): void {
  for (const [rel, text] of Object.entries(edit)) {
    const p = join(repo, rel)
    if (text === null) rmSync(p)
    else {
      mkdirSync(dirname(p), { recursive: true })
      writeFileSync(p, text)
    }
  }
}

/** Branch `name` off main with `edit`, queued as a ticket. */
function branch(r: Repo, name: string, edit: Edit): void {
  r.git('checkout', '-q', '-b', name, 'main')
  apply(r.dir, edit)
  r.git('add', '-A')
  r.git('commit', '-qm', name)
  q.enqueueBranch(
    { branch: name, sha: r.git('rev-parse', 'HEAD'), nonKernel: true },
    { file: r.queue },
  )
  r.git('checkout', '-q', 'main')
}

function recheck(r: Repo) {
  const env: NodeJS.ProcessEnv = { ...process.env, NODE_TEST_CONTEXT: 'child-v8' }
  delete env.KOVO_COMPUTE_POOL
  const out = spawnSync(
    process.execPath,
    [CLI, '--repo', r.dir, '--base', 'main', '--queue', r.queue],
    {
      cwd: r.dir,
      encoding: 'utf8',
      env,
    },
  )
  const states = new Map<string, { state: string; status?: string }>(
    q
      .readQueue(r.queue)
      .entries.map((e: { branch: string; state: string; status?: string }) => [e.branch, e]),
  )
  const ledger = readFileSync(join(dirname(r.queue), 'group-precheck.jsonl'), 'utf8')
  return { out: out.stdout, err: out.stderr, code: out.status, states, ledger }
}

/** The space-separated words of the first stdout line starting with `head`. */
const words = (out: string, head: string) =>
  (out.split('\n').find(l => l.startsWith(head)) ?? '').split(' ')

/** The ledger row's outcome fields, and its `GROUP_PRECHECK` line (the real formatter) on stdout. */
function assertPrecheck(
  res: { readonly out: string; readonly ledger: string },
  want: Pick<GroupPrecheckRow, 'outcome' | 'members' | 'owners' | 'checks'>,
): void {
  const row = JSON.parse(res.ledger.trim()) as GroupPrecheckRow
  const { outcome, members, owners, checks } = row
  assert.deepEqual({ outcome, members, owners, checks }, want)
  assert.ok(res.out.split('\n').includes(formatGroupPrecheck(row)), res.out)
}

test('(a) a member deleting a module <base> still imports is ejected; the others stay queued', t => {
  const r = makeRepo(t)
  branch(r, 'agents/del-x', { 'lib/x.ts': null })
  branch(r, 'agents/add-b', { 'src/b.ts': 'export const b = 1\n' })
  branch(r, 'agents/add-c', { 'src/c.ts': 'export const c = 1\n' })
  const res = recheck(r)
  assert.equal(res.code, 0, `${res.out}\n${res.err}`)
  assert.equal(res.states.get('agents/del-x')?.state, 'failed', res.out)
  assert.equal(res.states.get('agents/del-x')?.status, 'STATIC_COLLISION')
  assert.equal(res.states.get('agents/add-b')?.state, 'queued')
  assert.equal(res.states.get('agents/add-c')?.state, 'queued')
  assert.deepEqual(words(res.out, 'QUEUED_RECHECK_TYPECHECK_REST').slice(0, 3), [
    'QUEUED_RECHECK_TYPECHECK_REST',
    'GREEN',
    'owners=agents/del-x',
  ])
  assertPrecheck(res, { outcome: 'ejected', members: 3, owners: ['agents/del-x'], checks: 'tsc' })
})

test('(c) a red static ratchet on a line one member wrote ejects that member after a green rest', t => {
  const r = makeRepo(t)
  const a = readFileSync(join(r.dir, 'src/a.ts'), 'utf8').replace('a3 = 3', 'a3 = 3 // BANNED')
  branch(r, 'agents/ratchet', { 'src/a.ts': a })
  branch(r, 'agents/add-b', { 'src/b.ts': 'export const b = 1\n' })
  const res = recheck(r)
  assert.equal(res.code, 0, `${res.out}\n${res.err}`)
  assert.equal(res.states.get('agents/ratchet')?.status, 'STATIC_COLLISION', res.out)
  assert.equal(res.states.get('agents/add-b')?.state, 'queued')
  const eject = words(res.out, 'GROUP_PRECHECK_STATIC STATIC_EJECT')
  assert.ok(eject.includes('branches=agents/ratchet'), res.out)
  assert.ok(eject.includes('findings=src/a.ts:3'), res.out)
  assertPrecheck(res, {
    outcome: 'ejected',
    members: 2,
    owners: ['agents/ratchet'],
    checks: 'tsc+static',
  })
})

test('a clean group is clean, with the static checks run on the folded tree', t => {
  const r = makeRepo(t)
  branch(r, 'agents/add-b', { 'src/b.ts': 'export const b = 1\n' })
  const res = recheck(r)
  assert.equal(res.code, 0, `${res.out}\n${res.err}`)
  assert.equal(res.states.get('agents/add-b')?.state, 'queued')
  assertPrecheck(res, { outcome: 'clean', members: 1, owners: [], checks: 'tsc+static' })
})

test('(b) two members deleting the imported module: nobody owns it (kept)', () => {
  const out =
    "y.ts(1,19): error TS2307: Cannot find module './lib/x.ts' or its corresponding type declarations."
  const errors = tscErrorFiles(out)
  assert.equal(errors.kind, 'files')
  if (errors.kind !== 'files') return
  const member = (name: string, deleted: string[]) => ({
    member: name,
    name,
    touched: new Set<string>(),
    deleted: new Set(deleted),
  })
  const both = attributeTypecheckErrors(errors, [
    member('a', ['lib/x.ts']),
    member('b', ['lib/x.ts']),
  ])
  assert.equal(both.kind, 'kept')
  const one = attributeTypecheckErrors(errors, [member('a', ['lib/x.ts']), member('b', [])])
  assert.deepEqual(one, { kind: 'eject', owners: [{ member: 'a', files: ['y.ts'] }] })
  // `.js` specifiers resolve to their `.ts` source; a non-relative specifier is never resolved.
  const js = tscErrorFiles(
    "y.ts(1,1): error TS2307: Cannot find module './lib/x.js' or its corresponding type declarations.",
  )
  assert.equal(
    js.kind === 'files' && attributeTypecheckErrors(js, [member('a', ['lib/x.ts'])]).kind,
    'eject',
  )
  const pkg = tscErrorFiles(
    "y.ts(1,1): error TS2307: Cannot find module 'lib/x' or its corresponding type declarations.",
  )
  assert.equal(
    pkg.kind === 'files' && attributeTypecheckErrors(pkg, [member('a', ['lib/x.ts'])]).kind,
    'kept',
  )
})

test('(d) the remote batch requests placement in the merge-gate class', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-group-precheck-pick-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const calls: string[][] = []
  const run = await runBatchRemote({
    repo: dir,
    mainSha: 'f'.repeat(40),
    env: { ...process.env, KOVO_TMPDIR: dir },
    jobs: [],
    typecheck: null,
    pool: {
      scheduler: args => {
        calls.push([...args])
        return { status: 0, stdout: '{"action":"wait","reason":"no_capacity"}\n', stderr: '' }
      },
      remoteExec: () => Promise.reject(new Error('never placed')),
      now: () => 0,
    },
  })
  assert.deepEqual(run, { kind: 'unplaced', reason: 'pick: no_capacity' })
  const pick = calls[0]!
  assert.equal(pick[0], 'pick')
  const kind = pick[pick.indexOf('--job') + 1]
  assert.equal(workloadClassOf(kind, false), 'merge-gate')
})
