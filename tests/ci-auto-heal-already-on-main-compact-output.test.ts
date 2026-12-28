/**
 * The CI heal reads its ALREADY_ON_MAIN settlement from the dispatcher's stderr, which is compact output: the settlement
 * line must survive the byte cap wherever it falls in the transcript, else a proven settlement is enqueued instead.
 * Real processes: scripts/ci-auto-heal.mjs --heal against a sandbox repo and a `gh` shim; the dispatch stub writes a
 * synthetic transcript through the real compact console (kovo-dispatch-compact-output.mts). No network.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { it, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { createCompactConsole } from '../scripts/lib/kovo-dispatch-compact-output.mts'
import { alreadyOnMainLine, formatNoCommitsLine } from '../scripts/lib/no-commits-outcome.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const RUN_ID = 50377221448
const STREAM = `ci-heal-${RUN_ID}`
const PROOF = formatNoCommitsLine(STREAM, {
  kind: 'already_on_main',
  verifiedBy: 'cited_ancestor_and_deliverable',
  citedSha: 'c'.repeat(40),
})
const noise = (n: number, tag: string) =>
  Array.from({ length: n }, (_, i) => `[run-batch] ${tag} ${i} ${'x'.repeat(80)}`)
const FINAL = '[kovo-dispatch] DONE exit=0 jobs=1'
const ROW = `${STREAM} | implement | ok | /logs/job.log`

/** The terminal lines of a compact run over `lines` (stderr, then the stdout summary block). */
function compact(lines: readonly string[]): { all: string[]; stderr: string } {
  const all: string[] = []
  const err: string[] = []
  const con = createCompactConsole({
    out: { write: c => all.push(c) },
    err: { write: c => (err.push(c), all.push(c)) },
    log: { path: `/${'d'.repeat(104)}/dispatch.log`, write() {}, close() {} },
  })
  con.arm()
  for (const l of lines) con.stderr.write(`${l}\n`)
  con.stdout.write(`${FINAL}\n${ROW}\n`)
  con.finish()
  return { all: all.join('').trimEnd().split('\n'), stderr: err.join('') }
}

it('the settlement line survives the cap exactly once, wherever it falls', () => {
  for (const [before, after] of [
    [0, 60], // shown live in the head
    [30, 10], // held, but outside the tail budget
    [30, 60], // evicted from the held buffer
    [60, 0],
  ] as const) {
    const { all, stderr } = compact([...noise(before, 'before'), PROOF, ...noise(after, 'after')])
    const at = `before=${before} after=${after}`
    assert.equal(alreadyOnMainLine(stderr, STREAM), PROOF, at)
    assert.equal(all.filter(l => l === PROOF).length, 1, at)
    assert.ok(all.includes(FINAL) && all.includes(ROW), at)
    assert.match(all.at(-1)!, /^\[kovo-dispatch\] LOG path=/, at)
  }
})

it('a no-commits outcome that settled nothing is not pinned', () => {
  const failed = formatNoCommitsLine(STREAM, { kind: 'empty_unexpected', reason: 'no marker' })
  const { all, stderr } = compact([...noise(30, 'before'), failed, ...noise(60, 'after')])
  assert.ok(!all.includes(failed))
  assert.equal(alreadyOnMainLine(stderr, STREAM), null)
})

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-compact-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

it('real heal: a settlement deep in a capped dispatch transcript still ends the heal, nothing enqueued', t => {
  const dir = scratch(t)
  const root = join(dir, 'repo')
  const state = join(dir, 'ci-state')
  mkdirSync(join(root, 'scripts', 'lib'), { recursive: true })
  mkdirSync(state)
  const enqueueLog = join(dir, 'enqueue.log')
  const compactUrl = pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-compact-output.mts'))
  const transcript = [...noise(30, 'before'), PROOF, ...noise(60, 'after')].join('\n')
  const dispatchLog = join(dir, 'dispatch.log')
  writeFileSync(
    join(root, 'scripts', 'kovo-dispatch.mjs'),
    `import { appendFileSync } from 'node:fs'
import { installCompactDispatchOutput } from ${JSON.stringify(compactUrl.href)}
const path = ${JSON.stringify(dispatchLog)}
const openLog = () => ({ path, write: c => appendFileSync(path, c), close() {} })
const c = installCompactDispatchOutput(process.argv.slice(2), { env: process.env, proc: process, openLog })
c.arm()
process.stderr.write(${JSON.stringify(`${transcript}\n`)})
process.stdout.write(${JSON.stringify(`${FINAL}\n${ROW}\n`)})
c.finish()
`,
  )
  writeFileSync(
    join(root, 'scripts', 'lib', 'merge-train-queue.mjs'),
    `import { appendFileSync } from 'node:fs'
appendFileSync(${JSON.stringify(enqueueLog)}, process.argv.slice(2).join(' ') + '\\n')
`,
  )
  writeFileSync(join(root, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('branch', `agents/${STREAM}`)
  const run = {
    databaseId: RUN_ID,
    headSha: git('rev-parse', 'HEAD'),
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-18T20:08:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  }
  const steps = [{ name: 'Run tsc', conclusion: 'failure' }]
  const replies = {
    list: JSON.stringify([run]),
    jobs: JSON.stringify({ jobs: [{ name: 'typecheck', conclusion: 'failure', steps }] }),
    '--log-failed': 'typecheck\tRun tsc\t2026-12-18T20:09:00.000Z error TS2322: bad type\n',
  }
  const gh = join(dir, 'fake-gh')
  writeFileSync(
    gh,
    `#!${process.execPath}\nconst replies = ${JSON.stringify(replies)}\n` +
      "process.stdout.write(replies[process.argv[3] === 'list' ? 'list' : process.argv.at(-1)])\n",
    { mode: 0o755 },
  )
  const r = spawnSync(
    process.execPath,
    [join(REPO_ROOT, 'scripts/ci-auto-heal.mjs'), '--root', root, '--heal', '--json'],
    {
      env: hermeticHostEnv(join(dir, 'host'), {
        KOVO_GH_BIN: gh,
        KOVO_CI_HEAL_STATE_DIR: state,
        KOVO_GATE_STATE_DIR: state,
        KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
      }),
      encoding: 'utf8',
      timeout: 15_000,
    },
  )
  assert.match(r.stderr, /OUTPUT_TRUNCATED omitted_lines=/, 'the transcript must exceed the cap')
  const out = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}')
  assert.deepEqual([r.status, out.status], [0, 'HEAL_ALREADY_ON_MAIN'], r.stderr)
  const enqueues = existsSync(enqueueLog) ? readFileSync(enqueueLog, 'utf8') : ''
  assert.doesNotMatch(enqueues, /^enqueue /m)
})
