/**
 * A coding session beside a tests-only machine: the real session command in a real worktree, the real broker processes,
 * placement, lease ledger and `remote-gate` of tests-only-fanout-rig.ts. Only ssh and what runs on the machine are stand-ins.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { serveSessionTests } from '../../scripts/lib/session-tests-broker.mts'
import {
  openSessionTests,
  parseSessionTestsNotice,
  type SessionTestsNotice,
} from '../../scripts/lib/session-tests-run.mts'
import { ensureInfoExcludes } from '../../scripts/lib/worker-inbox.mts'
import { IDLE_PROBE } from './pool-probe-fixture.ts'
import { spawnAsync, startForTest } from './spawn-async.ts'
import { fanoutRig, MAC, type NodeScript } from './tests-only-fanout-rig.ts'

export const script = (rel: string) =>
  fileURLToPath(new URL(`../../scripts/${rel}`, import.meta.url))
export const moduleUrl = (rel: string) => pathToFileURL(script(rel)).href
export const STREAM = 'session-a'
/** More files than the machine has cores: it gets them in several batches. */
export const MANY = Array.from({ length: 24 }, (_, i) => `tests/f${i}.test.ts`)
export const [FIRST = ''] = MANY

/** A test file that notes its run; the first one ends only once `go` exists, so a machine has time to take the rest. */
export const body = (dir: string, file: string) => `
import { appendFileSync, existsSync } from 'node:fs'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
test('case of ${file}', async () => {
  appendFileSync(${JSON.stringify(join(dir, 'here'))}, '${file}\\n')
  if (${file === FIRST}) while (!existsSync(${JSON.stringify(join(dir, 'go'))})) await delay(20)
  if (existsSync(${JSON.stringify(join(dir, 'break'))})) throw new Error('broken here')
})
`

export const until = async (what: string, ready: () => boolean, t: TestContext) => {
  while (!ready()) {
    assert.ok(!t.signal.aborted, `gave up waiting for ${what}`)
    await delay(20)
  }
}

/** `apart`: the worktree belongs to a clone with objects of its own, as on another node. */
export function rigOf(
  t: TestContext,
  files: readonly string[] = MANY,
  apart = false,
  moreMacs: readonly string[] = [],
) {
  const rig = fanoutRig(t, { files, keepsCalls: true, probes: { local: IDLE_PROBE }, moreMacs })
  rig.change(Object.fromEntries(files.map(f => [f, body(rig.dir, f)])))
  const wt = join(rig.dir, 'wt')
  if (apart) rig.git('clone', '-q', '--no-local', rig.local, wt)
  else rig.git('worktree', 'add', '-q', '-b', 'agents/session-a', wt)
  ensureInfoExcludes(wt)
  const env: NodeJS.ProcessEnv = { ...rig.env, KOVO_FAST_TEST_JOBS: '1' }
  const logs = join(rig.dir, 'logs')
  mkdirSync(logs)
  writeFileSync(rig.runsLog, '')
  const logOf = (pid: number | undefined) => join(logs, `batch-x-${pid}-${STREAM}.log`)
  const notices: SessionTestsNotice[] = []
  const said: string[] = []
  const rows = () =>
    readFileSync(rig.runsLog, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as { node: string; kind: string; files: string[]; phase: string })
  const here = () => {
    const path = join(rig.dir, 'here')
    return existsSync(path) ? readFileSync(path, 'utf8').split('\n').filter(Boolean) : []
  }
  return {
    ...rig,
    wt,
    env,
    logs,
    logOf,
    notices,
    said,
    rows,
    /** The files that ran in the session, in order. */
    here,
    go: () => writeFileSync(join(rig.dir, 'go'), ''),
    machine: (answers: Readonly<Record<string, NodeScript>>) =>
      writeFileSync(rig.scriptPath, JSON.stringify(answers)),
    /** The `worker-exec` side; its lines go into the job log of the dispatcher `pid`. */
    job: (pid = process.pid, node = 'local') => {
      const channel = openSessionTests({
        ...{ stream: STREAM, node, worktree: wt },
        announce: line => {
          const n = parseSessionTestsNotice(line)
          if (n) notices.push(n)
          // The rig's folder goes first when the test ends.
          if (existsSync(logs)) appendFileSync(logOf(pid), `${line}\n`)
        },
      })
      t.after(() => channel.close())
      return channel
    },
    serve: (repo = rig.local, hostOf: (node: string) => string | null = () => null) => {
      const say = (l: string) => void said.push(l)
      const at = { streams: [STREAM], jobLogDir: logs, repo, env, hostOf, say }
      const stop = serveSessionTests(at)
      t.after(stop)
      return stop
    },
    session: (asked: readonly string[] = files, more: NodeJS.ProcessEnv = {}) =>
      spawnAsync(t, process.execPath, [script('session-tests.mts'), ...asked], {
        cwd: wt,
        env: { ...env, ...more },
        signal: t.signal,
      }),
    /** Another worktree of the repository with `faults` planted in it, by path. */
    faultTree: (name: string, faults: Readonly<Record<string, string>>) => {
      const tree = join(rig.dir, name)
      rig.git('worktree', 'add', '-q', '--detach', tree)
      for (const [rel, text] of Object.entries(faults)) writeFileSync(join(tree, rel), text)
      return tree
    },
    /** The tests of `tree`, asked for from the session's worktree. */
    fault: (tree: string, asked: readonly string[]) =>
      spawnAsync(
        t,
        process.execPath,
        [script('session-tests.mts'), '--fault-tree', tree, ...asked],
        { cwd: wt, env, signal: t.signal },
      ),
    /** The same command, to be watched while it runs. */
    live: () =>
      startForTest(t, process.execPath, [script('session-tests.mts'), ...files], { cwd: wt, env }),
    /** A machine that is in its second batch until `release`; resolves to the files of the first one. */
    inSecond: async () => {
      await until('the second batch', () => existsSync(`${rig.runsLog}.${MAC}`), t)
      const head = rows().find(r => r.node === MAC)?.files ?? []
      assert.ok(head.length > 0 && head.length < files.length, `${head.length} files`)
      assert.ok(!rows().some(r => r.phase === 'end'))
      return head
    },
    release: () =>
      appendFileSync(rig.runsLog, `${JSON.stringify({ node: 'test', kind: 'go', files: [] })}\n`),
    taken: () => until('the machine', () => rows().some(r => r.node === MAC), t),
    /** A gate process that wants one more machine until its stdin ends. */
    gate: async () => {
      const program = `
        import { openTestsOnlySide } from ${JSON.stringify(moduleUrl('lib/tests-only-gate.mts'))}
        const range = { repo: ${JSON.stringify(rig.local)}, baseSha: '${rig.main}', tipSha: '${rig.tip()}', baseRef: 'main' }
        const side = await openTestsOnlySide(range, { files: [] }, console.error)
        side.waits(true)
        console.log('waits')
        process.stdin.resume().once('close', () => { side.waits(false); process.exit() })`
      const run = startForTest(t, process.execPath, ['--input-type=module', '-e', program], {
        ...{ cwd: rig.local, env: rig.env, stdin: 'pipe' },
      })
      await until('the gate', () => run.output().includes('waits'), t)
      return async () => {
        const exit = once(run.child, 'exit')
        run.child.stdin?.end()
        await exit
      }
    },
    /** Ends the wait of a machine that holds for `gate:waits`. */
    gateIsHere: () =>
      appendFileSync(
        rig.runsLog,
        `${JSON.stringify({ node: 'gate', kind: 'waits', files: [] })}\n`,
      ),
    /** Every trace of a run is gone: its ref, its lease and its request. */
    gone: async () => {
      const ledger = join(rig.dir, 'leases.json')
      const all = () =>
        existsSync(ledger)
          ? (JSON.parse(readFileSync(ledger, 'utf8')) as { leases: { caller?: string }[] }).leases
          : []
      // A dispatcher keeps its own node on a cooldown lease after a job; that is no lease of the run.
      const leases = () => all().filter(l => l.caller !== 'kovo-dispatch:cooldown')
      const refs = () => rig.git('for-each-ref', 'refs/kovo/')
      await until('the lease and the ref to go', () => !leases().length && refs() === '', t)
    },
  }
}

export const SECOND = { holdSecondFor: 'test:go' }
/** The files a session's output calls proven by the machine, in order. */
export const provenIn = (output: string) =>
  output.split('\n').flatMap(l => {
    const [ok, file = '', where] = l.split(' ')
    return ok === 'ok' && where === `(${MAC})` ? [file] : []
  })

export const last = (text: string) => text.trimEnd().split('\n').at(-1)

/** A test file with one failed case. */
export const RED = `import { test } from 'node:test'
import assert from 'node:assert/strict'
test('sums', async t => {
  await t.test('adds', () => assert.equal(1, 2, 'one is not two'))
})
`
/** The row of the real runner for a red file (pinned below). */
export const redRow = (file: string, reason: string) => ({
  [file]: {
    ...{ file, ok: false, tests: 1, pass: 0, skipped: 0, todo: 0, skippedNames: null, reason },
  },
})
export const lines = (r: { readonly stdout: string }) => r.stdout.trimEnd().split('\n')
