/**
 * One fix stream per shared P0 root (scripts/lib/post-merge-p0-group.mts + post-merge-p0-dispatch.mts):
 *   - open P0s that share a file (any review) or, within one review, an edge function are ONE `fix-p0-<lead>`
 *     dispatch whose brief lists every grouped id with its own `Fixes-post-merge:` line; disjoint P0s and cross-review
 *     edge overlaps are not grouped; rows without a file never group (fail closed to standalone dispatch);
 *   - members named in the lead's dispatched brief are ledgered `p0_grouped` (bound to that dispatch pid) and never
 *     dispatched on their own; a same-file member a live lead brief never named waits (`p0_coalesced` behind the
 *     lead's stream, post-merge-p0-coalesce.mts) instead of racing it; `--status` shows the lead;
 *   - a grouped fix commit carrying one trailer per id closes every grouped finding on landing;
 *   - a lead closed without naming a member releases it (never grouped under a closed lead) and the landing starts a
 *     dispatch pass that claims it at once.
 * Hermetic: temp git repo + temp state dir; injected spawn or a repo-local stub dispatcher (never a real dispatch).
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type DisposableChild, spawnDisposable } from './helpers/disposable.ts'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import { groupP0s } from '../scripts/lib/post-merge-p0-group.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import * as pmr from '../scripts/lib/post-merge-review.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK = join(ROOT, 'scripts', 'check-post-merge-review.mts')
const DAEMON = join(ROOT, 'scripts', 'merge-queue-daemon.mjs')
const ON_ENV = { ...process.env, [p0.AUTODISPATCH_ENV]: '1' }
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'p0-test',
  GIT_AUTHOR_EMAIL: 'p0@test.local',
  GIT_COMMITTER_NAME: 'p0-test',
  GIT_COMMITTER_EMAIL: 'p0@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const HERMETIC = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$/.test(k)),
)
const CO = 'Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'

const [A, B, C, D] = [
  'pmr-00000000000a',
  'pmr-00000000000b',
  'pmr-00000000000c',
  'pmr-00000000000d',
]
function finding(id: string, extra: Partial<ledger.FindingRecord> = {}): ledger.FindingRecord {
  return {
    kind: 'finding',
    id,
    reviewId: 'rv-1',
    severity: 'P0',
    ruleId: 'R6',
    file: `src/${id}.ts`,
    line: 1,
    edge: `${id}Caller -> ${id}Callee`,
    proof: 'p',
    branch: null,
    blame: '',
    landed: [],
    base: 'a'.repeat(40),
    head: 'b'.repeat(40),
    status: 'open',
    ts: new Date().toISOString(),
    ...extra,
  }
}
const ids = (groups: ReturnType<typeof groupP0s>) =>
  groups.map(g => [g.lead.id, ...g.members.map(m => m.id)])
const NO_OWNERS = new Map<string, ledger.FoldedOwner>()

describe('groupP0s: deterministic shared-root grouping', () => {
  test('same file groups; lead = lowest id regardless of input order', () => {
    const fs = [finding(B, { file: 'src/x.ts' }), finding(A, { file: 'src/x.ts' }), finding(C)]
    assert.deepEqual(ids(groupP0s(fs, NO_OWNERS)), [[A, B], [C]])
  })

  test('same edge function groups across files (edge endpoint or backticked proof reference)', () => {
    const byEdge = [
      finding(A, { edge: 'src/a.ts:toClientProject() -> render' }),
      finding(B, { edge: 'loadProject -> src/b.ts:toClientProject' }),
    ]
    assert.deepEqual(ids(groupP0s(byEdge, NO_OWNERS)), [[A, B]])
    const byProof = [
      finding(A, { edge: 'toClientProject -> render' }),
      finding(B, { edge: null, proof: 'the field leaks through `src/b.ts:toClientProject()`' }),
    ]
    assert.deepEqual(ids(groupP0s(byProof, NO_OWNERS)), [[A, B]])
  })

  test('disjoint findings and prose-only name overlap are not grouped', () => {
    const fs = [
      finding(A),
      finding(B, { edge: null, proof: `mentions ${A}Caller without code span` }),
    ]
    assert.deepEqual(ids(groupP0s(fs, NO_OWNERS)), [[A], [B]])
  })

  test('cross-review findings on the same file are grouped; cross-review edge overlap is not', () => {
    const fs = [
      finding(A, { file: 'src/x.ts' }),
      finding(B, { file: 'src/x.ts', reviewId: 'rv-2' }),
    ]
    assert.deepEqual(ids(groupP0s(fs, NO_OWNERS)), [[A, B]])
    const byEdge = [
      finding(A, { edge: 'toClientProject -> render' }),
      finding(B, { edge: 'loadProject -> toClientProject', reviewId: 'rv-2' }),
    ]
    assert.deepEqual(ids(groupP0s(byEdge, NO_OWNERS)), [[A], [B]])
  })

  test('rows without a file never group; a reviewId-less row still groups by its file', () => {
    const fs = [
      finding(A, { file: 'src/x.ts' }),
      finding(B, { file: 'src/x.ts', reviewId: '' }),
      finding(C, { file: '', edge: `${A}Caller -> z` }),
      finding(D, { file: '', edge: `${A}Caller -> z` }),
    ]
    assert.deepEqual(ids(groupP0s(fs, NO_OWNERS)), [[A, B], [C], [D]])
  })

  test('an already-owned stream leads; a second already-owned member stays standalone', () => {
    const owner = (id: string): ledger.FoldedOwner => ({
      id,
      stream: p0.p0Stream(id),
      state: 'dispatched',
      pid: 1,
      claimedAt: '',
      reclaims: 0,
      log: null,
      logOffset: null,
      lastError: null,
      lastStall: null,
    })
    const owners = new Map([C, D].map(id => [id, owner(id)]))
    const fs = [A, B, C, D].map(id => finding(id, { file: 'src/x.ts' }))
    assert.deepEqual(ids(groupP0s(fs, owners)), [[C, A, B], [D]])
  })
})

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-group-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-group-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    // A detached supervisor may still append to the state dir: retry ENOTEMPTY instead of failing teardown.
    rmSync(stateDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [] }))
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const rows = [
    finding(A, { file: 'src/shared.ts' }),
    finding(B, { file: 'src/shared.ts', line: 9 }),
    finding(C),
    finding(D, { file: 'src/shared.ts', reviewId: 'rv-2' }),
  ]
  ledger.appendLedger(ledger.ledgerPath(stateDir), rows)
  return { repo, stateDir, git, rows }
}
const records = (stateDir: string) => ledger.readLedger(ledger.ledgerPath(stateDir)).records

/**
 * `live`: each dispatcher pid is a real idle process (killed after the test), so the subsystem lock it is handed stays
 * held (the lock checks real PID liveness); otherwise a never-running pid whose lock is stale at once.
 */
function fakeSpawn(live?: TestContext) {
  const calls: string[][] = []
  const children: DisposableChild[] = []
  const fn = ((_cmd: string, argv: string[], opts: { stdio: [unknown, number, number] }) => {
    calls.push(argv)
    writeSync(opts.stdio[2], `${p0.START_MARKER}jobs=1\n`)
    const pid = live ? idle(live, children) : 900_000 + calls.length
    return Object.assign(new EventEmitter(), { pid, unref() {} })
  }) as unknown as typeof spawn
  /** Every live dispatcher exits (its process group gone): the locks they were handed go stale. */
  const stop = () => Promise.all(children.splice(0).map(c => c.killGroup('SIGKILL')))
  return { fn, calls, stop }
}
function idle(t: TestContext, children: DisposableChild[]): number {
  const idler = spawnDisposable(t, process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
    stdio: 'ignore',
  })
  children.push(idler)
  return idler.child.pid!
}

describe('grouped dispatch', () => {
  test('one stream per shared root; members ledgered p0_grouped once and never re-dispatched', async t => {
    const env = setup(t)
    const sp = fakeSpawn()
    const said: string[] = []
    const deps = {
      env: ON_ENV,
      spawn: sp.fn,
      isAlive: () => true,
      pollMs: 5,
      say: (m: string) => said.push(m),
    }
    const run = () =>
      p0.dispatchOpenP0s({ repo: env.repo, stateDir: env.stateDir, findings: env.rows }, deps)
    const out = await run()
    assert.deepEqual(
      out.map(o => [o.id, o.status, o.stream]),
      [
        [A, 'dispatched', p0.p0Stream(A)],
        [B, 'grouped', p0.p0Stream(A)],
        [D, 'grouped', p0.p0Stream(A)],
        [C, 'dispatched', p0.p0Stream(C)],
      ],
    )
    assert.equal(sp.calls.length, 2, 'A+B+D share one file (D from another review); C disjoint')
    const brief = readFileSync(join(env.stateDir, 'post-merge-p0', `${A}.prompt.md`), 'utf8')
    for (const id of [A, B, D]) assert.ok(brief.includes(`\`${p0.FIXES_TRAILER}: ${id}\``), id)
    assert.ok(
      brief.includes(`${B} file:\n    src/shared.ts:9`),
      'member evidence is quoted with its id',
    )
    const soloBrief = readFileSync(join(env.stateDir, 'post-merge-p0', `${C}.prompt.md`), 'utf8')
    assert.ok(!soloBrief.includes('Grouped findings'))
    assert.ok(
      said.includes(
        `POST_MERGE_P0_GROUPED id=${B} lead=${A} stream=${p0.p0Stream(A)} file=src/shared.ts`,
      ),
    )

    const again = await run()
    assert.equal(sp.calls.length, 2, 'live lead claim: nothing re-dispatched')
    assert.deepEqual(
      again.map(o => o.status),
      ['owned', 'grouped', 'grouped', 'owned'],
    )
    const grouped = records(env.stateDir).filter(r => r.kind === 'p0_grouped')
    assert.deepEqual(
      grouped.map(r => [r.id, (r as ledger.P0GroupedRecord).lead]),
      [
        [B, A],
        [D, A],
      ],
      'ledgered once',
    )

    const rows = p0.collectP0Status(env.stateDir, { isAlive: () => true })
    const member = rows.find(r => r.id === B)!
    assert.deepEqual(
      [member.owner, member.claim, member.pid, member.groupLead],
      [p0.p0Stream(A), 'live', 900_001, A],
    )
    assert.equal(rows.find(r => r.id === A)!.groupLead, null)
    assert.match(
      p0.p0StatusLines(rows).join('\n'),
      new RegExp(`${B} src/shared.ts:9 .*claim=live lead=${A}`),
    )
  })

  test('a member own p0_claimed dissolves the grouping in the fold', t => {
    const env = setup(t)
    const file = ledger.ledgerPath(env.stateDir)
    const ts = new Date().toISOString()
    ledger.appendLedger(file, [
      { kind: 'p0_grouped', id: B, lead: A, stream: p0.p0Stream(A), leadPid: 1, ts },
    ])
    assert.equal(ledger.foldLedger(records(env.stateDir)).groups.get(B)?.lead, A)
    ledger.appendLedger(file, [
      { kind: 'p0_claimed', id: B, stream: p0.p0Stream(B), pid: 1, reclaim: false, ts },
    ])
    assert.equal(ledger.foldLedger(records(env.stateDir)).groups.has(B), false)
  })

  test('a same-file member the live lead brief never named waits behind the lead stream, never races it', async t => {
    const env = setup(t)
    const sp = fakeSpawn(t)
    const deps = { env: ON_ENV, spawn: sp.fn, isAlive: () => true, pollMs: 5, say: () => {} }
    const [rowA, rowB] = env.rows
    const run = (findings: ledger.FindingRecord[]) =>
      p0.dispatchOpenP0s({ repo: env.repo, stateDir: env.stateDir, findings }, deps)
    // A's stream went live without B (B's earlier standalone dispatch failed / B was deferred).
    assert.deepEqual(
      (await run([rowA!])).map(o => o.status),
      ['dispatched'],
    )
    ledger.appendLedger(ledger.ledgerPath(env.stateDir), [
      { kind: 'p0_dispatch_error', id: B, stream: p0.p0Stream(B), reason: 'x', ts: '' },
    ])
    const out = await run([rowA!, rowB!])
    assert.deepEqual(
      out.map(o => [o.id, o.status, o.stream]),
      [
        [A, 'owned', p0.p0Stream(A)],
        [B, 'coalesced', p0.p0Stream(B)],
      ],
    )
    assert.equal(sp.calls.length, 1, 'B never gets a second worker on the lead stream file')
    assert.equal(records(env.stateDir).filter(r => r.kind === 'p0_grouped').length, 0)
    const b = p0.collectP0Status(env.stateDir, { isAlive: () => true }).find(r => r.id === B)!
    assert.deepEqual(
      [b.owner, b.groupLead, b.claim, b.coalescedBy?.holderKind],
      [`post-merge-p0:${p0.p0Stream(A)}`, null, 'coalesced', 'subsystem_lock'],
    )
  })

  test('a pid-less legacy p0_grouped row never binds: status unclaimed, next pass coalesces it', async t => {
    const env = setup(t)
    const sp = fakeSpawn(t)
    const deps = { env: ON_ENV, spawn: sp.fn, isAlive: () => true, pollMs: 5, say: () => {} }
    const [rowA, rowB] = env.rows
    await p0.dispatchOpenP0s({ repo: env.repo, stateDir: env.stateDir, findings: [rowA!] }, deps)
    const file = ledger.ledgerPath(env.stateDir)
    appendFileSync(
      file,
      `${JSON.stringify({ kind: 'p0_grouped', id: B, lead: A, stream: p0.p0Stream(A), ts: '' })}\n`,
    )
    const b = p0.collectP0Status(env.stateDir, { isAlive: () => true }).find(r => r.id === B)!
    assert.deepEqual([b.owner, b.groupLead, b.claim], [null, null, 'unclaimed'])
    const out = await p0.dispatchOpenP0s(
      { repo: env.repo, stateDir: env.stateDir, findings: [rowA!, rowB!] },
      deps,
    )
    assert.deepEqual(
      out.map(o => [o.id, o.status]),
      [
        [A, 'owned'],
        [B, 'coalesced'],
      ],
      'unbound: B is not grouped, it waits behind the live lead stream on its file',
    )
  })

  test('a grouped fix commit with one trailer per id closes every grouped finding', t => {
    const env = setup(t)
    const base = env.git('rev-parse', 'HEAD')
    writeFileSync(join(env.repo, 'fix.txt'), 'x\n')
    env.git('add', '-A')
    env.git(
      'commit',
      '-q',
      '-m',
      `fix shared root\n\n${p0.FIXES_TRAILER}: ${A}\n${p0.FIXES_TRAILER}: ${B}\n${CO}`,
    )
    const head = env.git('rev-parse', 'HEAD')
    const said: string[] = []
    const closed = p0.closeLandedFixes(
      { repo: env.repo, baseSha: base, headSha: head, branches: [], stateDir: env.stateDir },
      m => said.push(m),
    )
    assert.deepEqual(closed, [
      { id: A, by: head },
      { id: B, by: head },
    ])
    const open = p0.collectP0Status(env.stateDir).map(r => r.id)
    assert.deepEqual(open, [C, D])
  })

  test('real processes: check-post-merge-review --dispatch-open groups; merge-queue-daemon --status shows the lead', async t => {
    const env = setup(t)
    const argvLog = join(env.stateDir, 'dispatch-argv.jsonl')
    // The stub stays live until `release` exists: a lead whose attempt already ended no-commits is terminal
    // (p0_needs_owner) and no longer owns its grouped members.
    const release = join(env.stateDir, 'release')
    writeFileSync(
      join(env.repo, 'scripts', 'kovo-dispatch.mjs'),
      `import { appendFileSync, existsSync } from 'node:fs'\n` +
        `appendFileSync(process.env.FAKE_ARGV_LOG, JSON.stringify(process.argv.slice(2)) + '\\n')\n` +
        `process.stderr.write(${JSON.stringify(p0.START_MARKER)} + 'jobs=1\\n')\n` +
        `const end = Date.now() + 10_000\n` +
        `const t = setInterval(() => { if (existsSync(${JSON.stringify(release)}) || Date.now() > end) clearInterval(t) }, 20)\n`,
    )
    appendFileSync(argvLog, '')
    const cli = spawnSync(
      process.execPath,
      [CHECK, '--dispatch-open', '--json', '--state-dir', env.stateDir, '--root', env.repo],
      {
        cwd: env.repo,
        encoding: 'utf8',
        env: {
          ...HERMETIC,
          KOVO_STATE_DIR: env.stateDir,
          [p0.AUTODISPATCH_ENV]: '1',
          FAKE_ARGV_LOG: argvLog,
        },
        timeout: 10_000,
      },
    )
    assert.equal(cli.status, 0, cli.stderr)
    assert.deepEqual(
      JSON.parse(cli.stdout).outcomes.map((o: { id: string; status: string }) => [o.id, o.status]),
      [
        [A, 'dispatched'],
        [B, 'grouped'],
        [D, 'grouped'],
        [C, 'dispatched'],
      ],
    )
    const streams = readFileSync(argvLog, 'utf8')
      .trim()
      .split('\n')
      .map(l => (JSON.parse(l) as string[])[1]!)
      .map(dag => (JSON.parse(readFileSync(dag, 'utf8')) as Array<{ stream: string }>)[0]!.stream)
    assert.deepEqual(streams, [A, C].map(p0.p0Stream))
    const status = spawnSync(process.execPath, [DAEMON, '--status', '--json', '--repo', env.repo], {
      cwd: env.repo,
      encoding: 'utf8',
      env: { ...HERMETIC, KOVO_GATE_STATE_DIR: env.stateDir, KOVO_STATE_DIR: env.stateDir },
      timeout: 10_000,
    })
    assert.equal(status.status, 0, status.stderr)
    const row = (JSON.parse(status.stdout).postMergeP0 as p0.P0Status[]).find(r => r.id === B)!
    assert.deepEqual([row.owner, row.groupLead], [p0.p0Stream(A), A])
    writeFileSync(release, '')
    const until = Date.now() + 10_000
    const settled = () => {
      const { owners } = ledger.foldLedger(
        ledger.readLedger(ledger.ledgerPath(env.stateDir)).records,
      )
      // The stub writes no worker RESULT: each supervisor settles on the retryable infra fault (unowned).
      return [A, C].every(id =>
        owners.get(id)?.lastError?.reason.startsWith('infra fault (no-result)'),
      )
    }
    while (!settled())
      if (Date.now() > until) assert.fail('lead supervisors never settled')
      else await new Promise(r => setTimeout(r, 25))
  })

  test('a lead closed by trailer without naming its member releases it; the next pass claims it', async t => {
    const env = setup(t)
    const [rowA, rowB] = env.rows
    const sp = fakeSpawn()
    const deps = { env: ON_ENV, spawn: sp.fn, isAlive: () => true, pollMs: 5, say: () => {} }
    const lead = await p0.dispatchOpenP0s(
      { repo: env.repo, stateDir: env.stateDir, findings: [rowA!, rowB!] },
      deps,
    )
    assert.deepEqual(
      lead.map(o => o.status),
      ['dispatched', 'grouped'],
    )
    const base = env.git('rev-parse', 'HEAD')
    writeFileSync(join(env.repo, 'fix.txt'), 'x\n')
    env.git('add', '-A')
    env.git('commit', '-q', '-m', `partial fix\n\n${p0.FIXES_TRAILER}: ${A}\n${CO}`)
    const head = env.git('rev-parse', 'HEAD')
    // Stub dispatcher (untracked, after the landing) so the real dispatch pass never runs kovo-dispatch.
    writeFileSync(
      join(env.repo, 'scripts', 'kovo-dispatch.mjs'),
      `process.stderr.write(${JSON.stringify(p0.START_MARKER)} + 'jobs=1\\n')\n`,
    )
    const said: string[] = []
    const closed = p0.closeLandedFixes(
      { repo: env.repo, baseSha: base, headSha: head, branches: [], stateDir: env.stateDir },
      m => said.push(m),
    )
    assert.deepEqual(closed, [{ id: A, by: head }])
    assert.ok(said.includes(`POST_MERGE_P0_RELEASED id=${B} lead=${A} by=${head}`), said.join('\n'))
    const fold = ledger.foldLedger(records(env.stateDir))
    assert.equal(fold.groups.has(B), false, 'never grouped under a closed lead')
    assert.deepEqual([...ledger.releasedP0s(ledger.ledgerPath(env.stateDir)).keys()], [B])
    const b = p0.collectP0Status(env.stateDir, { isAlive: () => true }).find(r => r.id === B)!
    assert.deepEqual([b.owner, b.groupLead, b.claim], [null, null, 'unclaimed'])

    // The landing's close path starts one real `check-post-merge-review --dispatch-open` pass for the release.
    // Production spawn path (detached, env from process.env): dispatch on for the child only.
    const prevAuto = process.env[p0.AUTODISPATCH_ENV]
    process.env[p0.AUTODISPATCH_ENV] = '1'
    t.after(() => {
      if (prevAuto === undefined) delete process.env[p0.AUTODISPATCH_ENV]
      else process.env[p0.AUTODISPATCH_ENV] = prevAuto
    })
    const out = pmr.startPostMergeReview({
      repo: env.repo,
      baseSha: head,
      headSha: head,
      branches: [{ name: 'agents/x', sha: head }],
      stateDir: env.stateDir,
      queueFile: join(env.stateDir, 'queue.json'),
    })
    assert.deepEqual([out.released, out.skipped], [[B], 'no_prod_files'])
    const claimedB = () => records(env.stateDir).some(r => r.kind === 'p0_dispatched' && r.id === B)
    const deadline = Date.now() + 4_000
    while (!claimedB() && Date.now() < deadline) await new Promise(r => setTimeout(r, 25))
    const passLog = join(env.stateDir, 'merge-logs', 'post-merge-p0-dispatch-open.log')
    assert.ok(
      claimedB(),
      `the dispatch pass claims the released member: ${readFileSync(passLog, 'utf8')}`,
    )
    const after = p0.collectP0Status(env.stateDir, { isAlive: () => true }).find(r => r.id === B)!
    assert.deepEqual([after.owner, after.groupLead], [p0.p0Stream(B), null])
    assert.equal(ledger.releasedP0s(ledger.ledgerPath(env.stateDir)).size, 0)
  })

  test('a member the same landing names closes with the lead and is never released', t => {
    const env = setup(t)
    const file = ledger.ledgerPath(env.stateDir)
    const ts = new Date().toISOString()
    ledger.appendLedger(file, [
      { kind: 'p0_grouped', id: B, lead: A, stream: p0.p0Stream(A), leadPid: 1, ts },
      { kind: 'close', id: B, by: 'f', verdict: { kind: 'fix' }, ts },
      { kind: 'close', id: A, by: 'f', verdict: { kind: 'fix' }, ts },
    ])
    const fold = ledger.foldLedger(records(env.stateDir))
    assert.deepEqual([fold.groups.size, fold.released.size], [0, 0])
  })
})
