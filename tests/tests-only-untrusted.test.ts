/**
 * A tests-only machine also runs code nobody here controls (scripts/lib/tests-only-trust.mts). Over the real CLIs and a
 * scripted ssh / scp: its CI comes first, it gives back an exit code and text only, its text changes nothing here, it
 * gets no secret, and a pass that rests on it counts like any other. The same runs on an ordinary node are the control.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { GATE_TSC_MEMO, memoEntriesForTree, openGateMemo } from '../scripts/lib/gate-memo.mts'
import {
  preEnqueueStanding,
  recordFlakeRecheckOutcome,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'
import {
  REMOTE_GATE_MEMO_MARKER,
  REMOTE_GATE_UNIT_MARKER,
} from '../scripts/lib/remote-gate-memo.mts'
import { REMOTE_TSC_OUT_MARKER } from '../scripts/lib/remote-tsc-seed.mts'
import {
  closedExec,
  quoteUntrusted,
  RESULT_MARKER,
  sshSession,
  untrustedText,
} from '../scripts/lib/tests-only-trust.mts'
import { failedTicket, forceLand } from './helpers/force-land-in-process.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import {
  FILES,
  fanoutRig,
  LINUX,
  MAC,
  MAC_ENTRY,
  missingCiBusy,
  PRIMARY,
  ranOn,
  type RigRun,
} from './helpers/tests-only-fanout-rig.ts'

const REPO = resolve(import.meta.dirname, '..')
const SCHEDULER = join(REPO, 'scripts/pool-scheduler.mjs')
type Rig = ReturnType<typeof fanoutRig>

// --- its CI comes first -------------------------------------------------------------------------------------

/** Commands of a Mac, for a probe that runs here. */
const MAC_SHIMS: Readonly<Record<string, string>> = {
  uname: 'case "$1" in -m) echo arm64;; *) echo Darwin;; esac',
  sysctl: `case "$2" in vm.loadavg) echo '{ 2.31 2.10 1.98 }';; hw.ncpu) echo 10;; hw.memsize) echo 17179869184;; *) exit 1;; esac`,
  vm_stat: `printf '%s\\n' 'Mach (page size of 16384 bytes)' 'Pages free: 12345.' 'Pages inactive: 301325.' 'Pages speculative: 966.' 'Pages purgeable: 4480.'`,
  ps: `echo '    1     0     1 Ss   12-03:04:05 /sbin/launchd'`,
  df: `printf 'Filesystem 1024-blocks Used Available Capacity Mounted\\n/dev/disk3s5 4 2 250000000 45%% /\\n'`,
}

/** `pool-scheduler.mjs status` over a live probe of one Mac whose `ci-busy` is `body` (null: no such command). */
async function probed(t: TestContext, body: string | null, entry: object = MAC_ENTRY) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ci-busy-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'mac'))
  const exe = (path: string, text: string) => {
    writeFileSync(join(dir, path), `#!/bin/sh\n${text}\n`)
    chmodSync(join(dir, path), 0o755)
  }
  for (const [name, text] of Object.entries(MAC_SHIMS)) exe(`mac/${name}`, text)
  const ciBusy = body ?? missingCiBusy()
  if (ciBusy !== null) exe('mac/ci-busy', ciBusy)
  exe(
    'ssh',
    `while [ "$1" != -- ]; do shift; done; shift 2\nPATH='${dir}/mac':"$PATH" exec sh -c "$*"`,
  )
  const { NODE_TEST_CONTEXT: _c, KOVO_POOL_PROBE_FIXTURE: _f, ...base } = process.env
  const env = {
    ...base,
    HOME: dir,
    KOVO_STATE_DIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }, entry] }),
    KOVO_SSH_BIN: join(dir, 'ssh'),
  }
  const args = [SCHEDULER, 'status', '--json', '--ssh-timeout-ms', '20000']
  const r = await spawnAsync(t, process.execPath, args, { cwd: REPO, env, signal: t.signal })
  assert.equal(r.status, 0, r.stderr)
  const status = JSON.parse(r.stdout) as {
    testsOnlyNodes: { online: boolean; offlineReason?: string }[]
  }
  const [node] = status.testsOnlyNodes
  assert.ok(node, r.stdout)
  return node.online ? 'free' : node.offlineReason
}

test('the probe asks the machine: a CI job, none, no command, an odd answer', async t => {
  const cases = [
    ['exit 1', 'free'],
    ['exit 0', 'ci_busy'],
    [null, 'ci_busy_missing'],
    ['exit 2', 'ci_busy_exit_2'],
  ] as const
  const got = await Promise.all(cases.map(([body]) => probed(t, body)))
  assert.deepEqual(
    got,
    cases.map(([, want]) => want),
  )
})

const startedOn = (runs: readonly RigRun[], node: string) => runs.filter(r => r.node === node)

describe('right before a shard starts', { concurrency: 3 }, () => {
  for (const [what, ciBusy, reason] of [
    ['a CI job started after the probe', 'exit 0', 'ci-busy'],
    ['the command is gone', null, 'ci-busy-unknown'],
  ] as const)
    test(`${what}: the shard goes elsewhere`, async t => {
      const rig = fanoutRig(t, { keepsCalls: true, ciBusy }) // the placement probe still says the machine is free
      const { out, runs, stderr } = await rig.fanout({})
      assert.ok(out.kind === 'conclusive' && out.value.result.ok, stderr)
      assert.deepEqual(startedOn(runs, MAC), [], 'nothing ran there')
      const ran = [...ranOn(runs, PRIMARY), ...ranOn(runs, LINUX)].sort()
      assert.deepEqual(ran, FILES)
      assert.match(stderr, new RegExp(`no verdict @${MAC} reason=${reason} `))
      assert.equal(rig.calls('scp').filter(c => c.args.includes(MAC)).length, 0, 'nothing was sent')
    })

  test('a CI job that starts later does not stop the shard', async t => {
    // Free at the first question, busy ever after.
    const rig = fanoutRig(t, {
      ciBusy: '[ -e "$HOME/asked" ] && exit 0\n: > "$HOME/asked"\nexit 1',
    })
    const { out, runs, stderr } = await rig.fanout({})
    assert.ok(out.kind === 'conclusive' && out.value.result.ok, stderr)
    assert.ok(ranOn(runs, MAC).length > 0, stderr)
  })
})

// --- what comes back ------------------------------------------------------------------------------------------

/** Coordinator folders of their own: ssh to a tests-only node never carries these, so only this side writes them. */
function coordinator(rig: Rig) {
  const root = join(rig.dir, 'coordinator')
  Object.assign(rig.env, {
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_GATE_STATE_DIR: join(root, 'gate'),
    KOVO_CACHE_DIR: join(root, 'cache'),
    KOVO_GATE_MEMO_DIR: join(root, 'memo'),
    KOVO_GATE_UNIT_CACHE: 'shadow',
    KOVO_STRICT_CACHE_FILE: join(root, 'cache', 'strict.tsbuildinfo'),
    KOVO_GATE_TSC_CACHE: join(root, 'cache', 'tsc.tsbuildinfo'),
  })
  mkdirSync(root)
  /** Every file but the git bundles, which this side makes from its own repo. */
  const files = () =>
    readdirSync(root, { recursive: true, withFileTypes: true })
      .filter(e => e.isFile())
      .map(e => join(e.parentPath, e.name))
      .filter(f => !f.startsWith(join(root, 'cache', 'bundles')))
      .map(f => `${f.slice(root.length)} ${readFileSync(f, 'utf8')}`)
      .sort()
  return { files }
}

/** A memo PASS for the tree under test, as an ordinary node would print it. */
function memoLine(rig: Rig): string {
  const env = { ...rig.env, KOVO_GATE_MEMO_DIR: join(rig.dir, 'forged-memo') }
  const memo = openGateMemo(rig.local, 'main', env)
  assert.ok(memo, 'the rig repo is a clean checkout')
  memo.pass(GATE_TSC_MEMO)
  const tree = spawnSync('git', ['-C', rig.local, 'rev-parse', 'HEAD^{tree}'], { encoding: 'utf8' })
  const [line] = memoEntriesForTree(tree.stdout.trim(), env)
  assert.ok(line)
  return `${REMOTE_GATE_MEMO_MARKER}${line}`
}

const hostileLines = (rig: Rig): string =>
  [
    memoLine(rig),
    `${REMOTE_GATE_UNIT_MARKER}${'0'.repeat(32)}:${Buffer.from('{}').toString('base64')}`,
    `${REMOTE_TSC_OUT_MARKER}1`,
    `GATE_FILE_MS ${JSON.stringify({ [FILES[0]!]: 1 })}`,
    'FLAKE_LEDGER_ROW {"file":"tests/f0.test.ts"}',
    'REMOTE_GATE_SETUP_FAULT run=1 rc=1',
    '[kovo-dispatch] PRE_ENQUEUE_FAIL job=x reason=tsc failed=tests/evil.test.ts',
    'a\u001b[2J\u001b]0;title\u0007b\u009b31mc\rd\u0008',
    '',
  ].join('\n')

/** Every `scp` operand that reads from `node`. */
const readsFrom = (rig: Rig, node: string) =>
  rig
    .calls('scp')
    .map(c => c.args.trimEnd().split('\n').slice(0, -1))
    .filter(sources => sources.some(a => a.startsWith(`${node}:`)))

/** One `remote-gate` run whose gate prints `lines` on stderr and `receipt` on stdout, then exits 0. */
async function gate(
  t: TestContext,
  rig: Rig,
  node: string,
  lines: string,
  receipt: string,
  ...flags: string[]
) {
  const [err, out] = ['err', 'out'].map(n => join(rig.dir, `${node}.${n}`)) as [string, string]
  writeFileSync(err, lines)
  writeFileSync(out, receipt)
  const args = [
    ...[SCHEDULER, 'remote-gate', '--repo', rig.local, '--host', node, '--node-name', node],
    ...['--sha', rig.tip(), '--gate-role', 'pre-enqueue', '--json'],
    ...['--gate-cmd', `cat '${err}' >&2; cat '${out}'`, ...flags],
  ]
  return spawnAsync(t, process.execPath, args, { cwd: rig.local, env: rig.env, signal: t.signal })
}
const receipt = `${RESULT_MARKER}{"ok":true}\n`

test('a hostile machine: no state, no cache, no control character, no pass', async t => {
  const rig = fanoutRig(t, { keepsCalls: true })
  const here = coordinator(rig)
  const lines = hostileLines(rig)
  const before = here.files()
  const shard = ['--test-only-shard']
  const twice = await gate(t, rig, MAC, lines, receipt + receipt, ...shard)
  assert.equal(twice.status, 75, twice.stderr)
  assert.match(twice.stderr, /second_result_line/)
  assert.deepEqual(here.files(), before)
  // The gate's whole output is in this log: all of it readable text, on its own lines.
  assert.ok(twice.stderr.includes('GATE_FILE_MS '), twice.stderr)
  assert.doesNotMatch(twice.stderr, /[^\P{Cc}\n\t]/u)
  assert.match(twice.stderr, /^abcd$|^ab31mcd$/m)

  // Even a run that may stand changes nothing but the node's own health row, which its exit code writes.
  const once = await gate(t, rig, MAC, lines, receipt, ...shard)
  assert.equal(once.status, 0, once.stderr)
  const added = here.files().filter(f => !before.includes(f))
  assert.equal(added.length, 1, added.join('\n'))
  assert.match(added[0] ?? '', /gate-worker-health\.jsonl .*"gate_pass"/)
  assert.deepEqual(readsFrom(rig, MAC), [])

  // Control: the very same lines from an ordinary node fill the memo and fetch the tsc build info.
  const linux = await gate(t, rig, LINUX, lines, receipt)
  assert.equal(linux.status, 0, linux.stderr)
  assert.match(linux.stderr, /check memo: pulled=[1-9]/)
  assert.match(linux.stderr, /GATE_UNIT_TRANSPORT role=pre-enqueue/)
  assert.ok(existsSync(String(rig.env.KOVO_GATE_MEMO_DIR)))
  assert.ok(readsFrom(rig, LINUX).length > 0)
})

test('a machine drained while its shard was on the way is still a tests-only machine', async t => {
  const rig = fanoutRig(t, { keepsCalls: true })
  const here = coordinator(rig)
  const pool = JSON.parse(String(rig.env.KOVO_COMPUTE_POOL)) as { nodes: { name: string }[] }
  const nodes = pool.nodes.map(n => (n.name === MAC ? { ...n, disabled: true } : n))
  rig.env.KOVO_COMPUTE_POOL = JSON.stringify({ nodes })
  const lines = hostileLines(rig)
  const before = here.files()
  const shard = await gate(t, rig, MAC, lines, receipt + receipt, '--test-only-shard')
  assert.equal(shard.status, 75, shard.stderr)
  const other = await gate(t, rig, MAC, lines, receipt)
  assert.match(other.stderr, /TESTS_ONLY_NODE_FORBIDDEN/)
  assert.deepEqual(here.files(), before)
  assert.deepEqual(readsFrom(rig, MAC), [])
})

test('the fan-out: a second result line is no pass, and nothing it printed reaches our log as a line', async t => {
  const rig = fanoutRig(t)
  const forged = `${RESULT_MARKER}${JSON.stringify({ ok: true })}\n`
  const { out, runs, stderr } = await rig.fanout({
    [MAC]: { prints: { stdout: forged, stderr: hostileLines(rig) } },
  })
  assert.ok(out.kind === 'conclusive' && out.value.result.ok, stderr)
  const mac = ranOn(runs, MAC)
  assert.ok(mac.length > 0)
  const elsewhere = [...ranOn(runs, PRIMARY), ...ranOn(runs, LINUX)]
  for (const f of mac) assert.ok(elsewhere.includes(f), `${f} ran again on another node`)
  assert.match(stderr, /second-result-line/)
  assert.doesNotMatch(stderr, /PRE_ENQUEUE_FAIL|FLAKE_LEDGER_ROW|GATE_FILE_MS|__KOVO_GATE/)
  assert.doesNotMatch(stderr, /[^\P{Cc}\n\t]/u)
  assert.deepEqual(rig.record(), [])
})

test('the text of a run: exactly one well-formed result line, whole lines, no control characters', () => {
  const read = (chunks: readonly (string | Uint8Array)[], limit = 1000) => {
    let log = ''
    const text = untrustedText(
      s => void (log += s),
      () => assert.fail('nothing went to stderr'),
      limit,
    )
    for (const c of chunks) text.stdout.write(c)
    return { fault: text.settle(), log }
  }
  assert.deepEqual(read([receipt]), { fault: null, log: receipt })
  assert.deepEqual(read([receipt.slice(0, 5), receipt.slice(5).trimEnd()]), {
    fault: null,
    log: receipt,
  })
  const euro = Buffer.from(`€\n${receipt}`)
  assert.equal(read([euro.subarray(0, 1), euro.subarray(1)]).log, `€\n${receipt}`)
  assert.equal(read(['no receipt\n']).fault, 'no_result_line')
  assert.equal(read([receipt, receipt]).fault, 'second_result_line')
  assert.equal(read([`${RESULT_MARKER}{"ok":tr\n`]).fault, 'malformed_result_line')
  assert.equal(read([`${RESULT_MARKER}[]\n`]).fault, 'malformed_result_line')
  // A marker that only appears once the control characters are gone is no receipt.
  assert.equal(read([`PRE_\u001b[0m${receipt.slice(4)}`]).fault, 'malformed_result_line')
  const long = read(['x'.repeat(40), 'x'.repeat(40), `\n${receipt}`], 60)
  assert.equal(long.fault, 'line_too_long')
  assert.ok(!long.log.includes('xxx') && long.log.endsWith(receipt), long.log)
  assert.equal(quoteUntrusted('a_b\n\n  \u001b[31mPRE_ENQUEUE_FAIL x'), 'a-b | PRE-ENQUEUE-FAIL x')
})

test('an scp that reads a file from the machine never starts', async () => {
  const bins = { sshBin: 'ssh', scpBin: 'scp' }
  const ran: string[] = []
  const session = sshSession({ kind: 'tests-only', asksCi: true }, { HOME: '/h', TOKEN: 'x' })
  const exec = closedExec(
    async (cmd, args, o) => {
      ran.push(`${cmd} ${args.join(' ')} ${Object.keys(o?.env ?? {})}`)
      return { code: 0, stdout: '', stderr: '' }
    },
    session,
    bins,
  )
  for (const args of [
    ['--', 'mac:/tmp/x', '/here/x'],
    ['--', '/a', 'u@mac:/tmp/x', '/here'],
    ['mac:/tmp/x', '/here/x'],
  ])
    assert.equal((await exec('scp', args)).error, 'TESTS_ONLY_COPY_BACK_REFUSED')
  assert.deepEqual(ran, [])
  assert.equal((await exec('scp', ['--', '/here/a:b', 'mac:/tmp/x'])).code, 0)
  assert.match(ran[0] ?? '', /^scp -o ForwardAgent=no .* -- \/here\/a:b mac:\/tmp\/x HOME$/)
})

// --- what goes there ------------------------------------------------------------------------------------------

test('a shard runs at the lowest priority, and no secret or agent goes with any of its calls', async t => {
  const rig = fanoutRig(t, { keepsCalls: true })
  const names = ['GITHUB_TOKEN', 'ANTHROPIC_API_KEY', 'OPENROUTER_API_KEY', 'AWS_SECRET_ACCESS_KEY']
  rig.change({ 'README.md': 'new\n' }) // a commit no node has: it is uploaded
  for (const name of [...names, 'KOVO_RB_HELDOUT_SALT', 'LC_SECRET'])
    rig.env[name] = `planted-${name}`
  const { out, runs, stderr } = await rig.fanout({})
  assert.ok(out.kind === 'conclusive' && out.value.result.ok, stderr)
  assert.ok(ranOn(runs, MAC).length > 0)
  const to = (node: string) =>
    (['ssh', 'scp'] as const).flatMap(tool =>
      rig
        .calls(tool)
        .filter(c => new RegExp(`^${node}(:|$)`, 'm').test(c.args))
        .map(c => ({ tool, ...c })),
    )
  const mac = to(MAC)
  // Preflight, upload, the shard, and its batch deliveries.
  assert.ok(mac.some(c => c.tool === 'scp') && mac.length > 3, String(mac.length))
  for (const c of mac) {
    assert.doesNotMatch(c.args + c.environment, /planted-/)
    assert.match(c.args, /^ForwardAgent=no$/m)
    assert.doesNotMatch(c.args, /ForwardAgent=yes|^-A$|SendEnv|SetEnv/m)
  }
  const shards = mac.filter(c => /^(nice -n 19 )?sh -s$/m.test(c.args))
  assert.ok(shards.length > 0)
  for (const c of shards) assert.match(c.args, /^nice -n 19 sh -s$/m)
  assert.ok(
    mac.some(c => /^nice -n 19 sh -c /m.test(c.args)),
    'the set-up call too',
  )
  // Control: an ordinary node is called as before.
  const linux = to(LINUX)
  assert.ok(linux.some(c => /^sh -s$/m.test(c.args)))
  for (const c of linux) {
    assert.match(c.environment, /planted-GITHUB_TOKEN/)
    assert.doesNotMatch(c.args, /ForwardAgent|nice -n 19/)
  }
})

// --- its word counts for test files ---------------------------------------------------------------------------

test('a file it proved runs nowhere else, and one it failed is decided elsewhere', async t => {
  const rig = fanoutRig(t)
  // The machine gets more than the file it fails, however fast the others are.
  const wait = { holdBatchesFor: MAC }
  const { out, runs, stderr } = await rig.fanout({
    [MAC]: { fail: 'first' },
    [PRIMARY]: wait,
    [LINUX]: wait,
  })
  assert.ok(out.kind === 'conclusive' && out.value.result.ok, stderr)
  const again = new Set(runs.filter(r => r.kind === 'retry').flatMap(r => r.files))
  assert.ok(again.size > 0)
  const only = ranOn(runs, MAC).filter(f => !again.has(f))
  assert.ok(only.length > 0, 'the machine proved files')
  const elsewhere = [...ranOn(runs, PRIMARY), ...ranOn(runs, LINUX)]
  assert.deepEqual([...only, ...elsewhere].sort(), FILES, 'every file is decided exactly once')
})

const PASSED = {
  ok: true,
  tsc: 'ok',
  ran: FILES,
  elapsedMs: 1,
  selected: FILES.length,
  deferredBuild: 0,
  selection: 'sharded',
} as const

test('force-land takes a passed receipt whichever machine ran its tests, and still needs a passed one', async t => {
  const TOOL = { 'scripts/tool.mts': 'export const a = 2\n' }
  const s = failedTicket(t, TOOL)
  const head = { branch: 'agents/tool', sha: s.sha }
  const deps = {
    markLanded: () => assert.fail('nothing settles'),
    postMergeReview: () => assert.fail('nothing is reviewed'),
    loadBuildTip: () => Promise.reject(new Error('reached the compose step')),
  }
  const skipped = 'infra-inconclusive:no_verdict the machine was lost'
  recordPreEnqueueVerdict(s.queueDir, {
    ...head,
    result: { ...PASSED, skipped, ran: [] },
    askedAt: new Date().toISOString(),
  })
  const refused = await forceLand(s, deps)
  assert.notEqual(refused.code, 0)
  assert.match(refused.err, /reason=no_passing_receipt.*fact=unverified/)

  recordPreEnqueueVerdict(s.queueDir, {
    ...head,
    result: { ...PASSED, ran: [...FILES] },
    askedAt: new Date().toISOString(),
  })
  const reach = () =>
    forceLand(s, deps).then(
      r => r.err,
      (err: unknown) => String(err),
    )
  assert.match(await reach(), /reached the compose step/)

  // A row from before this rule carries the mark of a tests-only machine: it is a passed row like any other.
  const dir = join(s.queueDir, 'pre-enqueue-verdicts')
  const [row, ...more] = readdirSync(dir)
  assert.ok(row && more.length === 0)
  const old = JSON.parse(readFileSync(join(dir, row), 'utf8')) as { verdict: object }
  const verdict = { ...old.verdict, testsOnly: true }
  writeFileSync(join(dir, row), JSON.stringify({ ...old, verdict }))
  assert.deepEqual(preEnqueueStanding(s.queueDir, head.branch, head.sha), {
    kind: 'admitted',
    fact: { kind: 'verified' },
  })
  assert.match(await reach(), /reached the compose step/)
})

test('a failed check whose flake recovered is a passed one', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tests-only-ledger-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const head = { branch: 'agents/x', sha: 'a'.repeat(40) }
  const { ok: _ok, tsc: _tsc, ran: _ran, ...stats } = PASSED
  const failure = {
    reason: 'fast-test' as const,
    detail: 'd',
    failedFiles: [FILES[1]!],
    firstError: 'e',
  }
  recordPreEnqueueVerdict(dir, {
    ...head,
    result: { ok: false, ...failure, ...stats },
    askedAt: new Date().toISOString(),
  })
  const passed = { kind: 'passed' } as const
  const outcome = recordFlakeRecheckOutcome(dir, head, { files: [FILES[1]!] }, passed)
  assert.deepEqual(outcome, { kind: 'ledgered' })
  assert.deepEqual(preEnqueueStanding(dir, head.branch, head.sha), {
    kind: 'admitted',
    fact: { kind: 'verified' },
  })
})
