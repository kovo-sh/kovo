/**
 * AGY-MULTI-NODE (scripts/lib/agy-node-registry.mts): the real `refresh` CLI over an ssh PATH shim (opaque `account`
 * labels kept across refreshes, display-only masked emails, email-shaped labels refused, non-secret probes only),
 * quota-aware placement with a live-headroom tie break, strict session pins (follow-ups stay
 * on the pinned node; an unavailable one fails closed with AGY_PINNED_NODE_UNAVAILABLE unless --agy-move-session),
 * the local fallback (a real kovo-dispatch run against a stub agy), Codex staying local, and the Gemini guardrail
 * refusing identically whichever node would run the job. Zero live LLM / ssh / network.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import * as reg from '../scripts/lib/agy-node-registry.mts'
import * as caps from '../scripts/lib/pool-capabilities.mts'
import * as agy from '../scripts/lib/dispatch-agy.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const REGISTRY_CLI = join(REPO_ROOT, 'scripts', 'lib', 'agy-node-registry.mts')
const POOL = 'local,kw-1,kw-2,kw-3'
const FAR = '2999-01-01T00:00:00Z'
const AGY_SIGN_IN_ERROR =
  'Error: Please sign in to view available models. Launch the CLI without arguments to sign in.'

const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = () => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-agy-nodes-')))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()
const exe = (path: string, body: string) => {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, body)
  chmodSync(path, 0o755)
}
const quotaDoc = (pct: number) => ({
  source: 'agy-usage',
  account: 'never-stored@example.com',
  groups: [
    {
      name: 'Gemini Models',
      buckets: [
        { window: 'five_hour', remainingPct: pct, resetAt: FAR },
        { window: 'weekly', remainingPct: Math.min(pct + 20, 100), resetAt: FAR },
      ],
    },
  ],
})

const pinoQuotaAccount = (node: string, account: string, weekly: number, fiveHour = weekly) => ({
  account,
  node,
  at: '2026-12-11T00:00:00Z',
  windows: [
    { group: 'Gemini Models', window: 'weekly', remainingPct: weekly, resetAt: FAR },
    { group: 'Gemini Models', window: 'five_hour', remainingPct: fiveHour, resetAt: FAR },
  ],
})
const writeQuotaHistory = (state: string, ...nodeAccounts: ReturnType<typeof pinoQuotaAccount>[]) =>
  writeFileSync(join(state, 'pino-quota-history.json'), JSON.stringify({ nodeAccounts }), {
    mode: 0o600,
  })

/** A fake pool node home with a mise-shim agy that logs argv and serves a model response. */
function fakeNode(
  home: string,
  {
    models = AGY_SIGN_IN_ERROR,
    code = 1,
    quota,
  }: { models?: string; code?: number; quota?: number },
) {
  exe(
    join(home, '.local/share/mise/shims/agy'),
    `#!/bin/sh
echo "$*" >> "$HOME/agy-calls.log"
case "$1" in
  --version) echo "agy 1.5.30" ;;
  models) cat "$HOME/agy-models.out"; exit ${code} ;;
  *) exit 9 ;;
esac
`,
  )
  writeFileSync(join(home, 'agy-models.out'), `${models}\n`)
  if (quota !== undefined) {
    mkdirSync(join(home, '.config/kovo'), { recursive: true })
    writeFileSync(join(home, '.config/kovo/usage-quota.json'), JSON.stringify(quotaDoc(quota)))
  }
  mkdirSync(join(home, '.gemini'), { recursive: true })
  writeFileSync(join(home, '.gemini/oauth_creds.json'), '{"refresh_token":"SECRET-TOKEN-1"}')
  chmodSync(join(home, '.gemini/oauth_creds.json'), 0o000)
}

/** State dir + ssh PATH shim whose `-- <host> <script>` runs the script as that fake node. */
function pool() {
  const root = tmp()
  const nodes = join(root, 'nodes')
  const state = join(root, 'state')
  mkdirSync(state, { recursive: true })
  fakeNode(join(nodes, 'kw-1'), {
    models: 'gemini-4-neon-high\tGemini 4 Neon High',
    code: 0,
    quota: 40,
  })
  fakeNode(join(nodes, 'kw-2'), {
    models: 'Signed in as bob.smith@example.org (Google)',
    code: 0,
    quota: 80,
  })
  fakeNode(join(nodes, 'kw-3'), {})
  const ssh = join(root, 'bin', 'ssh-shim')
  exe(
    ssh,
    `#!/usr/bin/env bash
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift; host="$1"; shift
echo "$host" >> "$NODES/ssh.log"
[ -d "$NODES/$host" ] || exit 255
HOME="$NODES/$host" PATH="/usr/bin:/bin" exec sh -c "$1"
`,
  )
  const env = {
    PATH: '/usr/bin:/bin',
    HOME: join(root, 'coordinator-home'),
    NODES: nodes,
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: state,
    KOVO_COMPUTE_POOL: POOL,
  }
  return { root, nodes, state, env }
}

const run = (args: string[], cwd: string, env: Record<string, string>) => {
  const r = spawnSync(process.execPath, args, { cwd, encoding: 'utf8', env, timeout: 15_000 })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}
const dispatch = (args: string[], cwd: string, env: Record<string, string>) =>
  run([KOVO_DISPATCH, ...args], cwd, { ...process.env, KOVO_POOL_OFF: '', CI: '', ...env })
type PlanJob = { stream: string; placement: Record<string, any>; [k: string]: any }
const planOf = (stdout: string) => JSON.parse(stdout).jobs as PlanJob[]
const writeNodes = (state: string, nodes: Partial<reg.AgyNodeRecord>[]) =>
  writeFileSync(
    join(state, reg.AGY_NODES_FILE),
    JSON.stringify({
      nodes: nodes.map(n => ({
        online: true,
        agyVersion: 'agy 1.4.2',
        signedIn: true,
        accountMasked: null,
        geminiRemainingPct: null,
        updatedAt: '2026-12-11T00:00:00.000Z',
        ...n,
      })),
    }),
  )
const READY = [
  { node: 'kw-1', accountMasked: 'al***@example.com', geminiRemainingPct: 40 },
  { node: 'kw-2', accountMasked: 'bo***@example.org', geminiRemainingPct: 80 },
  { node: 'kw-3', signedIn: false },
]

/** Give a disposable fixture its initial HEAD using Git plumbing. */
function recordFixtureHead(repo: string) {
  git(repo, 'add', '-A')
  const tree = git(repo, 'write-tree')
  const head = git(repo, 'commit-tree', tree, '-m', 'init')
  git(repo, 'update-ref', 'HEAD', head)
}

/** Repo with a committed scripts/kovo-dispatch.mjs (remote placement needs it in HEAD) + a brief. */
function stubRepo(root: string) {
  const repo = join(root, 'repo')
  makeFixtureRepo('empty-main', { repo })
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  recordFixtureHead(repo)
  writeFileSync(join(root, 'brief.md'), 'Summarize the pool node uptime table.\n')
  return { repo, brief: join(root, 'brief.md') }
}
const research = (stream: string, brief: string, model = 'neon') => [
  '--stream',
  stream,
  '--prompt-file',
  brief,
  '--model',
  model,
  '--mode',
  'research',
  '--out',
  'o.md',
  ...(model === 'neon' ? ['--allow-gemini-research'] : []),
]

describe('AgY registry refresh over SSH', { concurrency: true }, () => {
  it('keeps signed-in nodes qualified with unknown quota when history is absent or malformed', () => {
    const { env, nodes, state } = pool()
    utimesSync(join(nodes, 'kw-1', '.config/kovo/usage-quota.json'), 0, 0)
    rmSync(join(nodes, 'kw-2', '.config/kovo/usage-quota.json'))

    const refresh = () => {
      const { code, stdout, stderr } = run([REGISTRY_CLI, 'refresh', '--json'], REPO_ROOT, env)
      assert.equal(code, 0, stderr)
      assert.equal(stderr, '')
      assert.doesNotMatch(stdout, /private detail/)
      const records = reg.openAgyNodeStore({ env }).nodes()
      assert.deepEqual(
        records
          .filter(n => n.online && n.signedIn && n.geminiRemainingPct === null)
          .map(n => n.node),
        ['kw-1', 'kw-2'],
      )
      assert.equal(reg.selectGeminiSpillover(records, { minSumPct: 0 }).useGemini, false)
      assert.deepEqual(JSON.parse(stdout).nodes, records)
    }
    refresh()
    writeFileSync(join(state, 'pino-quota-history.json'), '{"private detail"', { mode: 0o600 })
    refresh()
    for (const node of ['kw-1', 'kw-2']) {
      assert.equal(
        readFileSync(join(nodes, node, 'agy-calls.log'), 'utf8'),
        '--version\nmodels\n'.repeat(2),
      )
    }
  })

  it('records version + signed-in + masked account + Gemini quota per node; only non-secret agy probes run', () => {
    assert.deepEqual(caps.AGY_AUTH_STATUS_ARGV, ['models'])
    const { env, nodes, state } = pool()
    const r = run([REGISTRY_CLI, 'refresh', '--json'], REPO_ROOT, env)
    assert.equal(r.code, 0, r.stderr)
    const byNode = new Map(
      (JSON.parse(r.stdout).nodes as reg.AgyNodeRecord[]).map(n => [n.node, n]),
    )
    assert.deepEqual([...byNode.keys()].sort(), ['kw-1', 'kw-2', 'kw-3', 'local'])
    assert.equal(byNode.get('local')?.agyVersion, null, 'coordinator without agy')
    const kw1 = byNode.get('kw-1')!
    assert.equal(kw1.agyVersion, 'agy 1.5.30')
    assert.equal(kw1.signedIn, true)
    assert.equal(kw1.account, 'acct-kw-1', 'opaque default label until the operator assigns one')
    assert.equal(kw1.accountMasked, null, 'the model list carries no account email')
    assert.equal(kw1.geminiRemainingPct, 40, 'tightest Gemini window')
    assert.equal(byNode.get('kw-2')?.accountMasked, 'bo***@example.org')
    assert.equal(byNode.get('local')?.account, 'acct-local')
    for (const n of byNode.values())
      assert.ok(!n.account.includes('@'), `${n.node} account is email-shaped`)
    assert.ok(!('accountLabel' in kw1), 'legacy accountLabel is never emitted')
    assert.equal(byNode.get('kw-3')?.online, true)
    assert.equal(byNode.get('kw-3')?.signedIn, false)
    assert.equal(byNode.get('kw-3')?.agyVersion, 'agy 1.5.30')
    const disk = readFileSync(join(state, reg.AGY_NODES_FILE), 'utf8')
    for (const secret of ['bob.smith', 'SECRET-TOKEN', 'never-stored', 'refresh_token'])
      assert.ok(!disk.includes(secret) && !r.stdout.includes(secret), `${secret} leaked`)
    for (const n of ['kw-1', 'kw-2', 'kw-3']) {
      const calls = readFileSync(join(nodes, n, 'agy-calls.log'), 'utf8')
        .trim()
        .split('\n')
      assert.deepEqual(calls, ['--version', 'models'])
    }
    for (const requireFreshQuota of [false, true]) {
      const script = caps.agyProbeScript('"$HOME"/.config/kovo', requireFreshQuota)
      assert.doesNotMatch(script, /\busage\s+--json\b/)
      assert.doesNotMatch(script, /\.gemini|oauth|token|credential|keyring|secret/i)
    }
    const status = run([REGISTRY_CLI, 'status'], REPO_ROOT, env)
    assert.match(
      status.stdout,
      /^kw-2\tonline=1\tagy=agy 1\.5\.30\tsigned_in=1\taccount=acct-kw-2\tmasked=bo\*\*\*@example\.org\tgemini_pct=80/m,
    )
  })

  it('rejects the agy models sign-in error even when the command exits zero', () => {
    const { env } = pool()
    fakeNode(env.HOME, { code: 0 })
    const r = run([REGISTRY_CLI, 'refresh', '--json'], REPO_ROOT, env)
    assert.equal(r.code, 0, r.stderr)
    const local = (JSON.parse(r.stdout).nodes as reg.AgyNodeRecord[]).find(n => n.node === 'local')
    assert.equal(local?.agyVersion, 'agy 1.5.30')
    assert.equal(local?.signedIn, false)
  })

  it('uses host history for missing or stale node caches and preserves fresh node quota', () => {
    const { env, nodes, state } = pool()
    const home = join(nodes, 'kw-1')
    const cache = join(home, '.config/kovo/usage-quota.json')
    rmSync(cache)
    env.KOVO_COMPUTE_POOL = JSON.stringify([
      'local',
      { name: 'kw-1', agy: { account: 'worker-1' } },
      'kw-2',
      'kw-3',
    ])
    writeNodes(state, [{ node: 'kw-1', account: 'acct-kw-1' }])
    writeQuotaHistory(
      state,
      pinoQuotaAccount('kw-1', 'worker-1', 100),
      pinoQuotaAccount('kw-3', 'acct-kw-3', 100),
    )

    const refresh = () => {
      const r = run([REGISTRY_CLI, 'refresh', '--json'], REPO_ROOT, env)
      assert.equal(r.code, 0, r.stderr)
      assert.equal(r.stderr, '')
      const records = JSON.parse(r.stdout).nodes as reg.AgyNodeRecord[]
      assert.equal(records.find(n => n.node === 'kw-3')?.geminiRemainingPct, null)
      return records.find(n => n.node === 'kw-1')!
    }
    const missing = refresh()
    assert.deepEqual([missing.account, missing.geminiRemainingPct], ['worker-1', 100])
    assert.throws(
      () => reg.setAgyNodeAccount({ env, node: 'kw-1', account: 'acct-other' }),
      /AGY_ACCOUNT_CONFIGURED/,
    )

    writeFileSync(cache, JSON.stringify({ ...quotaDoc(20), fetchedAt: '2020-01-01T00:00:00.000Z' }))
    writeQuotaHistory(state, pinoQuotaAccount('kw-1', 'worker-1', 47))
    assert.equal(
      refresh().geminiRemainingPct,
      47,
      'an old payload is stale even if copied recently',
    )

    writeFileSync(cache, JSON.stringify(quotaDoc(20)))
    assert.equal(
      refresh().geminiRemainingPct,
      20,
      'a valid node cache takes precedence over history',
    )
    utimesSync(cache, 0, 0)
    assert.equal(
      refresh().geminiRemainingPct,
      47,
      'mtime detects older snapshots without timestamps',
    )
  })

  it('maskAccountLabel masks emails (stable on re-mask) and refuses anything not email-shaped', () => {
    assert.equal(caps.maskAccountLabel('alice.smith@example.com'), 'al***@example.com')
    assert.equal(caps.maskAccountLabel('a@example.com'), 'a***@example.com')
    assert.equal(caps.maskAccountLabel('al***@example.com'), 'al***@example.com')
    assert.equal(caps.maskAccountLabel('ya29.a0AfB_token-looking-blob'), null)
    assert.equal(caps.maskAccountLabel(''), null)
    // A legacy (or hand-edited raw-email) accountLabel reads as the masked display field, never as `account`.
    const [legacy] = reg.parseNodeRecords({
      nodes: [{ node: 'X.1', accountLabel: 'carol@ex.io' }],
    })
    assert.deepEqual([legacy.account, legacy.accountMasked], ['acct-x-1', 'ca***@ex.io'])
  })

  it('an email-shaped (or otherwise non-opaque) account label is refused fail-closed everywhere', () => {
    const { env, state } = pool()
    assert.equal(run([REGISTRY_CLI, 'refresh'], REPO_ROOT, env).code, 0)
    const path = join(state, reg.AGY_NODES_FILE)
    const before = readFileSync(path, 'utf8')
    for (const bad of ['w@gmail.com', 'w•••@gmail.com', 'Acct-A', '-a']) {
      const r = run([REGISTRY_CLI, 'account', 'kw-1', bad], REPO_ROOT, env)
      assert.equal(r.code, 2, bad)
      assert.match(r.stderr, new RegExp(`${reg.AGY_ACCOUNT_INVALID}: account kw-1`))
      assert.ok(!r.stderr.includes('gmail'), 'the rejected value is never echoed')
      assert.throws(() => reg.assertAgyAccount(bad, 't'), /AGY_ACCOUNT_INVALID/)
    }
    assert.match(
      run([REGISTRY_CLI, 'account', 'kw-1', 'w@gmail.com'], REPO_ROOT, env).stderr,
      /email-shaped labels are refused/,
    )
    assert.equal(readFileSync(path, 'utf8'), before, 'a refused label never touches the registry')
    assert.equal(run([REGISTRY_CLI, 'account', 'kw-9', 'acct-a'], REPO_ROOT, env).code, 2)

    const store = reg.openAgyNodeStore({ env })
    const pin = { key: 'e-1', node: 'kw-1', account: 'w@gmail.com', pinnedAt: FAR }
    assert.throws(() => store.writePin(pin, { replace: false }), /AGY_ACCOUNT_INVALID/)
    assert.equal(store.pin('e-1'), null)
    mkdirSync(join(state, reg.AGY_PINS_DIR), { recursive: true })
    writeFileSync(join(state, reg.AGY_PINS_DIR, 'e-2.json'), JSON.stringify({ ...pin, key: 'e-2' }))
    assert.throws(() => store.pin('e-2'), /AGY_ACCOUNT_INVALID: agy session pin e-2/)
    // A hand-edited email `account` in agy-nodes.json fails the read (dispatch + refresh), never re-guessed.
    writeNodes(state, [{ node: 'kw-1', account: 'w•••@gmail.com' }])
    assert.throws(() => store.nodes(), /AGY_ACCOUNT_INVALID: agy-nodes\.json node=kw-1/)
    const refresh = run([REGISTRY_CLI, 'refresh'], REPO_ROOT, env)
    assert.notEqual(refresh.code, 0)
    assert.ok(!refresh.stderr.includes('gmail'))
  })

  it('an explicit operator label survives refreshes and drives quota grouping + session pins', async () => {
    const { env, state } = pool()
    // A legacy registry (accountLabel, no account) upgrades on refresh.
    writeNodes(state, [{ node: 'kw-1', accountLabel: 'al***@example.com' } as never])
    assert.equal(run([REGISTRY_CLI, 'refresh'], REPO_ROOT, env).code, 0)
    const set = run([REGISTRY_CLI, 'account', 'kw-1', 'acct-a'], REPO_ROOT, env)
    assert.equal(set.code, 0, set.stderr)
    assert.match(set.stdout, /AGY_ACCOUNT_SET node=kw-1 account=acct-a/)
    assert.equal(run([REGISTRY_CLI, 'refresh'], REPO_ROOT, env).code, 0)
    const disk = JSON.parse(readFileSync(join(state, reg.AGY_NODES_FILE), 'utf8'))
    const byNode = new Map((disk.nodes as reg.AgyNodeRecord[]).map(n => [n.node, n]))
    assert.equal(
      byNode.get('kw-1')?.account,
      'acct-a',
      're-probe never overwrites the operator label',
    )
    assert.equal(byNode.get('kw-1')?.accountMasked, null)
    assert.equal(byNode.get('kw-2')?.account, 'acct-kw-2')
    assert.ok(!JSON.stringify(disk).includes('accountLabel'))

    // kw-1 + kw-3 share opaque acct-a: its latest snapshot (90%) is the quota of both, beating acct-b's 80%.
    writeNodes(state, [
      {
        node: 'kw-1',
        account: 'acct-a',
        geminiRemainingPct: 40,
        updatedAt: '2026-12-10T00:00:00.000Z',
      },
      {
        node: 'kw-2',
        account: 'acct-b',
        accountMasked: 'al***@example.com',
        geminiRemainingPct: 80,
      },
      { node: 'kw-3', account: 'acct-a', geminiRemainingPct: 90 },
    ])
    const store = reg.openAgyNodeStore({ env })
    assert.deepEqual(
      [...reg.accountQuota(store.nodes())].sort(),
      [
        ['acct-a', 90],
        ['acct-b', 80],
      ],
      'grouped by opaque label, never by the (here identical) masked email',
    )
    const place = () =>
      reg.placeAgyJob({
        key: 'lab-1',
        pool: 'auto',
        localPin: null,
        store,
        moveSession: false,
        ErrorClass: Error,
      })
    const p = place()
    assert.deepEqual(p.kind === 'remote' && [p.candidates, p.quotaPct], [
      [
        { node: 'kw-1', account: 'acct-a' },
        { node: 'kw-3', account: 'acct-a' },
      ],
      90,
    ])
    const lines: string[] = []
    await reg.prepareAgyBatch([{ stream: 'lab-1', placement: { agy: p } }], {
      store,
      headroom: async () => new Map([['kw-3', 0.9]]),
      say: l => lines.push(l),
      poolNodes: undefined,
      registry: () => [{ name: 'kw-1' }, { name: 'kw-3' }],
    })
    assert.deepEqual(store.pin('lab-1'), {
      key: 'lab-1',
      node: 'kw-3',
      account: 'acct-a',
      pinnedAt: store.pin('lab-1')?.pinnedAt,
    })
    assert.match(lines.join('\n'), /AGY_SESSION_PIN job=lab-1 node=kw-3 account=acct-a/)
    assert.equal(place().code, reg.AGY_PINNED_REMOTE)
    // Relabelling the pinned node is an account change: fail closed, never silently kept.
    writeNodes(state, [{ node: 'kw-3', account: 'acct-c', geminiRemainingPct: 90 }])
    assert.throws(
      place,
      /AGY_PINNED_NODE_UNAVAILABLE: .*account=acct-a .*\(account-changed:acct-c\)/,
    )
  })
})

describe('Gemini spillover', () => {
  const measure = (
    node: string,
    account: string,
    geminiRemainingPct: number | null,
  ): reg.AgyNodeRecord => ({
    node,
    account,
    geminiRemainingPct,
    online: true,
    signedIn: true,
    agyVersion: '1.5.30',
    accountMasked: null,
    updatedAt: '2026-12-11T00:00:00.000Z',
  })
  const conserve = (sumPct: number, accounts: number, minSumPct = 100) => ({
    useGemini: false,
    sumPct,
    minSumPct,
    accounts,
    node: null,
    account: null,
    reason: 'conserve_gemini_below_threshold',
  })

  it('uses the tightest Gemini history window and restores expired windows at their reset time', () => {
    const account = pinoQuotaAccount('kovo-worker-1', 'worker-1', 100, 95)
    const resetAt = '2026-12-13T00:00:00Z'
    account.windows[1].resetAt = resetAt
    account.windows.push({ group: 'Other Models', window: 'weekly', remainingPct: 0, resetAt: FAR })
    const history = { nodeAccounts: [account] }
    const now = Date.parse(resetAt)
    const read = caps.geminiRemainingPctFromPinoHistory
    assert.equal(read(history, 'worker-1', 'kovo-worker-1', now - 1), 95)
    assert.equal(read(history, 'worker-1', 'kovo-worker-1', now), 100)
  })

  it('matches history by account or an accountless node and rejects invalid quota', () => {
    const account = pinoQuotaAccount('kovo-worker-1', 'worker-1', 100, 95)
    const nodeOnly = {
      node: account.node,
      windows: pinoQuotaAccount(account.node, 'worker-1', 40).windows,
    }
    const read = caps.geminiRemainingPctFromPinoHistory
    assert.equal(read({ nodeAccounts: [nodeOnly, account] }, 'worker-1'), 95)
    assert.equal(read({ nodeAccounts: [nodeOnly] }, 'worker-1', account.node), 40)
    assert.equal(read({ nodeAccounts: [account] }, 'worker-2', account.node), null)
    assert.equal(read({ nodeAccounts: [nodeOnly] }, 'worker-1', 'kovo-worker-2'), null)
    const windows = [
      null,
      { group: { toString: null }, remainingPct: 50 },
      { group: 'Gemini', remainingPct: '95' },
    ]
    assert.equal(read({ nodeAccounts: [null, { ...account, windows }] }, 'worker-1'), null)
    assert.equal(read({ nodeAccounts: {} }, 'worker-1'), null)
    assert.equal(read(null, 'worker-1'), null)
  })

  it('routes 160.86% from local cache and host history to the 100% worker', () => {
    const { env, nodes, state } = pool()
    const worker = 'kovo-worker-1'
    env.KOVO_COMPUTE_POOL = JSON.stringify([
      'local',
      { name: worker, agy: { account: 'worker-1' } },
    ])
    fakeNode(env.HOME, { models: 'Gemini', code: 0 })
    fakeNode(join(nodes, worker), { models: 'Gemini', code: 0 })
    writeFileSync(join(state, 'usage-quota.json'), JSON.stringify(quotaDoc(60.86)))
    writeQuotaHistory(state, pinoQuotaAccount(worker, 'worker-1', 100))
    const refresh = run([REGISTRY_CLI, 'refresh', '--json'], REPO_ROOT, env)
    assert.equal(refresh.code, 0, refresh.stderr)
    assert.deepEqual(
      (JSON.parse(refresh.stdout).nodes as reg.AgyNodeRecord[]).map(n => [
        n.node,
        n.geminiRemainingPct,
      ]),
      [
        ['local', 60.86],
        [worker, 100],
      ],
    )
    const expected = {
      useGemini: true,
      sumPct: 160.86,
      minSumPct: 100,
      accounts: 2,
      node: worker,
      account: 'worker-1',
      reason: 'summed_quota_above_threshold',
    }
    assert.deepEqual(reg.selectGeminiSpillover(reg.openAgyNodeStore({ env }).nodes()), expected)
    const spillover = (...flags: string[]) =>
      run([REGISTRY_CLI, 'spillover', ...flags], REPO_ROOT, env)
    const result = spillover('--json')
    assert.equal(result.code, 0, result.stderr)
    assert.deepEqual(JSON.parse(result.stdout), expected)
    assert.deepEqual(
      JSON.parse(spillover('--min-sum', '161', '--json').stdout),
      conserve(160.86, 2, 161),
    )
    assert.match(
      spillover('--min-sum', '160.86').stdout,
      /^use_gemini=1 sum_pct=160\.86 min_sum_pct=160\.86 /,
    )
    assert.equal(spillover('--min-sum', 'invalid').code, 2)
  })

  it('conserves Gemini at 95% across two accounts', () => {
    assert.deepEqual(
      reg.selectGeminiSpillover([
        measure('local', 'local', 45),
        measure('kovo-worker-1', 'worker-1', 50),
      ]),
      conserve(95, 2),
    )
  })

  it('counts a shared account once, at its freshest reading', () => {
    const nodes = [
      measure('local', 'acct-shared', 60),
      measure('kovo-worker-1', 'acct-shared', 60),
      { ...measure('kovo-worker-2', 'acct-shared', 40), updatedAt: '2026-12-11T01:00:00.000Z' },
    ]
    assert.deepEqual(reg.selectGeminiSpillover(nodes), conserve(40, 1))
  })

  it('excludes unknown and invalid quota and unqualified nodes', () => {
    const remote = measure('kovo-worker-1', 'worker-1', null)
    const invalid = [
      remote,
      { ...remote, geminiRemainingPct: NaN },
      { ...remote, geminiRemainingPct: -1 },
      { ...remote, geminiRemainingPct: 101 },
      { ...remote, geminiRemainingPct: 100, online: false },
      { ...remote, geminiRemainingPct: 100, signedIn: false },
      { ...remote, geminiRemainingPct: 100, agyVersion: null },
    ]
    assert.deepEqual(reg.selectGeminiSpillover(invalid, { minSumPct: 0 }), conserve(0, 0, 0))
    assert.deepEqual(
      reg.selectGeminiSpillover([measure('local', 'local', 62), ...invalid]),
      conserve(62, 1),
    )
    assert.equal(reg.selectGeminiSpillover([measure('local', 'local', 100)]).useGemini, true)
  })
})

describe('quota-aware placement', () => {
  it('picks the signed-in node whose account has the most Gemini quota; absent quota -> live headroom decides', async () => {
    const { env, state, root } = pool()
    writeNodes(state, READY)
    const { repo, brief } = stubRepo(root)
    const r = dispatch([...research('q-1', brief), '--dry-run', '--json'], repo, env)
    assert.equal(r.code, 0, r.stderr)
    const [j] = planOf(r.stdout)
    assert.equal(j.placement.pool, 'remote')
    assert.equal(j.runBatchJob.remoteBundle, true)
    assert.equal(j.placement.agy.code, reg.AGY_REMOTE)
    assert.deepEqual(j.placement.agy.candidates, [{ node: 'kw-2', account: 'acct-kw-2' }])
    assert.equal(j.placement.agy.quotaPct, 80)

    writeNodes(
      state,
      READY.map(n => ({ ...n, geminiRemainingPct: null })),
    ) // gemini-usage snapshot absent
    const store = reg.openAgyNodeStore({ env })
    const p = reg.placeAgyJob({
      key: 'q-2',
      pool: 'auto',
      localPin: null,
      store,
      moveSession: false,
      ErrorClass: Error,
    })
    assert.equal(p.kind, 'remote')
    assert.deepEqual(p.kind === 'remote' && p.candidates.map(c => c.node), ['kw-1', 'kw-2'])
    const lines: string[] = []
    const headroom = async () =>
      new Map([
        ['kw-1', 0.7],
        ['kw-2', 0.1],
      ])
    const nodes = await reg.prepareAgyBatch([{ stream: 'q-2', placement: { agy: p } }], {
      store,
      headroom,
      say: l => lines.push(l),
      poolNodes: undefined,
      registry: () => [{ name: 'local' }, { name: 'kw-1' }, { name: 'kw-2' }],
    })
    assert.deepEqual(nodes, [{ name: 'kw-1' }], 'run-batch is restricted to the chosen node')
    assert.equal(store.pin('q-2')?.node, 'kw-1')
    assert.match(lines.join('\n'), /AGY_HEADROOM_TIEBREAK job=q-2 kw-1=0\.7 kw-2=0\.1/)
  })
})

describe('session pins', () => {
  it('job start pins (node, account); follow-ups stay pinned; unavailable fails closed; --agy-move-session re-places', async () => {
    const { env, state, root } = pool()
    writeNodes(state, READY)
    const { repo, brief } = stubRepo(root)
    const first = dispatch([...research('pin-s', brief), '--dry-run', '--json'], repo, env)
    const [job] = planOf(first.stdout)
    const store = reg.openAgyNodeStore({ env })
    assert.equal(store.pin('pin-s'), null, 'a dry run never pins')
    const say = () => undefined
    const headroom = async () => new Map()
    const registry = () => [{ name: 'kw-1' }, { name: 'kw-2' }]
    const nodes = await reg.prepareAgyBatch([job], {
      store,
      headroom,
      say,
      poolNodes: undefined,
      registry,
    })
    assert.deepEqual(nodes, [{ name: 'kw-2' }])
    const pin = store.pin('pin-s')!
    assert.equal(pin.node, 'kw-2')
    assert.equal(pin.account, 'acct-kw-2', 'pins key on the opaque account, not the masked email')

    // kw-1's account now has far more quota: the follow-up / resume / repair of the stream still goes to kw-2.
    writeNodes(state, [{ ...READY[0], geminiRemainingPct: 99 }, READY[1], READY[2]])
    const follow = dispatch([...research('pin-s', brief), '--dry-run', '--json'], repo, env)
    assert.equal(follow.code, 0, follow.stderr)
    const [f] = planOf(follow.stdout)
    assert.equal(f.placement.agy.code, reg.AGY_PINNED_REMOTE)
    assert.deepEqual(
      f.placement.agy.candidates.map((c: { node: string }) => c.node),
      ['kw-2'],
    )
    const again = await reg.prepareAgyBatch([f], {
      store,
      headroom,
      say,
      poolNodes: undefined,
      registry,
    })
    assert.deepEqual(again, [{ name: 'kw-2' }])
    assert.equal(
      store.pin('pin-s')?.pinnedAt,
      pin.pinnedAt,
      'the pin is never rewritten by a follow-up',
    )

    // The pinned node goes offline: fail closed, never silently moved to kw-1.
    writeNodes(state, [
      { ...READY[0], geminiRemainingPct: 99 },
      { ...READY[1], online: false },
      READY[2],
    ])
    const down = dispatch([...research('pin-s', brief), '--dry-run', '--json'], repo, env)
    assert.equal(down.code, 2)
    assert.match(
      down.stderr,
      /AGY_PINNED_NODE_UNAVAILABLE: pin-s: agy session pinned to node=kw-2 account=acct-kw-2 .*\(offline\)/,
    )
    const place = (pool: string) => () =>
      reg.placeAgyJob({
        key: 'pin-s',
        pool,
        localPin: null,
        store,
        moveSession: false,
        ErrorClass: Error,
      })
    assert.throws(
      place('local'),
      /AGY_PINNED_NODE_UNAVAILABLE: .*--pool local excludes the pinned remote node/,
    )
    assert.throws(place('auto'), /AGY_PINNED_NODE_UNAVAILABLE: .*\(offline\)/)

    const moved = dispatch(
      [...research('pin-s', brief), reg.AGY_MOVE_SESSION_FLAG, '--dry-run', '--json'],
      repo,
      env,
    )
    assert.equal(moved.code, 0, moved.stderr)
    const [m] = planOf(moved.stdout)
    assert.deepEqual(
      [m.placement.agy.candidates[0].node, m.placement.agy.movedFrom],
      ['kw-1', 'kw-2'],
    )
    await reg.prepareAgyBatch([m], { store, headroom, say, poolNodes: undefined, registry })
    assert.equal(store.pin('pin-s')?.node, 'kw-1', 'an explicit move rewrites the pin')
  })

  it('a remote agy job runs as its own node-restricted batch; an excluded pinned node leaves no eligible node', async () => {
    const remote = {
      stream: 'r',
      backend: 'agy',
      placement: { pool: 'remote', agy: { kind: 'remote' } },
    }
    const parts = agy.splitLocalCliPlan({ pool: 'auto', jobs: [{ stream: 'o' }, remote] })
    assert.deepEqual(
      parts.map(p => [p.pool, p.jobs.map(j => j.stream)]),
      [
        ['auto', ['o']],
        ['remote', ['r']],
      ],
    )
    assert.deepEqual(agy.splitLocalCliPlan(parts[1]), [parts[1]], 'idempotent')
    const { env, state } = pool()
    writeNodes(state, READY)
    const store = reg.openAgyNodeStore({ env })
    const p = reg.placeAgyJob({
      key: 'x',
      pool: 'auto',
      localPin: null,
      store,
      moveSession: false,
      ErrorClass: Error,
    })
    const o = { store, headroom: async () => new Map(), say: () => undefined, registry: () => [] }
    assert.deepEqual(
      await reg.prepareAgyBatch([{ stream: 'x', placement: { agy: p } }], {
        ...o,
        poolNodes: [{ name: 'kw-1' }],
      }),
      [],
    )
  })
})

describe('local fallback + Codex + guardrail parity', () => {
  it('no remote node installed + signed in: AGY_REMOTE_FALLBACK_LOCAL, the stub agy runs locally and the session pins local', () => {
    const { env, state, root } = pool()
    writeNodes(state, [
      { node: 'kw-1', agyVersion: null, signedIn: false },
      { node: 'kw-2', signedIn: false },
    ])
    const repo = join(root, 'repo')
    makeFixtureRepo('empty-main', { repo })
    writeFileSync(join(repo, 'README.md'), 'x\n')
    symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
    recordFixtureHead(repo)
    const brief = join(root, 'brief.md')
    writeFileSync(brief, 'Summarize the pool node uptime table.\n')
    const stub = join(root, 'bin', 'agy')
    exe(
      stub,
      `#!/bin/sh\necho "$*" >> ${JSON.stringify(join(root, 'local-agy.log'))}\necho '{"result":"GEMINI OK","is_error":false}'\n`,
    )
    const out = join(root, 'r.md')
    const args = [
      ...research('fb-1', brief).slice(0, -3),
      '--out',
      out,
      '--allow-gemini-research',
      '--pool',
      'remote',
    ]
    const r = dispatch(args, repo, {
      ...env,
      PATH: process.env.PATH ?? '',
      KOVO_DISPATCH_AGY_BIN: stub,
      KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
      KOVO_WORKER_REGISTRY: '0',
      KOVO_WORKER_MEM_CAP: '0',
    })
    assert.equal(r.code, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(
      r.stderr,
      /AGY_REMOTE_FALLBACK_LOCAL job=fb-1 model=neon requested_pool=remote node=local reason=.*kw-1=agy-not-installed,kw-2=agy-not-signed-in/,
    )
    assert.equal(readFileSync(out, 'utf8').trim(), 'GEMINI OK')
    assert.equal(existsSync(join(root, 'nodes', 'ssh.log')), false, 'no remote node contacted')
    const localPin = reg.openAgyNodeStore({ env }).pin('fb-1')
    assert.deepEqual([localPin?.node, localPin?.account], [reg.LOCAL_NODE, 'acct-local'])
  })

  it('Codex (astra / gpt-6.3-astra) stays strictly local even with signed-in remote agy nodes', () => {
    const { env, state, root } = pool()
    writeNodes(state, READY)
    const { repo, brief } = stubRepo(root)
    const r = dispatch(
      [...research('cx-1', brief, 'astra'), '--pool', 'remote', '--dry-run', '--json'],
      repo,
      env,
    )
    assert.equal(r.code, 0, r.stderr)
    const [j] = planOf(r.stdout)
    assert.equal(j.expectedModel, 'gpt-6.3-astra')
    assert.equal(j.serviceTier, null, 'astra defaults to the standard (non-fast) tier')
    assert.equal(j.placement.pool, 'local')
    assert.equal(j.remote, null)
    assert.equal(j.placement.agy, undefined)
    assert.match(String(j.placement.pinnedLocal), /local/i)
  })

  it('geminiDispatchRefusal refuses an unproven Gemini implement identically with and without remote agy nodes', () => {
    const { env, state, root } = pool()
    const { repo, brief } = stubRepo(root)
    const args = [
      '--stream',
      'gi-1',
      '--prompt-file',
      brief,
      '--model',
      'neon',
      '--mode',
      'implement',
      '--dry-run',
    ]
    const errLine = (s: string) =>
      s.split('\n').find(l => l.includes(agy.GEMINI_LADDER_SKIP_REFUSED))
    const bare = dispatch(args, repo, env)
    writeNodes(state, READY)
    const withNodes = dispatch(args, repo, env)
    assert.equal(bare.code, 2)
    assert.equal(withNodes.code, 2)
    assert.ok(errLine(withNodes.stderr), withNodes.stderr)
    assert.equal(errLine(withNodes.stderr), errLine(bare.stderr))
    assert.equal(
      existsSync(join(state, reg.AGY_PINS_DIR)) &&
        readdirSync(join(state, reg.AGY_PINS_DIR)).length,
      false,
    )
  })
})
