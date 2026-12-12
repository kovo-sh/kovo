/**
 * AGY-MULTI-NODE (scripts/lib/agy-node-registry.mts): the real `refresh` CLI over an ssh PATH shim (masked accounts,
 * non-secret probes only), quota-aware placement with a live-headroom tie break, strict session pins (follow-ups stay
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
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import * as reg from '../scripts/lib/agy-node-registry.mts'
import * as caps from '../scripts/lib/pool-capabilities.mts'
import * as agy from '../scripts/lib/dispatch-agy.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const REGISTRY_CLI = join(REPO_ROOT, 'scripts', 'lib', 'agy-node-registry.mts')
const POOL = 'local,kw-1,kw-2,kw-3'
const FAR = '2999-01-01T00:00:00Z'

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
        { window: 'weekly', remainingPct: pct + 20, resetAt: FAR },
      ],
    },
  ],
})

/** A fake pool node home: mise-shim agy (logs argv), optional sign-in, quota snapshot, and an unreadable token file. */
function fakeNode(nodes: string, name: string, o: { email?: string; quota?: number }) {
  const home = join(nodes, name)
  exe(
    join(home, '.local/share/mise/shims/agy'),
    `#!/bin/sh
echo "$*" >> "$HOME/agy-calls.log"
case "$1" in
  --version) echo "agy 1.4.2 (build 7f3c)" ;;
  auth) if [ -f "$HOME/signed-in" ]; then echo "Signed in as $(cat "$HOME/signed-in") (Google)"; exit 0; fi
        echo "Not signed in"; exit 1 ;;
  *) exit 9 ;;
esac
`,
  )
  if (o.email) writeFileSync(join(home, 'signed-in'), o.email)
  if (o.quota !== undefined) {
    mkdirSync(join(home, '.config/kovo'), { recursive: true })
    writeFileSync(join(home, '.config/kovo/usage-quota.json'), JSON.stringify(quotaDoc(o.quota)))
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
  fakeNode(nodes, 'kw-1', { email: 'alice.smith@example.com', quota: 40 })
  fakeNode(nodes, 'kw-2', { email: 'bob@example.org', quota: 80 })
  fakeNode(nodes, 'kw-3', {})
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
        accountLabel: null,
        geminiRemainingPct: null,
        updatedAt: '2026-12-11T00:00:00.000Z',
        ...n,
      })),
    }),
  )
const READY = [
  { node: 'kw-1', accountLabel: 'al***@example.com', geminiRemainingPct: 40 },
  { node: 'kw-2', accountLabel: 'bo***@example.org', geminiRemainingPct: 80 },
  { node: 'kw-3', signedIn: false },
]

/** Repo with a committed scripts/kovo-dispatch.mjs (remote placement needs it in HEAD) + a brief. */
function stubRepo(root: string) {
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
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

describe('agy node registry: refresh probes (real CLI over an ssh shim)', () => {
  it('records version + signed-in + masked account + Gemini quota per node; only non-secret agy probes run', () => {
    const { env, nodes, state } = pool()
    const r = run([REGISTRY_CLI, 'refresh', '--json'], REPO_ROOT, env)
    assert.equal(r.code, 0, r.stderr)
    const byNode = new Map(
      (JSON.parse(r.stdout).nodes as reg.AgyNodeRecord[]).map(n => [n.node, n]),
    )
    assert.deepEqual([...byNode.keys()].sort(), ['kw-1', 'kw-2', 'kw-3', 'local'])
    assert.equal(byNode.get('local')?.agyVersion, null, 'coordinator without agy')
    const kw1 = byNode.get('kw-1')!
    assert.equal(kw1.agyVersion, 'agy 1.4.2 build 7f3c')
    assert.equal(kw1.signedIn, true)
    assert.equal(kw1.accountLabel, 'al***@example.com')
    assert.equal(kw1.geminiRemainingPct, 40, 'tightest Gemini window')
    assert.equal(byNode.get('kw-2')?.accountLabel, 'bo***@example.org')
    assert.equal(byNode.get('kw-3')?.signedIn, false)
    assert.equal(byNode.get('kw-3')?.agyVersion, 'agy 1.4.2 build 7f3c')
    const disk = readFileSync(join(state, reg.AGY_NODES_FILE), 'utf8')
    for (const secret of ['alice.smith', 'bob@', 'SECRET-TOKEN', 'never-stored', 'refresh_token'])
      assert.ok(!disk.includes(secret) && !r.stdout.includes(secret), `${secret} leaked`)
    for (const n of ['kw-1', 'kw-2', 'kw-3']) {
      const calls = readFileSync(join(nodes, n, 'agy-calls.log'), 'utf8')
        .trim()
        .split('\n')
      assert.deepEqual(calls.sort(), ['--version', caps.AGY_AUTH_STATUS_ARGV.join(' ')].sort())
    }
    const script = caps.agyProbeScript('"$HOME"/.config/kovo')
    assert.doesNotMatch(script, /\.gemini|oauth|token|credential|keyring|secret/i)
    const status = run([REGISTRY_CLI, 'status'], REPO_ROOT, env)
    assert.match(
      status.stdout,
      /^kw-2\tonline=1\tagy=agy 1\.4\.2 build 7f3c\tsigned_in=1\taccount=bo\*\*\*@example\.org\tgemini_pct=80/m,
    )
  })

  it('maskAccountLabel masks emails (stable on re-mask) and refuses anything not email-shaped', () => {
    assert.equal(caps.maskAccountLabel('alice.smith@example.com'), 'al***@example.com')
    assert.equal(caps.maskAccountLabel('a@example.com'), 'a***@example.com')
    assert.equal(caps.maskAccountLabel('al***@example.com'), 'al***@example.com')
    assert.equal(caps.maskAccountLabel('ya29.a0AfB_token-looking-blob'), null)
    assert.equal(caps.maskAccountLabel(''), null)
    // A hand-edited raw email in the registry never leaves the store unmasked.
    assert.equal(
      reg.parseNodeRecords({ nodes: [{ node: 'x', accountLabel: 'carol@ex.io' }] })[0].accountLabel,
      'ca***@ex.io',
    )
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
    assert.deepEqual(j.placement.agy.candidates, [
      { node: 'kw-2', accountLabel: 'bo***@example.org' },
    ])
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
    assert.equal(pin.accountLabel, 'bo***@example.org')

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
      /AGY_PINNED_NODE_UNAVAILABLE: pin-s: agy session pinned to node=kw-2 account=bo\*\*\*@example\.org .*\(offline\)/,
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
    mkdirSync(repo)
    git(repo, 'init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'init')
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
    assert.equal(reg.openAgyNodeStore({ env }).pin('fb-1')?.node, reg.LOCAL_NODE)
  })

  it('Codex (astra / gpt-6.2-astra) stays strictly local even with signed-in remote agy nodes', () => {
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
    assert.equal(j.expectedModel, 'gpt-6.2-astra')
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
