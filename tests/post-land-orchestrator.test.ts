/**
 * `scripts/post-land-orchestrator.mts` (Coordinator Autopilot A): pure trigger / barrier / idempotency units, the
 * in-process dispatcher over injected effects, and real-process E2Es — a hermetic git repo with first-parent
 * `Merge agents/<s>` commits, a 127.0.0.1 Pino stub, the real coord-backlog store and the real
 * `pool-scheduler.mjs pick` / `remote-exec` over loopback ssh / scp shims (the node's checkout is a local clone).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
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
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateTriggers,
  isAlreadyDispatched,
  parseTriggersFile,
  renderRelayTemplate,
  runTriggers,
  TRIGGERS_SCHEMA,
  type DispatchLedger,
  type LandingLookup,
  type OrchestratorDeps,
  type PostLandTrigger,
} from '../scripts/post-land-orchestrator.mts'
import type { VerifyResult } from '../scripts/lib/post-land-pool-verifier.mts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { probeFixture, IDLE_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const SCRIPT = join(REPO, 'scripts', 'post-land-orchestrator.mts')
const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)
const SHA_C = 'c'.repeat(40)

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

/** A freshness anchor older than every fixture commit (the reused-name cases pin a newer one). */
const PAST = '2000-01-01T00:00:00.000Z'
const anchored = (triggers: unknown[]) =>
  triggers.map(t => ({ registeredAt: PAST, ...(t as Record<string, unknown>) }))

function decode(triggers: unknown[]): PostLandTrigger[] {
  const p = parseTriggersFile({ schema: TRIGGERS_SCHEMA, triggers: anchored(triggers) })
  assert.equal(p.kind, 'ok', p.kind === 'invalid' ? p.detail : '')
  return p.kind === 'ok' ? [...p.value] : []
}

/** Stub git boundary: stream -> its landing (`at`, `depth` from the landing sha); `seen` records each anchor asked. */
function stubLookup(
  landed: Record<string, { at: string; depth: number }>,
  seen: string[] = [],
): LandingLookup {
  return (stream, since) => {
    seen.push(`${stream}@${since}`)
    const l = landed[stream]
    return l ? { landed: true, ...l } : { landed: false }
  }
}

describe('pure evaluator', () => {
  test('single_stream fires at its landing, judged from registeredAt; the firing sha is stable', () => {
    const [t] = decode([{ id: 't1', kind: 'single_stream', stream: 'agents/alpha' }])
    assert.equal(t!.onFailRoom, 'coordinator')
    const seen: string[] = []
    const lookup = stubLookup({ alpha: { at: SHA_A, depth: 1 } }, seen)
    assert.deepEqual(
      evaluateTriggers([t!], lookup, {}).map(e => [e.kind, 'sha' in e ? e.sha : null]),
      [['fire', SHA_A]],
    )
    assert.deepEqual(seen, [`alpha@${PAST}`], 'the trigger anchor bounds the landing')
    const ledger: DispatchLedger = {
      t1: { sha: SHA_A, status: 'passed', dispatchedAt: '2026-12-15T00:00:00.000Z', room: 'qa' },
    }
    const [e] = evaluateTriggers([t!], stubLookup({ alpha: { at: SHA_A, depth: 5 } }), ledger)
    assert.equal(e!.kind, 'already_dispatched')
    assert.equal(isAlreadyDispatched(ledger, 't1', SHA_A), true)
    assert.equal(isAlreadyDispatched(ledger, 't1', SHA_C), false)
    assert.equal(isAlreadyDispatched(ledger, 't2', SHA_A), false)
  })

  test('wave_barrier waits for every stream, then fires at the barrier-completing landing', () => {
    const [t] = decode([{ id: 'w', kind: 'wave_barrier', streams: ['alpha', 'beta', 'gamma'] }])
    const partial = evaluateTriggers([t!], stubLookup({ alpha: { at: SHA_A, depth: 3 } }), {})
    assert.deepEqual(partial[0]!.kind === 'waiting' && partial[0]!.missingStreams, [
      'beta',
      'gamma',
    ])
    const all = stubLookup({
      unrelated: { at: 'd'.repeat(40), depth: 0 },
      gamma: { at: SHA_C, depth: 1 },
      beta: { at: SHA_B, depth: 2 },
      alpha: { at: SHA_A, depth: 3 },
    })
    const [e] = evaluateTriggers([t!], all, {})
    assert.equal(e!.kind, 'fire')
    assert.equal(e!.kind === 'fire' && e!.sha, SHA_C)
  })

  test('relay templates substitute $SHA, $SHORT_SHA and $TRIGGER_ID', () => {
    const out = renderRelayTemplate('[$TRIGGER_ID] landed $SHORT_SHA (full $SHA)', {
      sha: SHA_A,
      triggerId: 'wave-1',
    })
    assert.equal(out, `[wave-1] landed ${'a'.repeat(12)} (full ${SHA_A})`)
  })

  test('the triggers file decodes whole or not at all', () => {
    const bad = (triggers: unknown[]) =>
      parseTriggersFile({ schema: TRIGGERS_SCHEMA, triggers: anchored(triggers) }).kind
    const raw = (triggers: unknown[]) =>
      parseTriggersFile({ schema: TRIGGERS_SCHEMA, triggers }).kind
    assert.equal(raw([{ id: 'x', kind: 'single_stream', stream: 's' }]), 'invalid', 'no anchor')
    assert.equal(
      raw([{ id: 'x', registeredAt: 'soon', kind: 'single_stream', stream: 's' }]),
      'invalid',
    )
    assert.equal(
      parseTriggersFile({ schema: 'kovo.post-land-triggers/v1', triggers: [] }).kind,
      'invalid',
      'v1 files (no registeredAt) are refused',
    )
    assert.equal(bad([{ id: 'x', kind: 'single_stream', stream: 's', extra: 1 }]), 'invalid')
    assert.equal(bad([{ id: 'x', kind: 'wave_barrier', streams: [] }]), 'invalid')
    assert.equal(bad([{ id: 'x', kind: 'single_stream', streams: ['s'] }]), 'invalid')
    assert.equal(
      bad([
        { id: 'x', kind: 'single_stream', stream: 's' },
        { id: 'x', kind: 'single_stream', stream: 't' },
      ]),
      'invalid',
    )
    assert.equal(
      bad([{ id: 'x', kind: 'single_stream', stream: 's', onPassRelay: { room: 'r' } }]),
      'invalid',
    )
    assert.equal(parseTriggersFile({ schema: 'v0', triggers: [] }).kind, 'invalid')
  })
})

describe('runTriggers over injected effects', () => {
  function fakeDeps(verify: VerifyResult) {
    const posts: { room: string; text: string }[] = []
    const verifies: string[] = []
    const backlog: string[][] = []
    const writes: DispatchLedger[] = []
    const deps: OrchestratorDeps = {
      verify: async (cmd, _id, sha) => {
        verifies.push(`${cmd}@${sha}`)
        return verify
      },
      markBacklogDone: ids => {
        backlog.push([...ids])
        return { kind: 'ok', marked: ids }
      },
      postRoom: async (room, text) => {
        posts.push({ room, text })
        return { kind: 'ok' }
      },
      writeLedger: l => writes.push({ ...l }),
      now: () => new Date('2026-12-15T00:00:00.000Z'),
      terminated: () => false,
    }
    return { deps, posts, verifies, backlog, writes }
  }
  const trigger = decode([
    {
      id: 'single',
      kind: 'single_stream',
      stream: 'alpha',
      backlogIds: ['row-1'],
      remoteVerifyCmd: 'npm test',
      onPassRelay: { room: 'qa', message: 'alpha landed at $SHORT_SHA' },
    },
  ])
  const landings = stubLookup({ alpha: { at: SHA_A, depth: 0 } })

  test('pass: check, backlog done, one relay; a replay is idempotent', async () => {
    const f = fakeDeps({ kind: 'pass', node: 'w1' })
    const out = await runTriggers(trigger, landings, {}, f.deps, false)
    assert.equal(out[0]!.outcome, 'passed')
    assert.deepEqual(f.verifies, [`npm test@${SHA_A}`])
    assert.deepEqual(f.backlog, [['row-1']])
    assert.deepEqual(f.posts, [{ room: 'qa', text: `alpha landed at ${'a'.repeat(12)}` }])
    const ledger = f.writes.at(-1)!
    assert.deepEqual(ledger.single, {
      sha: SHA_A,
      status: 'passed',
      dispatchedAt: '2026-12-15T00:00:00.000Z',
      room: 'qa',
    })
    const replay = fakeDeps({ kind: 'pass', node: 'w1' })
    const again = await runTriggers(trigger, landings, ledger, replay.deps, false)
    assert.equal(again[0]!.outcome, 'already_dispatched')
    assert.deepEqual([replay.posts, replay.verifies, replay.writes], [[], [], []])
  })

  test('fail: no relay, no backlog closure, one coordinator alert recorded failed', async () => {
    const f = fakeDeps({ kind: 'fail', node: 'w1', rc: 3 })
    const out = await runTriggers(trigger, landings, {}, f.deps, false)
    assert.equal(out[0]!.outcome, 'failed')
    assert.deepEqual(f.backlog, [])
    assert.equal(f.posts.length, 1)
    assert.equal(f.posts[0]!.room, 'coordinator')
    assert.match(f.posts[0]!.text, /single FAILED at a{12}: remoteVerifyCmd exited 3 on w1/)
    assert.doesNotMatch(f.posts[0]!.text, /@/)
    assert.equal(f.writes.at(-1)!.single!.status, 'failed')
  })

  test('defer and delivery errors record nothing', async () => {
    const d = fakeDeps({ kind: 'defer', reason: 'pick_wait:pool_saturated' })
    const out = await runTriggers(trigger, landings, {}, d.deps, false)
    assert.deepEqual(out[0], {
      id: 'single',
      outcome: 'deferred',
      sha: SHA_A,
      reason: 'pick_wait:pool_saturated',
    })
    assert.deepEqual([d.posts, d.writes, d.backlog], [[], [], []])
    const e = fakeDeps({ kind: 'pass', node: 'w1' })
    const down: OrchestratorDeps = {
      ...e.deps,
      postRoom: async () => ({ kind: 'error', detail: 'HTTP 503' }),
    }
    const err = await runTriggers(trigger, landings, {}, down, false)
    assert.equal(err[0]!.outcome, 'error')
    assert.deepEqual(e.writes, [])
  })
})

// ── Real process ──────────────────────────────────────────────────────────────────────────────────────────────────

interface Post {
  readonly room: string
  readonly body: Record<string, unknown>
}

async function pinoStub(t: TestContext): Promise<{ url: string; posts: Post[] }> {
  const posts: Post[] = []
  const listener = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      const room = decodeURIComponent((req.url ?? '').split('/')[3] ?? '')
      assert.equal(req.headers['content-type'], 'application/json')
      posts.push({ room, body: JSON.parse(raw) as Record<string, unknown> })
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
    })
  })
  return { url: listener.origin, posts }
}

const SAT_PROBE = '400.00 400.00 4 8388608 100000 1 1 1 0'

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'post-land-orch-'))
  roots.push(dir)
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const gitEnv: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete gitEnv[k]
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: gitEnv,
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  /** Land `agents/<stream>` on main as a first-parent `--no-ff` merge-train commit; returns the merge sha. */
  const land = (stream: string, committedAt: string | null = null): string => {
    git('checkout', '-q', '-B', `agents/${stream}`)
    writeFileSync(join(repo, `${stream}.txt`), `${stream} ${Date.now()}\n`)
    git('add', '-A')
    if (committedAt === null) git('commit', '-q', '-m', `work on ${stream}`)
    else
      execFileSync(
        'git',
        ['-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '-m', 'old'],
        {
          cwd: repo,
          env: { ...gitEnv, GIT_COMMITTER_DATE: committedAt },
        },
      )
    git('checkout', '-q', 'main')
    git('merge', '-q', '--no-ff', `agents/${stream}`, '-m', `Merge agents/${stream} (merge batch)`)
    return git('rev-parse', 'HEAD')
  }
  const remoteHome = join(dir, 'remote-home')
  mkdirSync(join(remoteHome, 'guardian-lab'), { recursive: true })
  git('clone', '-q', repo, join(remoteHome, 'guardian-lab', 'repo'))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const nodeTmp = join(dir, 'tmp') // KOVO_TMPDIR: the bundle staging + the node's remote-exec worktrees
  mkdirSync(nodeTmp)
  const strip =
    'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  writeFileSync(
    join(bin, 'ssh'),
    `#!/usr/bin/env bash
set -euo pipefail
${strip}
shift; SCRIPT="$*"
HOME=${JSON.stringify(remoteHome)} /bin/sh -c "$SCRIPT"
if [[ "$SCRIPT" == *'exec /bin/sh "$f"' ]]; then exit "$FAKE_JOB_SSH_EXIT"; fi
`,
  )
  writeFileSync(
    join(bin, 'scp'),
    `#!/usr/bin/env bash
set -euo pipefail
${strip}
cp "\${1#*:}" "\${2#*:}"
`,
  )
  for (const n of ['ssh', 'scp']) chmodSync(join(bin, n), 0o755)
  const env: NodeJS.ProcessEnv = {
    ...gitEnv,
    KOVO_STATE_DIR: state,
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local', disabled: true }, { name: 'w1' }]),
    KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
    KOVO_TMPDIR: nodeTmp,
    KOVO_VERIFY_QUEUE_PATH: join(dir, 'verify-queue.jsonl'), // never the host's Foundry queue
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ w1: IDLE_PROBE }),
    FAKE_JOB_SSH_EXIT: '0',
  }
  for (const k of ['CI', 'KOVO_POOL_OFF', 'KOVO_LANDING_SHA', 'KOVO_LANDING_EVENT_JSON'])
    delete env[k]
  const writeTriggers = (triggers: unknown[]) =>
    writeFileSync(
      join(state, 'post-land-triggers.json'),
      JSON.stringify({ schema: TRIGGERS_SCHEMA, triggers: anchored(triggers) }),
    )
  const backlogRow = (id: string) =>
    JSON.stringify({
      id,
      source: 'coordinator',
      track: 'infra',
      priority: 'p2',
      urgency: 'pull',
      files: ['scripts/post-land-orchestrator.mts'],
      summary: 'Post-land orchestrator fixture row',
      status: 'open',
      createdAt: '2026-12-15T00:00:00.000Z',
      updatedAt: '2026-12-15T00:00:00.000Z',
    })
  const ledger = () => {
    const p = join(state, 'post-land-dispatched.json')
    return existsSync(p)
      ? (JSON.parse(readFileSync(p, 'utf8')) as { triggers: Record<string, any> })
      : null
  }
  return { dir, repo, state, env, land, writeTriggers, backlogRow, ledger, nodeTmp }
}

interface Ran {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
  readonly report: Record<string, any>
}

function orchestrate(
  t: TestContext,
  env: NodeJS.ProcessEnv,
  args: readonly string[],
  onSpawn: (pid: number) => void = () => {},
): Promise<Ran> {
  return new Promise(done => {
    const { child } = spawnDisposable(t, process.execPath, [SCRIPT, '--json', ...args], { env })
    onSpawn(child.pid!)
    let stdout = ''
    let stderr = ''
    child.stdout!.on('data', d => (stdout += d))
    child.stderr!.on('data', d => (stderr += d))
    child.on('close', code => {
      const last = stdout.trim().split('\n').at(-1) ?? ''
      done({ code, stdout, stderr, report: last.startsWith('{') ? JSON.parse(last) : {} })
    })
  })
}

describe('post-land-orchestrator real process', () => {
  test('no triggers file: clean skip', async t => {
    const sb = sandbox()
    const r = await orchestrate(t, sb.env, ['--repo-dir', sb.repo, '--state-dir', sb.state])
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.report.action, 'skip')
    assert.equal(r.report.reason, 'no_triggers_file')
  })

  test('single_stream: remote check on the pool node, backlog done, one relay; replay is idempotent', async t => {
    const sb = sandbox()
    const pino = await pinoStub(t)
    sb.land('unrelated')
    const sha = sb.land('alpha')
    sb.land('later')
    writeFileSync(join(sb.state, 'coord-backlog.jsonl'), `${sb.backlogRow('pl-row-1')}\n`)
    const ranLog = join(sb.dir, 'ran.log')
    sb.writeTriggers([
      {
        id: 'alpha-landed',
        kind: 'single_stream',
        stream: 'alpha',
        backlogIds: ['pl-row-1'],
        remoteVerifyCmd: `echo "$PWD $(git rev-parse HEAD)" >> ${ranLog} && test -f alpha.txt`,
        onPassRelay: {
          room: 'qa-bug-hunt',
          message: '[$TRIGGER_ID] alpha landed at $SHORT_SHA ($SHA)',
        },
      },
    ])
    const args = ['--repo-dir', sb.repo, '--state-dir', sb.state, '--pino-url', pino.url]
    const r = await orchestrate(t, sb.env, args)
    assert.equal(r.code, 0, r.stderr)
    const [o] = r.report.outcomes
    assert.equal(o.outcome, 'passed', JSON.stringify(o))
    assert.equal(o.sha, sha)
    assert.equal(o.ranOn, 'w1')
    const ran = readFileSync(ranLog, 'utf8').trim().split('\n')
    assert.equal(ran.length, 1)
    const [cwd, at] = ran[0]!.split(' ')
    assert.notEqual(cwd, sb.repo, 'the check ran in this host checkout')
    assert.ok(
      cwd!.startsWith(join(sb.nodeTmp, 'kovo-remote-')),
      `check ran outside a node worktree: ${cwd}`,
    )
    assert.equal(at, sha, 'the node checkout is at the firing sha')
    assert.deepEqual(pino.posts, [
      {
        room: 'qa-bug-hunt',
        body: { text: `[alpha-landed] alpha landed at ${sha.slice(0, 12)} (${sha})`, route: false },
      },
    ])
    const row = JSON.parse(readFileSync(join(sb.state, 'coord-backlog.jsonl'), 'utf8'))
    assert.equal(row.status, 'done')
    assert.equal(row.landedSha, sha)
    assert.equal(sb.ledger()!.triggers['alpha-landed'].status, 'passed')
    assert.equal(existsSync(join(sb.state, 'post-land-orchestrator.lock')), false)
    const leases = JSON.parse(readFileSync(join(sb.dir, 'pool-leases.json'), 'utf8'))
    assert.deepEqual(leases.leases ?? [], [], 'the pick lease was released')

    sb.land('after')
    const again = await orchestrate(t, sb.env, args)
    assert.equal(again.code, 0, again.stderr)
    assert.equal(again.report.outcomes[0].outcome, 'already_dispatched')
    assert.equal(pino.posts.length, 1, 'relay re-sent on replay')
    assert.equal(
      readFileSync(ranLog, 'utf8').trim().split('\n').length,
      1,
      'check re-ran on replay',
    )
  })

  test('failed remoteVerifyCmd: pass relay withheld, one onFailRoom alert, no re-alert', async t => {
    const sb = sandbox()
    const pino = await pinoStub(t)
    const sha = sb.land('alpha')
    sb.writeTriggers([
      {
        id: 'alpha-check',
        kind: 'single_stream',
        stream: 'alpha',
        remoteVerifyCmd: 'exit 3',
        onPassRelay: { room: 'qa-bug-hunt', message: 'never sent' },
      },
    ])
    const args = ['--repo-dir', sb.repo, '--state-dir', sb.state, '--pino-url', pino.url]
    const r = await orchestrate(t, sb.env, args)
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.report.outcomes[0].outcome, 'failed')
    assert.equal(pino.posts.length, 1)
    assert.equal(pino.posts[0]!.room, 'coordinator')
    assert.match(String(pino.posts[0]!.body.text), /alpha-check FAILED .*exited 3 on w1/)
    assert.deepEqual(sb.ledger()!.triggers['alpha-check'].sha, sha)
    assert.equal(sb.ledger()!.triggers['alpha-check'].status, 'failed')
    const again = await orchestrate(t, sb.env, args)
    assert.equal(again.report.outcomes[0].outcome, 'already_dispatched')
    assert.equal(pino.posts.length, 1)
  })

  test('killed / infra-fault remoteVerifyCmd: transport error, nothing recorded, no alert', async t => {
    const sb = sandbox()
    const pino = await pinoStub(t)
    sb.land('alpha')
    const args = ['--repo-dir', sb.repo, '--state-dir', sb.state, '--pino-url', pino.url]
    for (const [rc, fault] of [
      ['137', 'crash'],
      ['75', 'setup'],
    ] as const) {
      sb.writeTriggers([
        {
          id: 'alpha-check',
          kind: 'single_stream',
          stream: 'alpha',
          remoteVerifyCmd: `exit ${rc}`,
        },
      ])
      const r = await orchestrate(t, sb.env, args)
      assert.equal(r.code, 1, r.stderr)
      assert.equal(r.report.outcomes[0].outcome, 'error')
      assert.match(
        String(r.report.outcomes[0].detail),
        new RegExp(`^${fault}: remoteVerifyCmd on w1`),
      )
      assert.equal(sb.ledger(), null)
      assert.deepEqual(pino.posts, [])
    }
  })

  test('pool_saturated: deferred, nothing recorded, nothing posted', async t => {
    const sb = sandbox()
    const pino = await pinoStub(t)
    sb.land('alpha')
    sb.writeTriggers([
      {
        id: 'alpha-check',
        kind: 'single_stream',
        stream: 'alpha',
        remoteVerifyCmd: 'true',
        onPassRelay: { room: 'qa', message: 'x' },
      },
    ])
    const env = { ...sb.env, KOVO_POOL_PROBE_FIXTURE: probeFixture({ w1: SAT_PROBE }) }
    const r = await orchestrate(t, env, [
      '--repo-dir',
      sb.repo,
      '--state-dir',
      sb.state,
      '--pino-url',
      pino.url,
    ])
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.report.outcomes[0].outcome, 'deferred')
    assert.equal(r.report.outcomes[0].reason, 'pick_wait:pool_saturated')
    assert.equal(sb.ledger(), null)
    assert.deepEqual(pino.posts, [])
  })

  for (const [name, command, sshExit, detail] of [
    ['command timeout', 'timeout 1s sleep 2', '0', /timed out/],
    ['transport fails after the result frame', 'true', '69', /exited 69 without a verdict/],
  ] as const) {
    test(`${name}: no ledger entry, backlog closure or relay`, async t => {
      const sb = sandbox()
      const pino = await pinoStub(t)
      sb.land('alpha')
      const backlog = join(sb.state, 'coord-backlog.jsonl')
      const row = `${sb.backlogRow('pl-row-1')}\n`
      writeFileSync(backlog, row)
      sb.writeTriggers([
        {
          id: 'alpha-check',
          kind: 'single_stream',
          stream: 'alpha',
          backlogIds: ['pl-row-1'],
          remoteVerifyCmd: command,
          onPassRelay: { room: 'qa', message: 'never sent' },
        },
      ])
      const env = { ...sb.env, FAKE_JOB_SSH_EXIT: sshExit }
      const args = ['--repo-dir', sb.repo, '--state-dir', sb.state, '--pino-url', pino.url]
      const r = await orchestrate(t, env, args)
      assert.equal(r.code, 1, r.stderr)
      assert.equal(r.report.outcomes[0].outcome, 'error')
      assert.match(r.report.outcomes[0].detail, detail)
      assert.equal(sb.ledger(), null)
      assert.equal(readFileSync(backlog, 'utf8'), row)
      assert.deepEqual(pino.posts, [])
    })
  }

  test('wave_barrier: waits for every stream, fires once; concurrent runs never double-send', async t => {
    const sb = sandbox()
    const pino = await pinoStub(t)
    sb.land('wave-a')
    sb.writeTriggers([
      {
        id: 'wave-1',
        kind: 'wave_barrier',
        streams: ['wave-a', 'wave-b'],
        onPassRelay: { room: 'foundry', message: 'wave $TRIGGER_ID complete at $SHORT_SHA' },
      },
    ])
    const args = ['--repo-dir', sb.repo, '--state-dir', sb.state, '--pino-url', pino.url]
    const waiting = await orchestrate(t, sb.env, args)
    assert.deepEqual(waiting.report.outcomes[0].missingStreams, ['wave-b'])
    assert.deepEqual(pino.posts, [])
    const dry = await orchestrate(t, sb.env, [...args, '--dry-run'])
    assert.equal(dry.report.outcomes[0].outcome, 'waiting')
    const sha = sb.land('wave-b')
    const runs = await Promise.all([orchestrate(t, sb.env, args), orchestrate(t, sb.env, args)])
    const kinds = runs.map(r => r.report.outcomes[0].outcome).sort()
    assert.deepEqual(kinds, ['already_dispatched', 'passed'], runs.map(r => r.stderr).join('\n'))
    assert.deepEqual(pino.posts, [
      {
        room: 'foundry',
        body: { text: `wave wave-1 complete at ${sha.slice(0, 12)}`, route: false },
      },
    ])
    sb.land('wave-a') // re-landing a wave stream moves the barrier sha: exactly one new dispatch
    const refire = await orchestrate(t, sb.env, args)
    assert.equal(refire.report.outcomes[0].outcome, 'passed')
    assert.equal(pino.posts.length, 2)
  })

  test('QA 05f8bdf44: an old landing of a reused stream name never fires; the new landing does', async t => {
    const sb = sandbox()
    const pino = await pinoStub(t)
    sb.land('reuse', '2001-01-01T00:00:00Z') // the name's past use, landed before the trigger was registered
    sb.writeTriggers([
      {
        id: 'reuse-landed',
        registeredAt: '2010-01-01T00:00:00.000Z',
        kind: 'single_stream',
        stream: 'reuse',
        onPassRelay: { room: 'qa', message: 'reuse at $SHA' },
      },
    ])
    const args = ['--repo-dir', sb.repo, '--state-dir', sb.state, '--pino-url', pino.url]
    const old = await orchestrate(t, sb.env, args)
    assert.equal(old.code, 0, old.stderr)
    assert.deepEqual(old.report.outcomes[0].missingStreams, ['reuse'])
    assert.deepEqual(pino.posts, [])
    const sha = sb.land('reuse') // re-cut and landed now: this trigger's landing
    const fresh = await orchestrate(t, sb.env, args)
    assert.equal(fresh.report.outcomes[0].outcome, 'passed', fresh.stderr)
    assert.equal(fresh.report.outcomes[0].sha, sha)
    assert.deepEqual(pino.posts, [{ room: 'qa', body: { text: `reuse at ${sha}`, route: false } }])
  })

  test('SIGTERM during the remote check: exit 143, lock released, nothing recorded', async t => {
    const sb = sandbox()
    const pino = await pinoStub(t)
    sb.land('alpha')
    const started = join(sb.dir, 'started')
    sb.writeTriggers([
      {
        id: 'slow',
        kind: 'single_stream',
        stream: 'alpha',
        remoteVerifyCmd: `touch ${started}; sleep 30`,
        onPassRelay: { room: 'qa', message: 'x' },
      },
    ])
    let pid = 0
    const run = orchestrate(
      t,
      sb.env,
      ['--repo-dir', sb.repo, '--state-dir', sb.state, '--pino-url', pino.url],
      p => (pid = p),
    )
    const deadline = Date.now() + 20_000
    while (!existsSync(started) && Date.now() < deadline) await new Promise(r => setTimeout(r, 25))
    assert.ok(existsSync(started), 'remote check never started')
    process.kill(pid, 'SIGTERM')
    const r = await run
    assert.equal(r.code, 143, r.stderr)
    assert.equal(sb.ledger(), null)
    assert.deepEqual(pino.posts, [])
    assert.equal(existsSync(join(sb.state, 'post-land-orchestrator.lock')), false)
  })
})
