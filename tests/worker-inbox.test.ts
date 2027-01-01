/**
 * WORKER-STEER-3 operator inbox (scripts/lib/worker-inbox.mts + worker-inbox-hook.mts + scripts/kovo-steer.mts), pure
 * in-process: real files under a temp dir, stubbed liveness / ssh / codex spawns (no child process).
 */
import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  type SteerRecord,
  appendSteerRecord,
  cursorPathFor,
  ensureInfoExcludes,
  formatInboxMarker,
  inboxDeliveryStatus,
  inboxPathFor,
  newSteerRecord,
  openWorkerInbox,
  parseInboxMarker,
  publishDispatchedStream,
  readDispatchedRecord,
  settleDispatchedStream,
  takeUnread,
} from '../scripts/lib/worker-inbox.mts'
import {
  type HookFormat,
  agyInboxHookArgs,
  claudeInboxHookArgs,
  codexInboxHookArgs,
  formatHookOutput,
  parseHookArgv,
  runInboxHook,
} from '../scripts/lib/worker-inbox-hook.mts'
import {
  type SteerPorts,
  deliverSteer,
  listSteers,
  parseSteerArgs,
  runSteer,
} from '../scripts/kovo-steer.mts'

let dir: string
let env: Record<string, string>
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'worker-inbox-test-'))
  env = { HOME: dir, KOVO_STATE_DIR: join(dir, 'state') }
})
afterEach(() => rmSync(dir, { recursive: true, force: true }))

const rec = (text: string, mode: SteerRecord['mode'] = 'steer'): SteerRecord =>
  newSteerRecord({
    text,
    mode,
    from: 'op',
    now: new Date('2026-12-18T10:00:00.000Z'),
    id: `id-${text}`,
  })

describe('hook fast path + exactly-once cursor', () => {
  it('a missing or fully delivered inbox prints {}', () => {
    const inbox = join(dir, '.kovo-inbox.jsonl')
    assert.equal(runInboxHook(inbox, 'claude-post-tool'), '{}')
    appendSteerRecord(inbox, rec('a'))
    assert.notEqual(runInboxHook(inbox, 'claude-post-tool'), '{}')
    assert.equal(runInboxHook(inbox, 'claude-post-tool'), '{}')
    assert.equal(runInboxHook(inbox, 'claude-stop'), '{}')
  })

  it('advances the byte cursor past complete lines only; a later append delivers once', () => {
    const inbox = join(dir, '.kovo-inbox.jsonl')
    appendSteerRecord(inbox, rec('one'))
    appendFileSync(inbox, '{"partial":') // an append still in flight
    const first = takeUnread(inbox)
    assert.equal(first.kind, 'unread')
    assert.equal(first.kind === 'unread' && first.lines.length, 1)
    const cursor = Number(readFileSync(cursorPathFor(inbox), 'utf8'))
    assert.equal(cursor, Buffer.byteLength(JSON.stringify(rec('one'))) + 1)
    assert.equal(takeUnread(inbox).kind, 'empty')
    appendFileSync(inbox, `"x"}\n`)
    const second = takeUnread(inbox)
    assert.deepEqual(second.kind === 'unread' && second.lines.map(l => l.kind), ['malformed'])
    assert.equal(takeUnread(inbox).kind, 'empty')
  })

  it('a corrupt cursor fails loudly instead of re-delivering', () => {
    const inbox = join(dir, '.kovo-inbox.jsonl')
    appendSteerRecord(inbox, rec('a'))
    writeFileSync(cursorPathFor(inbox), 'nope')
    assert.throws(() => takeUnread(inbox), /corrupt cursor/)
  })
})

describe('formatter envelopes (all 6 modes)', () => {
  const unread = (...rs: SteerRecord[]) => ({
    kind: 'unread' as const,
    lines: rs.map(record => ({ kind: 'record' as const, record })),
  })
  const steerText = '[OPERATOR STEER @ 2026-12-18T10:00:00.000Z]: go left'
  const termText = '[OPERATOR TERMINATE @ 2026-12-18T10:00:00.000Z]: stop now'

  it('empty input is {} for every format', () => {
    for (const f of [
      'claude-post-tool',
      'claude-stop',
      'codex-post-tool',
      'codex-stop',
      'agy-pre-invocation',
      'agy-stop',
    ] as HookFormat[])
      assert.deepEqual(formatHookOutput(f, { kind: 'empty' }), {})
  })

  it('steer: Claude / Codex additionalContext + Stop block; AgY strict camelCase', () => {
    const u = unread(rec('go left'))
    const post = {
      hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: steerText },
    }
    assert.deepEqual(formatHookOutput('claude-post-tool', u), post)
    assert.deepEqual(formatHookOutput('codex-post-tool', u), post)
    assert.deepEqual(formatHookOutput('claude-stop', u), { decision: 'block', reason: steerText })
    assert.deepEqual(formatHookOutput('codex-stop', u), { decision: 'block', reason: steerText })
    assert.equal(
      JSON.stringify(formatHookOutput('agy-pre-invocation', u)),
      JSON.stringify({
        injectSteps: [{ systemMessage: { systemMessage: steerText } }],
        terminationBehavior: '',
      }),
    )
    assert.equal(
      JSON.stringify(formatHookOutput('agy-stop', u)),
      JSON.stringify({ decision: 'continue', reason: steerText }),
    )
  })

  it('urgent keeps the steer label and leads with URGENT', () => {
    const out = formatHookOutput('agy-pre-invocation', unread(rec('fix it', 'urgent')))
    assert.deepEqual(Object.keys(out), ['injectSteps', 'terminationBehavior'])
    const msg = (out.injectSteps as { systemMessage: { systemMessage: string } }[])[0].systemMessage
      .systemMessage
    assert.match(msg, /^\[OPERATOR STEER @ 2026-12-18T10:00:00\.000Z\]: URGENT: .*fix it$/)
  })

  it('terminate: continue:false / errorMessage + terminationBehavior terminate; AgY Stop lets it stop', () => {
    const u = unread(rec('go left'), rec('stop now', 'terminate'))
    const both = `${steerText}\n\n${termText}`
    assert.deepEqual(formatHookOutput('claude-post-tool', u), { continue: false, stopReason: both })
    assert.deepEqual(formatHookOutput('codex-stop', u), { continue: false, stopReason: both })
    assert.equal(
      JSON.stringify(formatHookOutput('agy-pre-invocation', u)),
      JSON.stringify({
        injectSteps: [{ errorMessage: { userMessage: both } }],
        terminationBehavior: 'terminate',
      }),
    )
    assert.deepEqual(formatHookOutput('agy-stop', u), {})
  })

  it('hook argv is strict', () => {
    assert.deepEqual(parseHookArgv(['--inbox', '/x', '--format', 'agy-stop']), {
      inbox: '/x',
      format: 'agy-stop',
    })
    assert.throws(() => parseHookArgv(['--inbox', '/x', '--format', 'bogus']), /--format/)
    assert.throws(() => parseHookArgv(['--format', 'agy-stop']), /--inbox/)
  })
})

describe('per-session hook wiring', () => {
  const wt = '/wt/a b'
  it('Claude: --settings JSON with PostToolUse + Stop commands on the worktree inbox', () => {
    const [flag, json] = claudeInboxHookArgs(wt)
    assert.equal(flag, '--settings')
    const s = JSON.parse(json)
    assert.deepEqual(Object.keys(s.hooks), ['PostToolUse', 'Stop'])
    const cmd = s.hooks.PostToolUse[0].hooks[0].command as string
    assert.ok(
      cmd.includes(`'${inboxPathFor(wt)}'`) && cmd.endsWith("'--format' 'claude-post-tool'"),
    )
    assert.ok((s.hooks.Stop[0].hooks[0].command as string).endsWith("'--format' 'claude-stop'"))
  })

  it('Codex: trust bypass + -c hooks.<Event> TOML inline values', () => {
    const a = codexInboxHookArgs(wt)
    assert.equal(a[0], '--dangerously-bypass-hook-trust')
    assert.match(
      a[2],
      /^hooks\.PostToolUse=\[\{hooks=\[\{type="command",command=".*codex-post-tool'",timeout=10\}\]\}\]$/,
    )
    assert.match(
      a[4],
      /^hooks\.Stop=\[\{hooks=\[\{type="command",command=".*codex-stop'",timeout=10\}\]\}\]$/,
    )
  })

  it('AgY: named hook in <dir>/.agents/hooks.json, --add-dir <dir>', () => {
    const hooksDir = join(dir, 'agy')
    assert.deepEqual(agyInboxHookArgs(wt, hooksDir), ['--add-dir', hooksDir])
    const h = JSON.parse(readFileSync(join(hooksDir, '.agents', 'hooks.json'), 'utf8'))
    assert.deepEqual(Object.keys(h), ['kovo-worker-inbox'])
    assert.deepEqual(Object.keys(h['kovo-worker-inbox']), ['PreInvocation', 'Stop'])
    assert.ok(
      h['kovo-worker-inbox'].PreInvocation[0].command.endsWith("'--format' 'agy-pre-invocation'"),
    )
  })
})

describe('info/exclude', () => {
  it('is idempotent in a linked worktree (git-common-dir via .git file + commondir)', () => {
    const common = join(dir, 'repo', '.git')
    const gitDir = join(common, 'worktrees', 'wt')
    const wt = join(dir, 'wt')
    mkdirSync(gitDir, { recursive: true })
    mkdirSync(wt)
    writeFileSync(join(wt, '.git'), `gitdir: ${gitDir}\n`)
    writeFileSync(join(gitDir, 'commondir'), '../..\n')
    mkdirSync(join(common, 'info'))
    writeFileSync(join(common, 'info', 'exclude'), '/node_modules') // no trailing newline
    assert.deepEqual(ensureInfoExcludes(wt), ['/.kovo-inbox.jsonl*', '/.kovo-session-tests/'])
    assert.deepEqual(ensureInfoExcludes(wt), [])
    assert.equal(
      readFileSync(join(common, 'info', 'exclude'), 'utf8'),
      '/node_modules\n/.kovo-inbox.jsonl*\n/.kovo-session-tests/\n',
    )
  })
})

describe('markers + pointer records', () => {
  const facts = {
    stream: 's1',
    backend: 'codex' as const,
    node: 'local',
    host: null,
    worktreeDir: '/w',
    inboxPath: '/w/.kovo-inbox.jsonl',
    sessionId: null,
    pid: 1,
    state: 'running' as const,
    updatedAt: 't',
  }
  it('the last well-formed marker of the stream wins', () => {
    const log = [
      formatInboxMarker(facts),
      'noise',
      formatInboxMarker({ ...facts, stream: 'other' }),
      formatInboxMarker({ ...facts, state: 'exited', sessionId: 'th-1' }),
      `${formatInboxMarker(facts).slice(0, 40)}`,
    ].join('\n')
    assert.deepEqual(parseInboxMarker(log, 's1'), { ...facts, state: 'exited', sessionId: 'th-1' })
    assert.equal(parseInboxMarker('nothing', 's1'), null)
  })

  it('openWorkerInbox announces running then exited with the session id', () => {
    const wt = join(dir, 'wt')
    mkdirSync(join(wt, '.git', 'info'), { recursive: true })
    const lines: string[] = []
    const ib = openWorkerInbox({
      stream: 's1',
      backend: 'codex',
      node: 'local',
      host: null,
      worktree: wt,
      sessionId: null,
      announce: l => lines.push(l),
    })
    ib.settle('th-9')
    const log = lines.join('\n')
    assert.equal(parseInboxMarker(lines[0], 's1')?.state, 'running')
    assert.deepEqual(
      [parseInboxMarker(log, 's1')?.state, parseInboxMarker(log, 's1')?.sessionId],
      ['exited', 'th-9'],
    )
    assert.equal(ib.inboxPath, join(wt, '.kovo-inbox.jsonl'))
  })

  it('publish -> settle keeps the announced session id; a foreign dispatcher record is untouched', () => {
    publishDispatchedStream(
      { stream: 's1', backend: 'codex', jobLogDir: join(dir, 'logs'), worktreeDir: null },
      env,
    )
    const log = join(dir, 'job.log')
    writeFileSync(log, `${formatInboxMarker({ ...facts, state: 'exited', sessionId: 'th-1' })}\n`)
    settleDispatchedStream({ stream: 's1', jobLog: log, claudeSessionId: null }, env)
    const r = readDispatchedRecord('s1', env)
    assert.ok(
      r.kind === 'ok' &&
        r.record.state === 'exited' &&
        r.record.sessionId === 'th-1' &&
        r.record.jobLog === log,
    )
    assert.throws(() =>
      publishDispatchedStream(
        { stream: '../x', backend: 'claude', jobLogDir: dir, worktreeDir: null },
        env,
      ),
    )
  })

  it('delivery status splits at the cursor byte offset', () => {
    const text = serial(rec('a')) + serial(rec('ü'))
    const cut = Buffer.byteLength(serial(rec('a')))
    assert.deepEqual(
      [...inboxDeliveryStatus(text, cut)],
      [
        ['id-a', 'delivered'],
        ['id-ü', 'pending'],
      ],
    )
  })
})

const serial = (r: SteerRecord) => `${JSON.stringify(r)}\n`

describe('kovo-steer resolution + delivery', () => {
  const calls: { cmd: string; args: readonly string[]; input?: string }[] = []
  const ports = (alive = true, status = 0): SteerPorts => ({
    env,
    isAlive: () => alive,
    spawnSync: ((cmd: string, args: readonly string[], o: { input?: string }) => {
      calls.push({ cmd, args, input: o?.input })
      return { status, stdout: '', stderr: status ? 'boom' : '' }
    }) as unknown as SteerPorts['spawnSync'],
  })
  const live = (over: Record<string, unknown> = {}) => {
    const logDir = join(dir, 'logs')
    mkdirSync(logDir, { recursive: true })
    publishDispatchedStream(
      { stream: 's1', backend: 'claude', jobLogDir: logDir, worktreeDir: null },
      env,
    )
    const inboxPath = join(dir, 'wt', '.kovo-inbox.jsonl')
    const f = {
      stream: 's1',
      backend: 'claude',
      node: 'local',
      host: null,
      worktreeDir: join(dir, 'wt'),
      inboxPath,
      sessionId: null,
      pid: 7,
      state: 'running',
      updatedAt: 't',
      ...over,
    }
    writeFileSync(
      join(logDir, `batch-x-${process.pid}-s1.log`),
      `${formatInboxMarker(f as never)}\n`,
    )
    return inboxPath
  }
  beforeEach(() => {
    calls.length = 0
  })

  it('parses argv strictly', () => {
    assert.deepEqual(parseSteerArgs(['s1', 'hi', '--urgent', '--from', 'coord']), {
      kind: 'send',
      stream: 's1',
      text: 'hi',
      mode: 'urgent',
      from: 'coord',
      json: false,
    })
    assert.deepEqual(parseSteerArgs(['s1', '--list', '--json']), {
      kind: 'list',
      stream: 's1',
      json: true,
    })
    assert.throws(() => parseSteerArgs(['s1', 'hi', '--urgent', '--terminate']))
    assert.throws(() => parseSteerArgs(['../etc', 'hi']))
  })

  it('local live worker: direct append; the hook then delivers it once', () => {
    const inbox = live()
    mkdirSync(join(dir, 'wt'))
    const d = deliverSteer('s1', rec('go'), ports())
    assert.deepEqual(d, { kind: 'inbox', transport: 'local', node: 'local', inboxPath: inbox })
    assert.match(runInboxHook(inbox, 'codex-stop'), /"decision":"block"/)
    assert.deepEqual(
      listSteers('s1', inbox, ports()).map(r => r.delivery),
      ['delivered'],
    )
  })

  it('remote live worker --list: the cursor newline never shifts inbox offsets (last delivered stays delivered)', () => {
    const inbox = live({ node: 'n1', host: 'n1.lan' })
    mkdirSync(join(dir, 'wt'))
    writeFileSync(inbox, serial(rec('a')) + serial(rec('b')))
    writeFileSync(cursorPathFor(inbox), `${Buffer.byteLength(serial(rec('a')))}\n`)
    // The ssh stub answers with the exact bytes `cat <cursor>; printf '\000'; cat <inbox>` writes (the cursor file
    // keeps its own trailing newline).
    const shell: SteerPorts = {
      ...ports(),
      spawnSync: ((_cmd: string, args: readonly string[]) => {
        assert.match(String(args.at(-1)), /; printf '\\000'; cat /)
        const stdout = `${readFileSync(cursorPathFor(inbox), 'utf8')}\0${readFileSync(inbox, 'utf8')}`
        return { status: 0, stdout, stderr: '' }
      }) as unknown as SteerPorts['spawnSync'],
    }
    assert.deepEqual(
      listSteers('s1', inbox, shell).map(r => r.delivery),
      ['delivered', 'pending'],
    )
    writeFileSync(cursorPathFor(inbox), 'x\n')
    assert.throws(() => listSteers('s1', inbox, shell), /corrupt remote cursor/)
  })

  it('remote live worker: one-shot ssh cat >> <quoted inbox> with the record on stdin', () => {
    const inbox = live({ node: 'n1', host: 'n1.lan' })
    const d = deliverSteer('s1', rec('go'), ports())
    assert.equal(d.kind, 'inbox')
    assert.equal(calls.length, 1)
    assert.deepEqual(calls[0].args.slice(-3), ['--', 'n1.lan', `cat >> '${inbox}'`])
    assert.equal(calls[0].input, serial(rec('go')))
  })

  it('exited codex worker on this node: codex queue --thread; claude reports its resume id', () => {
    publishDispatchedStream(
      { stream: 's1', backend: 'codex', jobLogDir: join(dir, 'logs'), worktreeDir: null },
      env,
    )
    const log = join(dir, 'job.log')
    writeFileSync(
      log,
      `${formatInboxMarker({
        stream: 's1',
        backend: 'codex',
        node: 'local',
        host: null,
        worktreeDir: '/w',
        inboxPath: '/w/.kovo-inbox.jsonl',
        sessionId: 'th-1',
        pid: 1,
        state: 'exited',
        updatedAt: 't',
      })}\n`,
    )
    settleDispatchedStream({ stream: 's1', jobLog: log, claudeSessionId: null }, env)
    assert.deepEqual(deliverSteer('s1', rec('go'), ports(false)), {
      kind: 'codex-queue',
      threadId: 'th-1',
    })
    assert.deepEqual(calls[0].args, ['queue', '--thread', 'th-1', '--message', 'go'])
    publishDispatchedStream(
      { stream: 's2', backend: 'claude', jobLogDir: join(dir, 'logs'), worktreeDir: null },
      env,
    )
    settleDispatchedStream({ stream: 's2', jobLog: null, claudeSessionId: 'cl-1' }, env)
    const d = deliverSteer('s2', rec('go'), ports(false))
    assert.ok(d.kind === 'undelivered' && d.resume?.hint === 'claude --resume cl-1')
  })

  it('runSteer: audit first, exit 3 when nothing is live', () => {
    const out: string[] = []
    assert.equal(
      runSteer(['ghost', 'hello'], ports(), s => out.push(s)),
      3,
    )
    assert.match(out.join(''), /NOT_DELIVERED stream=ghost/)
    const audit = readFileSync(join(env.KOVO_STATE_DIR, 'worker-inbox', 'ghost.jsonl'), 'utf8')
    assert.equal(JSON.parse(audit).text, 'hello')
    assert.equal(
      runSteer(['ghost'], ports(), s => out.push(s)),
      2,
    )
  })
})
