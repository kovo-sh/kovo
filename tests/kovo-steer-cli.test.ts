/**
 * WORKER-STEER-3 end to end (real processes): `node scripts/kovo-steer.mts` appends to a live worker's inbox (local fs,
 * and a remote node through a loopback `KOVO_SSH_BIN` shim), `node scripts/lib/worker-inbox-hook.mts` delivers it
 * exactly once, and the inbox + cursor never show up in `git status`.
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  ensureInfoExcludes,
  formatInboxMarker,
  inboxPathFor,
  publishDispatchedStream,
} from '../scripts/lib/worker-inbox.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
/** The runner's V8 compile cache: the children's HOME is the sandbox, so they would otherwise compile cold. */
const { NODE_COMPILE_CACHE } = process.env

/** One case's own sandbox, so the two cases overlap. */
function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-steer-cli-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    ...(NODE_COMPILE_CACHE ? { NODE_COMPILE_CACHE } : {}),
  }
  const run = (file: string, args: string[]) =>
    spawnAsync(t, file, args, { cwd: dir, env, timeout: 10_000 })
  const node = (script: string, args: string[]) =>
    run(process.execPath, [join(ROOT, script), ...args])
  return { dir, env, run, node }
}

/** A dispatched stream whose live worker announced `wt`'s inbox on `nodeName` / `host`. */
function liveWorker(
  { dir, env }: { dir: string; env: Record<string, string> },
  wt: string,
  nodeName: string,
  host: string | null,
): string {
  const logDir = join(dir, 'logs')
  mkdirSync(logDir, { recursive: true })
  publishDispatchedStream({ stream: 's1', backend: 'agy', jobLogDir: logDir, worktreeDir: wt }, env)
  const facts = {
    stream: 's1',
    backend: 'agy' as const,
    node: nodeName,
    host,
    worktreeDir: wt,
    inboxPath: inboxPathFor(wt),
    sessionId: null,
    pid: 1,
    state: 'running' as const,
    updatedAt: new Date().toISOString(),
  }
  writeFileSync(
    join(logDir, `batch-1-${process.pid}-s1.log`),
    `start\n${formatInboxMarker(facts)}\n`,
  )
  return facts.inboxPath
}

describe('kovo-steer CLI + hook adapter (real processes)', { concurrency: true }, () => {
  it('local: steer -> AgY PreInvocation strict envelope once -> {} ; inbox files stay out of git status', async t => {
    const sb = sandbox(t)
    const { dir, run, node } = sb
    const wt = join(dir, 'wt')
    mkdirSync(wt)
    assert.equal((await run('git', ['init', '-q', wt])).status, 0)
    ensureInfoExcludes(wt)
    const inbox = liveWorker(sb, wt, 'local', null)
    const steer = await node('scripts/kovo-steer.mts', [
      's1',
      'use the shared helper',
      '--from',
      'coord',
      '--json',
    ])
    assert.equal(steer.status, 0, steer.stderr)
    const sent = JSON.parse(steer.stdout)
    assert.deepEqual(sent.delivery, {
      kind: 'inbox',
      transport: 'local',
      node: 'local',
      inboxPath: inbox,
    })
    const hook = await node('scripts/lib/worker-inbox-hook.mts', [
      '--inbox',
      inbox,
      '--format',
      'agy-pre-invocation',
    ])
    assert.equal(hook.status, 0, hook.stderr)
    const msg = `[OPERATOR STEER @ ${sent.record.ts}]: use the shared helper`
    assert.equal(
      hook.stdout,
      `${JSON.stringify({ injectSteps: [{ systemMessage: { systemMessage: msg } }], terminationBehavior: '' })}\n`,
    )
    assert.equal(
      (
        await node('scripts/lib/worker-inbox-hook.mts', [
          '--inbox',
          inbox,
          '--format',
          'agy-pre-invocation',
        ])
      ).stdout,
      '{}\n',
    )
    const st = await run('git', ['-C', wt, 'status', '--porcelain', '--untracked-files=all'])
    assert.equal(st.stdout, '')
  })

  it('remote: one-shot ssh append through the loopback shim; --list reads delivery status over ssh', async t => {
    const sb = sandbox(t)
    const { dir, env, node } = sb
    const wt = join(dir, 'remote-wt')
    mkdirSync(wt)
    const inbox = liveWorker(sb, wt, 'pool-a', 'pool-a.lan')
    const shim = join(dir, 'ssh')
    // Loopback ssh: run the remote command (the last argv word) locally with this stdin.
    writeFileSync(shim, '#!/bin/sh\nfor a in "$@"; do last=$a; done\nexec sh -c "$last"\n')
    chmodSync(shim, 0o755)
    env.KOVO_SSH_BIN = shim
    const steer = await node('scripts/kovo-steer.mts', ['s1', 'stop and hand off', '--terminate'])
    assert.equal(steer.status, 0, steer.stderr)
    assert.match(steer.stdout, /DELIVERED stream=s1 .*mode=terminate node=pool-a via=ssh/)
    assert.equal(JSON.parse(readFileSync(inbox, 'utf8')).mode, 'terminate')
    const listed = await node('scripts/kovo-steer.mts', ['s1', '--list', '--json'])
    assert.equal(listed.status, 0, listed.stderr)
    assert.deepEqual(
      JSON.parse(listed.stdout).steers.map((r: { delivery: string }) => r.delivery),
      ['pending'],
    )
  })
})
