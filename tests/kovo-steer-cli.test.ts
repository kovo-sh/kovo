/**
 * WORKER-STEER-3 end to end (real processes): `node scripts/kovo-steer.mts` appends to a live worker's inbox (local fs,
 * and a remote node through a loopback `KOVO_SSH_BIN` shim), `node scripts/lib/worker-inbox-hook.mts` delivers it
 * exactly once, and the inbox + cursor never show up in `git status`.
 */
import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  ensureInfoExcludes,
  formatInboxMarker,
  inboxPathFor,
  publishDispatchedStream,
} from '../scripts/lib/worker-inbox.mts'

const ROOT = join(import.meta.dirname, '..')
let dir: string
let env: Record<string, string>
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'kovo-steer-cli-'))
  env = { PATH: process.env.PATH ?? '', HOME: dir, KOVO_STATE_DIR: join(dir, 'state') }
})
afterEach(() => rmSync(dir, { recursive: true, force: true }))

const node = (script: string, args: string[]) =>
  spawnSync(process.execPath, [join(ROOT, script), ...args], {
    env,
    encoding: 'utf8',
    timeout: 10_000,
  })

/** A dispatched stream whose live worker announced `wt`'s inbox on `nodeName` / `host`. */
function liveWorker(wt: string, nodeName: string, host: string | null): string {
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

describe('kovo-steer CLI + hook adapter (real processes)', () => {
  it('local: steer -> AgY PreInvocation strict envelope once -> {} ; inbox files stay out of git status', () => {
    const wt = join(dir, 'wt')
    mkdirSync(wt)
    assert.equal(spawnSync('git', ['init', '-q', wt]).status, 0)
    ensureInfoExcludes(wt)
    const inbox = liveWorker(wt, 'local', null)
    const steer = node('scripts/kovo-steer.mts', [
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
    const hook = node('scripts/lib/worker-inbox-hook.mts', [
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
      node('scripts/lib/worker-inbox-hook.mts', [
        '--inbox',
        inbox,
        '--format',
        'agy-pre-invocation',
      ]).stdout,
      '{}\n',
    )
    const st = spawnSync('git', ['-C', wt, 'status', '--porcelain', '--untracked-files=all'], {
      encoding: 'utf8',
    })
    assert.equal(st.stdout, '')
  })

  it('remote: one-shot ssh append through the loopback shim; --list reads delivery status over ssh', () => {
    const wt = join(dir, 'remote-wt')
    mkdirSync(wt)
    const inbox = liveWorker(wt, 'pool-a', 'pool-a.lan')
    const shim = join(dir, 'ssh')
    // Loopback ssh: run the remote command (the last argv word) locally with this stdin.
    writeFileSync(shim, '#!/bin/sh\nfor a in "$@"; do last=$a; done\nexec sh -c "$last"\n')
    chmodSync(shim, 0o755)
    env.KOVO_SSH_BIN = shim
    const steer = node('scripts/kovo-steer.mts', ['s1', 'stop and hand off', '--terminate'])
    assert.equal(steer.status, 0, steer.stderr)
    assert.match(steer.stdout, /DELIVERED stream=s1 .*mode=terminate node=pool-a via=ssh/)
    assert.equal(JSON.parse(readFileSync(inbox, 'utf8')).mode, 'terminate')
    const listed = node('scripts/kovo-steer.mts', ['s1', '--list', '--json'])
    assert.equal(listed.status, 0, listed.stderr)
    assert.deepEqual(
      JSON.parse(listed.stdout).steers.map((r: { delivery: string }) => r.delivery),
      ['pending'],
    )
  })
})
