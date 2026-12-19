/**
 * pmr-999046d39a30: the POOL_NODES_OFFLINE deadline must never fire on a PARTIAL view of a job's eligible nodes.
 *
 * run-batch hands admission only the eligible nodes no earlier blocked job reserved (and admission drops nodes
 * contested on the priority board), so a decision can list only the offline leftovers while another eligible node is
 * up and merely busy. Such a wait is ambiguous: the offline streak stays closed and the job keeps waiting.
 *
 *  - unit: nodesOfflineRefusal never opens a streak while an eligible node is missing from the decision.
 *  - real process: pool [node-off (ssh exit 255), node-busy (containers saturated)]; job `pinned` (nodes: node-busy)
 *    blocks first and reserves node-busy, job `roamer` (any node) then sees only node-off. Past the deadline the batch
 *    is still waiting (no POOL_NODES_OFFLINE); once node-busy clears both jobs run and the batch exits 0.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  POOL_NODES_OFFLINE,
  POOL_NODES_OFFLINE_DEADLINE_ENV,
  nodesOfflineRefusal,
} from '../scripts/lib/pool-offline-deadline.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

test('nodesOfflineRefusal: a decision that never judged an eligible node keeps the streak closed', () => {
  const job: { name: string; kind: string; offlineSince?: number } = {
    name: 'b',
    kind: 'bench-scan',
  }
  const partial = {
    offline: ['w0'],
    rejected: [{ node: 'w0', reason: 'offline' }],
    eligible: ['w0', 'w1'],
  }
  assert.equal(nodesOfflineRefusal(job, partial, 0, 1_000), null)
  assert.equal(nodesOfflineRefusal(job, partial, 60_000, 1_000), null)
  assert.equal(job.offlineSince, undefined, 'a partial view never opens the streak')
  // Twin: every eligible node judged offline -> the deadline fires as before.
  const complete = {
    ...partial,
    rejected: [...partial.rejected, { node: 'w1', reason: 'offline' }],
    offline: ['w0', 'w1'],
  }
  assert.equal(nodesOfflineRefusal(job, complete, 0, 1_000), null)
  assert.equal(nodesOfflineRefusal(job, complete, 1_000, 1_000)?.reason, POOL_NODES_OFFLINE)
})

const GB_KB = 1024 * 1024
/** `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm heavy diskKb containers rssKb standing`. */
const probe = (containers: number) =>
  `1 1 16 ${64 * GB_KB} ${48 * GB_KB} 1 1 0 0 ${500 * GB_KB} ${containers} 0 0`

test('run-batch: a job whose other eligible node is reserved by a blocked job never hits POOL_NODES_OFFLINE', async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rb-partial-')))
  roots.push(dir)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  writeFileSync(
    ssh,
    [
      '#!/bin/sh',
      'case "$*" in *node-off*) exit 255 ;; esac',
      `if [ -f "${dir}/recovered" ]; then echo "${probe(0)}"; else echo "${probe(30)}"; fi`,
      '',
    ].join('\n'),
  )
  chmodSync(ssh, 0o755)
  writeFileSync(
    join(dir, 'pool-leases.json'),
    JSON.stringify({ version: 2, leases: [], lastPlacedAt: {} }),
  )
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  Object.assign(env, {
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify([
      { name: 'node-off', host: 'node-off' },
      { name: 'node-busy', host: 'node-busy' },
    ]),
    KOVO_POOL_OFF: '',
    CI: '',
    [POOL_NODES_OFFLINE_DEADLINE_ENV]: '1000',
  })
  const jobs = join(dir, 'jobs.json')
  writeFileSync(
    jobs,
    JSON.stringify([
      { name: 'pinned', kind: 'bench-scan', cmd: 'false', remoteCmd: 'true', nodes: ['node-busy'] },
      { name: 'roamer', kind: 'bench-scan', cmd: 'false', remoteCmd: 'true' },
    ]),
  )
  const args = [
    RUN_BATCH,
    '--pool',
    'auto',
    '--pool-poll-sec',
    '1',
    '--jobs-file',
    jobs,
    '--log-dir',
    join(dir, 'logs'),
  ]
  const { child } = spawnDisposable(t, process.execPath, args, {
    cwd: dir,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const killer = setTimeout(() => child.kill('SIGKILL'), 40_000)
  let out = ''
  const watchers: Array<{ re: RegExp; resolve: () => void }> = []
  const onData = (c: Buffer) => {
    out += c
    for (const w of [...watchers]) if (w.re.test(out)) w.resolve()
  }
  child.stderr?.on('data', onData)
  child.stdout?.on('data', onData)
  let code: number | null = null
  const done = new Promise<void>(r =>
    child.on('close', c => {
      clearTimeout(killer)
      code = c
      for (const w of watchers) w.resolve()
      r()
    }),
  )
  const waitFor = (re: RegExp) =>
    re.test(out) ? Promise.resolve() : new Promise<void>(r => watchers.push({ re, resolve: r }))
  // Two re-probe rounds (2s at a 1s poll) outlast the 1s deadline the partial view would otherwise have tripped.
  await waitFor(/POOL_REPROBE job=\S+ probes=2 /)
  assert.equal(code, null, `still waiting past the deadline:\n${out}`)
  assert.doesNotMatch(out, new RegExp(POOL_NODES_OFFLINE))
  writeFileSync(join(dir, 'recovered'), '')
  await done
  assert.equal(code, 0, out)
  assert.doesNotMatch(out, new RegExp(POOL_NODES_OFFLINE))
})
