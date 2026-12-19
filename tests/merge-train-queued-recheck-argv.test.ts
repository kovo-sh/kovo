/**
 * QA c0fd0d7fd P2: the queued recheck's remote batch never rides one argv string. A batch whose tickets touch
 * thousands of files used to send its whole script (every ticket's `--files` csv) as the remote-exec `--cmd`
 * argument: past MAX_ARG_STRLEN (128 KiB) spawn failed with E2BIG. The script is now a `--cmd-file` (remote-exec
 * ships it on ssh stdin) and each file list is piped into `check-oxfmt-changed --files-from -`.
 * Here: a ~500 KiB batch through `runBatchRemote`; every remote-exec argv string stays < 8 KiB, the real argv
 * spawns, and the `--cmd-file` script, run for real by bash over PATH `git` / `node` shims, hands each ticket's
 * exact file list to the format check. Hermetic: temp dirs, stub scheduler, zero network (<5s).
 */
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { runBatchRemote } from '../scripts/lib/merge-train-queued-recheck.mts'
import type { RunResult } from '../scripts/lib/post-job-remote-offload.mts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-queued-recheck-argv-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const ARGV_STRING_BYTES = 8 * 1024
const MAIN = 'c'.repeat(40)
const json = (body: object, stderr = ''): RunResult => ({
  status: 0,
  stdout: `${JSON.stringify(body)}\n`,
  stderr,
})

/** PATH shims: `git` succeeds; `node` passes check-clones and logs each format check's stdin file list. */
function shims(log: string): string {
  const bin = join(dir, 'bin')
  mkdirSync(bin, { recursive: true })
  const node = [
    '#!/bin/sh',
    'case "$1" in',
    `  scripts/check-oxfmt-changed.mjs) { cat; echo '@@'; } >> ${JSON.stringify(log)} ;;`,
    'esac',
    'exit 0',
    '',
  ].join('\n')
  writeFileSync(join(bin, 'node'), node)
  writeFileSync(join(bin, 'git'), '#!/bin/sh\nexit 0\n')
  for (const f of ['node', 'git']) chmodSync(join(bin, f), 0o755)
  return bin
}

test('a > 128 KiB queued-recheck batch ships as a --cmd-file with stdin file lists, never one argv string', async () => {
  const jobs = [0, 1, 2].map(n => ({
    ticket: { branch: `agents/wide-${n}`, sha: String(n).repeat(40) },
    id: `t${n}`,
    rev: String(n + 4).repeat(40),
    conflicted: [],
    files: Array.from(
      { length: 2500 },
      (_, i) => `src/server/very/deep/module/tree/n${n}/file-${String(i).padStart(5, '0')}-x.ts`,
    ),
  }))
  const log = join(dir, 'fmt-stdin.log')
  const bin = shims(log)
  let execArgs: readonly string[] = []
  const run = await runBatchRemote({
    repo: dir,
    mainSha: MAIN,
    env: {
      ...process.env,
      KOVO_TMPDIR: join(dir, 'kt'),
      KOVO_POOL_LEASES_PATH: join(dir, 'l.json'),
    },
    jobs,
    typecheck: null,
    pool: {
      scheduler: args =>
        args[0] === 'pick'
          ? json({ action: 'place', node: 'n1', host: 'n1', leaseId: null })
          : json({}),
      remoteExec: async args => {
        execArgs = args
        const at = args.indexOf('--cmd-file')
        assert.ok(
          at > 0,
          `remote-exec gets the script as a --cmd-file: ${args.join(' ').slice(0, 400)}`,
        )
        const script = readFileSync(args[at + 1]!, 'utf8')
        assert.ok(
          script.length > 256 * 1024,
          `fixture: the batch script is large (${script.length} B)`,
        )
        // What the pool node does with it: run the script (cwd = a worktree at <base>).
        const r = spawnSync('bash', [args[at + 1]!], {
          cwd: dir,
          encoding: 'utf8',
          env: { ...process.env, PATH: `${bin}:${process.env.PATH}` },
        })
        assert.equal(r.status, 0, r.stderr)
        return json({ ok: true }, r.stdout)
      },
      now: Date.now,
    },
  })
  for (const a of execArgs)
    assert.ok(a.length < ARGV_STRING_BYTES, `an argv string of ${a.length} B (MAX_ARG_STRLEN risk)`)
  const spawned = spawnSync(process.execPath, ['-e', '0', '--', ...execArgs])
  assert.equal(spawned.error, undefined, 'the real argv spawns (no E2BIG)')
  assert.equal(run.kind, 'ran')
  if (run.kind !== 'ran') return
  for (const j of jobs) assert.deepEqual(run.frames.get(`${j.id}:fmt`), { rc: 0, output: '' })
  const lists = readFileSync(log, 'utf8').split('@@\n').filter(Boolean)
  assert.deepEqual(
    lists.map(l => l.split('\n').filter(Boolean)),
    jobs.map(j => j.files),
    'each ticket hands its exact file list to the format check',
  )
})
