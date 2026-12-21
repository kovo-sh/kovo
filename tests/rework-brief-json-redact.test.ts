/**
 * QA bug hunt baa9a8ece item 1: the merge queue's rework brief JSON twin (`<state>/rework-briefs/<slug>.json`, the
 * path printed and handed to workers) was written unredacted beside the redacted `.md`. Real process:
 * `merge-queue-daemon.mjs --once` on a temp repo with a fake merge command whose gate log quotes a devbox home-path
 * frame and a secret-shaped token; both brief files come out masked and mode 0o600. The static half is
 * scripts/static-invariants/generated-brief-writer.mts (atomic JSON writers on brief / rework targets). The
 * `trainLog` the brief points at (merge-queue-train-log.mts) is redacted and mode 0o600 too (bug hunt d73a24064).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const REAL_GIT = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
const BRANCH = 'agents/redact-x'
const TOKEN = `ghp_${'A1b2C3d4E5'.repeat(3)}`
const HOME_FRAME = '/home/devbox/guardian/tests/app-a-widget.test.ts:41:7'

test('rework brief JSON quoting a home-path frame and a token is redacted like its .md twin', t => {
  const dir = mkdtempSync(join(tmpdir(), 'mq-rework-redact-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  const bin = join(dir, 'bin')
  for (const d of [repo, state, bin]) mkdirSync(d)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  const git = (...args: string[]) => {
    const r = spawnSync(REAL_GIT, args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'base')
  git('branch', BRANCH)
  git('checkout', '-q', BRANCH)
  git('commit', '-q', '--allow-empty', '-m', 'work')
  git('checkout', '-q', 'main')

  const mergeCmd = join(bin, 'fake-merge.sh')
  writeFileSync(
    mergeCmd,
    [
      '#!/bin/sh',
      `echo "== merge-train: gate #1 main + [${BRANCH}]"`,
      'echo "FAILED: fast behavioral suites"',
      `echo "Error: expected 200 at Object.<anonymous> (${HOME_FRAME})"`,
      `echo "AssertionError: env dump GITHUB_TOKEN=${TOKEN}"`,
      'echo "not ok 1 - app-a widget"',
      `echo "TRAIN_GATE FAIL [${BRANCH}]"`,
      `echo "TRAIN_MERGED= TRAIN_FAILED=${BRANCH} TRAIN_CONFLICT= TRAIN_SKIP_KERNEL="`,
      'exit 1',
      '',
    ].join('\n'),
  )
  chmodSync(mergeCmd, 0o755)

  const r = spawnSync(
    process.execPath,
    [
      DAEMON,
      '--once',
      '--branches',
      BRANCH,
      '--no-push',
      '--json',
      '--repo',
      repo,
      '--merge-cmd',
      mergeCmd,
    ],
    { cwd: repo, env, encoding: 'utf8', timeout: 30_000 },
  )
  const briefs = join(state, 'rework-briefs')
  assert.ok(
    statSync(briefs, { throwIfNoEntry: false })?.isDirectory(),
    `no briefs dir: ${r.stderr}`,
  )
  assert.deepEqual(
    readdirSync(briefs).sort(),
    ['agents-redact-x.json', 'agents-redact-x.md'],
    'no temp file left',
  )

  const jsonFile = join(briefs, 'agents-redact-x.json')
  const raw = readFileSync(jsonFile, 'utf8')
  const brief = JSON.parse(raw) as { branch: string; errorLines: string[]; trainLog: string }
  assert.equal(brief.branch, BRANCH)
  assert.ok(brief.errorLines.length > 0, 'fixture reached errorLines')
  assert.ok(!raw.includes(TOKEN), 'the secret-shaped token is masked in the JSON')
  assert.ok(raw.includes('[redacted]'))
  assert.ok(!raw.includes('/home/devbox/'), 'the devbox home prefix is rewritten in the JSON')
  assert.ok(raw.includes('~/guardian/tests/app-a-widget.test.ts:41:7'), 'the frame stays readable')
  assert.equal(statSync(jsonFile).mode & 0o777, 0o600)

  const md = readFileSync(join(briefs, 'agents-redact-x.md'), 'utf8')
  assert.ok(!md.includes(TOKEN) && !md.includes('/home/devbox/'), 'the .md twin stays redacted')

  // The raw train log the brief hands to workers as `trainLog` (saveTrainLog, d73a24064 item 4) is redacted too.
  // The pointer itself is redacted to the portable `~/` form; expand it like a worker's shell would.
  const trainLogPath = brief.trainLog.replace(/^~\//, `${homedir()}/`)
  const trainLog = readFileSync(trainLogPath, 'utf8')
  assert.ok(trainLog.includes('TRAIN_GATE FAIL'), 'the train log holds the gate output')
  assert.ok(!trainLog.includes(TOKEN), 'the secret-shaped token is masked in the train log')
  assert.ok(
    !trainLog.includes('/home/devbox/'),
    'the devbox home prefix is rewritten in the train log',
  )
  assert.ok(trainLog.includes('~/guardian/tests/app-a-widget.test.ts:41:7'))
  assert.equal(statSync(trainLogPath).mode & 0o777, 0o600)
})
