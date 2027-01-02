// A sandbox background job that fails says what failed: `kovo setup --json` shows the reason and the next step, and
// `setup.log` keeps it. Every result a background job can store has a reader, which the type checker proves.
// Hermetic: the real CLI and job records run over fakes and temp dirs.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { installClients } from '../packages/cli/src/runtime/linux-clients.mjs'
import { labData, labOutcome } from '../packages/cli/src/setup-job-report.mjs'
import { startRevival } from '../packages/cli/src/setup-revival.mjs'
import { setupLogFile } from '../packages/cli/src/setup-log.mjs'
import { runtimeOutcome } from '../packages/cli/src/setup-recovery.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const SETUP = 'kovo setup --json'
const setupLog = h => readFileSync(setupLogFile(h.home), 'utf8')

/** What `fetch` rejects with when a host is blocked: the reason is only in `cause`, the host is nowhere. */
const blockedFetch = async () => {
  throw new TypeError('fetch failed', {
    cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }),
  })
}

/** The real client install of the Linux sandbox on a computer with nothing installed, over `fetch`. */
const installOver = (homedir, fetch) =>
  installClients({
    homedir,
    env: {},
    fetch,
    log: () => {},
    exec: async (cmd, args) => ({
      code: cmd === 'uname' ? 0 : 1,
      stdout: cmd === 'uname' ? 'x86_64\n' : '',
      stderr: '',
      args,
    }),
    fs: {
      access: async () => {
        throw Object.assign(new Error('missing'), { code: 'ENOENT' })
      },
      mkdir: async () => {},
      writeFile: async () => assert.fail('nothing was downloaded'),
    },
  })

function withInstall(h, install) {
  const usual = h.setup.runtime
  h.setup.runtime = () => ({ ...usual(), install })
}

test('a sandbox job that throws shows its reason and the next step, and setup.log keeps the reason', async t => {
  const h = harness(t)
  withInstall(h, async () => {
    throw new Error('unpacking docker.tgz failed: no space left on device')
  })
  const out = await h.cli(['setup', '--json'])
  assert.equal(out.envelope.status, 'env_missing', out.stdout)
  assert.match(out.data.message, /unpacking docker\.tgz failed: no space left on device/)
  assert.deepEqual(
    out.envelope.remediation.map(r => r.command),
    [SETUP],
  )
  assert.match(
    setupLog(h),
    /job=runtime result=error reason="unpacking docker\.tgz failed: no space left on device"/,
  )
  assert.match(setupLog(h), /step=runtime outcome=failed/)
})

test('the setup call after a failed sandbox job runs the job again and goes on', async t => {
  const h = harness(t)
  let installs = 0
  withInstall(h, async () => {
    if (++installs === 1) throw new Error('first try failed')
    return h.readyRuntime
  })
  await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  const again = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(again.data.complete, true, again.stdout)
  assert.equal(installs, 2)
})

test('a failed sandbox download names the host and what to check, on screen and in setup.log', async t => {
  const h = harness(t)
  withInstall(h, () => installOver(h.home, blockedFetch))
  const out = await h.cli(['setup', '--json'])
  for (const text of [out.data.message, setupLog(h)]) {
    assert.match(text, /can reach download\.docker\.com/)
    assert.match(text, /internet connection, or a proxy/)
    assert.match(text, /ECONNREFUSED/)
  }
  assert.deepEqual(
    out.envelope.remediation.map(r => r.command),
    [SETUP],
  )
})

test('a download that breaks off half way names the host too', async t => {
  const h = harness(t)
  const cut = async () => ({
    ok: true,
    status: 200,
    arrayBuffer: async () => {
      throw new TypeError('terminated')
    },
  })
  await assert.rejects(installOver(h.home, cut), /terminated.*can reach download\.docker\.com/)
})

test('a blocked sandbox leaves its reason in setup.log', async t => {
  const h = harness(t)
  withInstall(h, async () => ({
    kind: 'blocked',
    reason: 'no user namespaces',
    remediation: [{ title: 'Try again', command: SETUP }],
  }))
  const out = await h.cli(['setup', '--json'])
  assert.match(out.data.message, /no user namespaces/)
  assert.match(setupLog(h), /job=runtime result=blocked reason="no user namespaces"/)
})

test('a start job that finds the sandbox gone says so', async t => {
  const h = harness(t)
  const usual = h.setup.runtime
  h.setup.runtime = () => ({
    ...usual(),
    ensureRunning: async () => ({ kind: 'missing', plan: 'Kovo will start a small VM.' }),
  })
  const out = await h.cli(['setup', '--json'])
  assert.match(
    out.data.message,
    /sandbox is not installed on this computer\. Kovo will start a small VM\./,
  )
  assert.deepEqual(
    out.envelope.remediation.map(r => r.command),
    [SETUP],
  )
})

test('every stored result kind has a reader', () => {
  const [reason, action, resumeCommand] = ['why', 'do this', SETUP]
  const error = {
    kind: 'error',
    reason,
    fixes: [{ text: 'Fix it first', command: 'kovo up --json' }],
  }
  const blocked = { kind: 'blocked', reason, remediation: [] }

  const runtime = {
    ready: { kind: 'ready', engine: 'docker' },
    needs_human: { kind: 'needs_human', reason, action, resumeCommand },
    restart_required: { kind: 'restart_required', resumeCommand },
    missing: { kind: 'missing', plan: 'install it' },
    blocked,
    error,
  }
  const outcomes = Object.fromEntries(
    Object.entries(runtime).map(([kind, result]) => [kind, runtimeOutcome(result).kind]),
  )
  assert.deepEqual(outcomes, {
    ready: 'done',
    needs_human: 'needs_human',
    restart_required: 'restart_required',
    missing: 'failed',
    blocked: 'failed',
    error: 'failed',
  })
  assert.deepEqual(
    runtimeOutcome(error).remediation.map(r => r.command),
    ['kovo up --json', SETUP],
    'its own fix comes first',
  )

  const start = result => startRevival({ kind: 'finished', result })
  const note = 'Kovo uses the name `kovo-2`.'
  assert.deepEqual(start({ kind: 'ready', origin: 'http://127.0.0.1:8000', note }), {
    kind: 'live',
    lab: 'unproven',
    note,
  })
  assert.deepEqual(start({ kind: 'runtime_issue', result: blocked }), {
    kind: 'issue',
    result: blocked,
  })
  assert.deepEqual(start(error), error)

  const lists = {
    services: [],
    blockedHosts: [],
    baseImageRegistries: [],
    credentialChecks: [],
    vendors: [],
  }
  const lab = {
    ready: { kind: 'ready', ...lists },
    needs_human: { kind: 'needs_human', reason, candidates: [] },
    vendor_choice: { kind: 'vendor_choice', reason, questions: [] },
    lab_file_missing: { kind: 'lab_file_missing', path: '.kovo/lab.compose.yml' },
    cancelled: { kind: 'cancelled', reason },
    failed: { kind: 'failed', stage: 'start', fixBy: 'kovo', hint: reason, fixes: [], ...lists },
    error,
  }
  const labKinds = Object.entries(lab).map(([kind, result]) => [
    kind,
    labOutcome(result, labData(result), { platform: 'linux' }).kind,
  ])
  assert.deepEqual(Object.fromEntries(labKinds), {
    ready: 'done',
    needs_human: 'needs_human',
    vendor_choice: 'needs_human',
    lab_file_missing: 'pending',
    cancelled: 'pending',
    failed: 'failed',
    error: 'failed',
  })

  const unknown = { kind: 'brand_new' }
  for (const read of [
    runtimeOutcome,
    start,
    labData,
    r => labOutcome(r, {}, { platform: 'linux' }),
  ])
    assert.throws(() => read(unknown), /brand_new/, 'an unknown kind is named')
})

test('the job writers and readers share one closed result type that the type checker proves', () => {
  const config = join(ROOT, 'packages/cli/tsconfig.json')
  for (const file of JSON.parse(readFileSync(config, 'utf8')).include)
    assert.match(
      readFileSync(join(ROOT, 'packages/cli', file), 'utf8'),
      /^\/\/ @ts-check\n/,
      `${file} is type-checked`,
    )
  const tsc = spawnSync(
    process.execPath,
    [join(ROOT, 'node_modules/typescript/bin/tsc'), '-p', config],
    { encoding: 'utf8' },
  )
  assert.equal(tsc.status, 0, tsc.stdout + tsc.stderr)
})
