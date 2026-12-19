import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { AGENT_EXIT_CODES } from '../src/shared/agent-contract/exit-codes.ts'
import {
  harness,
  pairing,
  parkedWindows,
  sessionToken,
  signInUrl,
  waitingSignIn,
} from './helpers/cli-setup-harness.ts'

const winModule = '../packages/cli/src/runtime/windows.mjs'
const { wslComposeArgv } = await import(winModule)
const envelopeModule = '../packages/cli/src/agent-envelope.mjs'

test('the dependency-free CLI mirrors the shared status and exit code contract', async () => {
  const cli = await import(envelopeModule)
  assert.deepEqual(cli.AGENT_EXIT_CODES, AGENT_EXIT_CODES)
})

test('Linux setup walks the ordered steps, boots the chosen repo and opens the dashboard once', async t => {
  const { calls, cli, localUrl } = harness(t)
  const result = await cli(['setup', '--json', '--app-current'])
  assert.equal(result.code, 0, result.stderr)
  // The start job (a background process in production) re-checks the engine before starting Kovo.
  assert.deepEqual(calls, [
    'preflight',
    'runtime',
    'ensure_running',
    'start',
    'model_key',
    'app',
    'lab_boot',
    'open',
  ])
  assert.equal(result.data.dashboardUrl, localUrl)
  assert.equal(
    result.data.steps.find((step: { step: string }) => step.step === 'lab_boot').details.projectId,
    'project-1',
  )
  assert.equal((await cli(['setup', '--json', '--resume'])).code, 0)
  // A booted lab is probed through the engine, so the re-run proves the engine first; the unchanged, healthy stack
  // runs no start job, and no step is redone.
  assert.deepEqual(calls.slice(8), ['ensure_running'])
})

for (const choice of ['now', 'later'] as const) {
  test(`Windows stages the key and app before restart and resumes with the ${choice} delivery choice`, async t => {
    const { calls, win, cli, home, repo, setup, model, readyRuntime, stateFile } = harness(
      t,
      'win32',
    )
    const key = 'mock-provider-key-only-in-memory'
    let rebooted = false
    let engineAvailable = false
    setup.bootId = async () => (rebooted ? 'after' : 'before')
    setup.runtime = () => ({
      install: async () => {
        calls.push('runtime')
        return rebooted
          ? readyRuntime
          : { kind: 'restart_required', resumeCommand: 'kovo setup --resume' }
      },
      detect: async () =>
        engineAvailable ? readyRuntime : { kind: 'missing', plan: 'waiting for reboot' },
      ensureRunning: async () => readyRuntime,
    })
    Object.assign(setup, {
      // The detached listener stages the DPAPI key itself before the reboot.
      browserSignIn: async (_ctx: unknown, _home: string, options: { sink: string }) => {
        assert.equal(options.sink, 'stage')
        calls.push('stage_key')
        writeFileSync(join(home, '.openrouter-setup.dpapi'), 'encrypted-placeholder')
        return { kind: 'staged' }
      },
      readStagedModel: async () => ({
        kind: 'prepared',
        key,
        source: 'oauth',
        credit: { kind: 'ok', balanceUsd: 2 },
      }),
      saveOpenRouter: async (_ctx: unknown, _conn: unknown, prepared: { key: string }) => {
        assert.equal(prepared.key, key)
        calls.push('save_key')
        return model
      },
      restartNow: async () => {
        calls.push('restart')
        return { kind: 'restarting' }
      },
      pullStackImages: async () => {
        calls.push('prepull')
        return []
      },
    })

    const waiting = await cli(['setup', '--json', '--app-current'])
    assert.equal(waiting.code, 3, waiting.stderr)
    assert.deepEqual(calls, ['preflight', 'runtime', 'stage_key', 'app'])
    assert.deepEqual(
      waiting.envelope?.remediation.map(item => item.command),
      ['kovo setup --restart-now --json', 'kovo setup --restart-later --json'],
    )
    const saved = readFileSync(stateFile, 'utf8')
    assert.ok(!saved.includes(key))
    assert.equal((await cli(['status', '--json'])).data.next.kind, 'restart')

    engineAvailable = true
    const decision = await cli(['setup', '--json', `--restart-${choice}`])
    assert.equal(decision.code, 3, decision.stderr)
    assert.equal(calls.filter(call => call === 'restart').length, choice === 'now' ? 1 : 0)
    assert.equal(calls.filter(call => call === 'prepull').length, 1)
    assert.equal(
      calls.filter(call => call === 'runtime').length,
      1,
      'no repeat elevation while waiting',
    )
    rebooted = true

    const resumed = await cli(['setup', '--json', '--resume'])
    assert.equal(resumed.code, 0, resumed.stderr)
    assert.equal(resumed.data.restartPending, false)
    assert.deepEqual(calls.slice(-5), [
      'runtime',
      'start',
      'save_key',
      'lab_boot',
      choice === 'later' ? 'toast' : 'open',
    ])
    assert.equal(existsSync(join(home, '.openrouter-setup.dpapi')), false)
    // The lab reads the repo from the distro's filesystem; ready removes the logon task.
    assert.ok(win.includes(`import:${repo}`))
    const lab = resumed.data.steps.find((step: { step: string }) => step.step === 'lab_boot')
    assert.deepEqual(lab.details.source, {
      kind: 'distro',
      path: '/var/lib/kovo/apps/repo-0123abcd',
    })
    assert.equal(win.at(-1), 'unregister_task')
    assert.equal(
      win.filter(entry => entry === 'prefetch:2').length,
      1,
      'images prefetched while waiting',
    )
  })
}

test('OpenRouter needs_human is resumable and a running app skips lab boot', async t => {
  const { calls, cli, setup, model } = harness(t)
  setup.browserSignIn = async () => ({
    kind: 'needs_human',
    reason: 'Approve Kovo in OpenRouter.',
    action: 'Open the sign-in page.',
    url: 'https://openrouter.ai/auth',
  })
  const first = await cli(['setup', '--json'])
  assert.equal(first.code, 3)
  assert.equal(first.data.message, 'Approve Kovo in OpenRouter.')
  assert.equal(first.data.signInUrl, 'https://openrouter.ai/auth')
  assert.equal(first.data.next.step, 'model_key')
  assert.deepEqual(
    first.envelope?.remediation.map(item => item.command),
    ['kovo setup --json', 'kovo setup --json --key-stdin', 'kovo setup --json --skip-model-key'],
  )
  const resumed = await cli(['setup', '--json', '--resume', '--app-url', 'http://localhost:3000'], {
    setup: { browserSignIn: async () => model },
  })
  assert.equal(resumed.code, 0)
  assert.deepEqual(calls, ['preflight', 'runtime', 'ensure_running', 'start', 'app', 'open'])
  assert.equal(
    resumed.data.steps.find((step: { step: string }) => step.step === 'lab_boot').details.kind,
    'skipped',
  )
})

test('status reports blank, parked and complete setup progress without running host probes', async t => {
  const { calls, cli } = harness(t)
  const fresh = await cli(['status', '--json'])
  assert.equal(fresh.code, 0)
  assert.deepEqual(fresh.data.done, [])
  assert.equal(fresh.data.next.step, 'preflight')
  assert.deepEqual(calls, [])
  const waiting = await cli(['setup', '--json'])
  assert.equal(waiting.code, 3)
  assert.equal(waiting.data.candidates[0].kind, 'cwd_repo')
  const parked = await cli(['status', '--json'])
  assert.deepEqual(parked.data.done, ['preflight', 'runtime', 'start', 'model_key'])
  assert.equal(parked.data.next.kind, 'needs_human')
  assert.equal(parked.data.next.step, 'app')
  await cli(['setup', '--json', '--app-current'])
  assert.equal((await cli(['status', '--json'])).data.next.kind, 'complete')
})

test('standalone lab boot reports diagnostics and advances setup on a successful retry', async t => {
  const { calls, cli } = harness(t)
  const failed = await cli(['setup', '--json', '--app-current'], {
    setup: {
      labBoot: async () => ({
        kind: 'failed',
        stage: 'health',
        fixBy: 'compose_file',
        hint: 'Fix the web service health check.',
        services: [{ name: 'web', healthy: false, logTail: ['unhealthy'] }],
      }),
    },
  })
  assert.equal(failed.code, 5)
  assert.deepEqual(failed.data.logs, [{ name: 'web', lines: ['unhealthy'] }])
  assert.equal(failed.data.fixBy, 'compose_file')
  assert.equal(failed.envelope?.remediation[0]?.command, 'kovo lab boot --json')
  const ready = await cli(['lab', 'boot', '--json', '--compose-file', '.kovo/custom.yml'])
  assert.equal(ready.code, 0)
  assert.equal(ready.data.health.healthy, true)
  assert.equal((await cli(['status', '--json'])).data.next.step, 'ready')
  assert.equal((await cli(['setup', '--json'])).code, 0)
  assert.equal(calls.filter(call => call === 'lab_boot').length, 1)
})

test('lab boot passes --service/--port, asks about an ambiguous entry, and lab down removes the repo lab', async t => {
  const { cli, repo, home } = harness(t)
  const seen: Record<string, unknown>[] = []
  const ambiguous = await cli(['lab', 'boot', '--json', '--repo', repo], {
    setup: {
      labBoot: async (_ctx: unknown, input: Record<string, unknown>) => {
        seen.push(input)
        return {
          kind: 'needs_human',
          reason: 'The lab has 2 candidate ports.',
          candidates: [
            { service: 'api', port: 8080 },
            { service: 'web', port: 3000 },
          ],
        }
      },
    },
  })
  assert.equal(ambiguous.code, 3)
  assert.deepEqual(
    ambiguous.envelope?.remediation.map(r => r.command),
    [
      'kovo lab boot --json --service api --port 8080',
      'kovo lab boot --json --service web --port 3000',
    ],
  )
  assert.deepEqual([seen[0].service, seen[0].port], [null, null])
  const picked = await cli([
    'lab',
    'boot',
    '--json',
    '--repo',
    repo,
    '--service',
    'web',
    '--port',
    '3000',
  ])
  assert.equal(picked.code, 0, picked.stderr)
  assert.equal(picked.data.origin, 'http://web:3000')
  assert.equal((await cli(['lab', 'boot', '--json', '--port', 'http'])).code, 8)

  const labModule = '../packages/cli/src/lab-boot.mjs'
  const { labProjectName } = await import(labModule)
  const down = await cli(['lab', 'down', '--json'], {
    setup: {
      gitTopLevel: async () => repo,
      labDown: async (_engine: unknown, labHome: string, project: string) => {
        assert.equal(labHome, home)
        assert.equal(project, labProjectName(repo))
        return { kind: 'down', project, removed: ['2 container(s)'] }
      },
    },
  })
  assert.equal(down.code, 0, down.stderr)
  assert.equal(down.envelope?.command, 'lab down')
  assert.equal((await cli(['lab', 'down', '--json', '--bogus'])).envelope?.command, 'lab down')
})

test('start drives the selected WSL runtime for compose, engine checks, pulls and session reads', async t => {
  const { cli, setup, readyRuntime } = harness(t, 'win32')
  const calls: string[][] = []
  readyRuntime.composeArgv = wslComposeArgv
  readyRuntime.dockerArgv = args => ['wsl', '-d', 'kovo', '--', 'docker', ...args]
  const result = await cli(['setup', '--json', '--app-url', 'http://localhost:3000'], {
    env: {
      DOCKER_HOST: 'tcp://unused:1234',
      WSLENV: 'DOCKER_HOST/u:KOVO_PORT/u',
      KOVO_PORT: '9000',
    },
    setup: { ...setup, startStack: undefined, readContainerSessionToken: undefined },
    runner: async (cmd: string, args: string[], opts: { env: Record<string, string> }) => {
      assert.equal(cmd, 'wsl')
      assert.deepEqual(args.slice(0, 4), ['-d', 'kovo', '--', 'docker'])
      assert.doesNotMatch(opts.env.WSLENV, /DOCKER_HOST/)
      const sub = args.slice(4)
      calls.push(sub)
      if (sub[0] === 'version')
        return { code: 0, stdout: '{"Server":{"ApiVersion":"1.50"}}', stderr: '' }
      if (sub[0] === 'image') return { code: 1, stdout: '', stderr: '' }
      if (sub.includes('up')) {
        assert.match(opts.env.WSLENV, /(?:^|:)KOVO_PORT(?:$|:)/)
        assert.equal(opts.env.KOVO_DOCKER_SOCK, '/var/run/docker.sock')
      }
      return { code: 0, stdout: sub.includes('exec') ? sessionToken : '', stderr: '' }
    },
    request: async (url: string) => {
      assert.equal(url, 'http://127.0.0.1:9000/health')
      return { status: 200, text: '{"status":"ok"}' }
    },
  })
  assert.equal(result.code, 0, JSON.stringify(result.envelope))
  assert.ok(calls.some(args => args[0] === 'pull'))
  assert.ok(calls.some(args => args[0] === 'compose' && args.includes('up')))
})

test('onboarding usage errors and empty uninstall use one envelope', async t => {
  const { cli, home } = harness(t)
  assert.equal((await cli(['setup', '--json', '--restart-now', '--restart-later'])).code, 8)
  assert.equal((await cli(['lab', 'boot', '--json', '--repo'])).code, 8)
  mkdirSync(join(home, 'cli'), { recursive: true })
  const result = await cli(['uninstall', '--json'], {
    runner: async (_cmd: string, args: string[]) => ({
      code: 1,
      stdout: '',
      stderr: args.join(' '),
    }),
  })
  assert.equal(result.code, 0, result.stderr)
  assert.equal(existsSync(join(home, 'cli')), false)
})

test('interactive setup prompts for the current repo and prints one ETA per step', async t => {
  const { cli } = harness(t)
  const questions: string[] = []
  const result = await cli(['setup'], {
    setup: {
      ask: async (question: string) => {
        questions.push(question)
        return '1'
      },
    },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.equal(questions.length, 1)
  assert.match(questions[0], /Current repo: repo/)
  assert.equal(result.stderr.split('\n').filter(line => line.startsWith('[kovo]')).length, 7)
})

test('uninstall keeps a managed sandbox and its data unless purged', async t => {
  const { cli, home } = harness(t)
  const dockerRoot = join(home, 'runtime', 'docker')
  mkdirSync(join(dockerRoot, 'data'), { recursive: true })
  mkdirSync(join(home, 'runtime', 'node'), { recursive: true })
  writeFileSync(join(dockerRoot, 'install.json'), '{}')
  writeFileSync(join(dockerRoot, 'data', 'kept'), 'state')
  const result = await cli(['uninstall', '--json'])
  assert.equal(result.code, 0, result.stderr)
  assert.equal(existsSync(join(dockerRoot, 'data', 'kept')), true)
  assert.equal(existsSync(join(home, 'runtime', 'node')), false)
})

test('--skip-model-key finishes setup without a key, status shows the skip and --model-key adds it later', async t => {
  const { calls, cli } = harness(t)
  const skipped = await cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(skipped.code, 0, skipped.stderr)
  assert.ok(!calls.includes('model_key'), 'skipping never starts the sign-in')
  assert.deepEqual(skipped.data.skipped, ['model_key'])
  assert.ok(
    skipped.envelope?.remediation.some(item => item.command === 'kovo setup --json --model-key'),
  )
  const status = await cli(['status', '--json'])
  assert.equal(status.data.complete, true)
  const record = status.data.steps.find((step: { step: string }) => step.step === 'model_key')
  assert.equal(record.status, 'skipped')
  assert.equal(record.command, 'kovo setup --json --model-key')
  assert.deepEqual(
    status.envelope?.remediation.map(item => item.command),
    ['kovo setup --json --model-key'],
  )
  const finished = await cli(['setup', '--json', '--model-key'])
  assert.equal(finished.code, 0, finished.stderr)
  assert.deepEqual(finished.data.skipped, [])
  assert.equal(calls.filter(call => call === 'model_key').length, 1)
  assert.equal(calls.filter(call => call === 'lab_boot').length, 1, 'later steps are not redone')
  assert.equal((await cli(['setup', '--json', '--skip-model-key', '--key-stdin'])).code, 8)
})

test('a rejected piped key keeps the agent in the loop with needs_human and retry commands', async t => {
  const { cli, setup } = harness(t)
  setup.connectOpenRouter = async () => ({
    kind: 'needs_human',
    reason: 'OpenRouter rejected that key; sign in again or paste a different key.',
    action: 'Sign in again with `kovo setup --json`.',
    url: null,
  })
  const result = await cli(['setup', '--json', '--key-stdin'], {
    setup: {
      browserSignIn: async () => assert.fail('a piped key never starts the browser sign-in'),
    },
  })
  assert.equal(result.code, 3)
  assert.equal(result.envelope?.status, 'needs_human')
  assert.match(result.data.message, /rejected that key/)
  assert.deepEqual(
    result.envelope?.remediation.map(item => item.command),
    ['kovo setup --json', 'kovo setup --json --key-stdin', 'kovo setup --json --skip-model-key'],
  )
})

test('after a reboot status reports Kovo down and setup restarts the managed engine and stack', async t => {
  const { calls, cli, setup } = harness(t)
  assert.equal((await cli(['setup', '--json', '--app-current'])).code, 0)
  let healthy = false
  setup.checkHealth = async () => ({ ok: healthy, status: healthy ? 200 : 0 })
  const status = await cli(['status', '--json'])
  assert.equal(status.data.complete, false)
  assert.deepEqual(status.data.live, { kind: 'down' })
  assert.deepEqual(status.data.next, { kind: 'run', step: 'start', command: 'kovo setup --json' })
  assert.equal(status.envelope?.remediation[0]?.command, 'kovo setup --json')
  calls.length = 0
  const revived = await cli(['setup', '--json'], {
    setup: {
      startStack: async () => {
        calls.push('start')
        healthy = true
        return { config: { url: 'http://127.0.0.1:8000', origin: 'http://127.0.0.1:8000' } }
      },
    },
  })
  assert.equal(revived.code, 0, revived.stderr)
  assert.deepEqual(calls, ['ensure_running', 'start'])
  assert.equal((await cli(['status', '--json'])).data.complete, true)
})

test('a failed engine restart surfaces the runtime remediation instead of a dead-server sign-in', async t => {
  const { cli, setup } = harness(t)
  assert.equal((await cli(['setup', '--json', '--skip-model-key'])).code, 3)
  setup.checkHealth = async () => ({ ok: false, status: 0 })
  const blocked = await cli(['setup', '--json'], {
    setup: {
      runtime: () => ({
        detect: async () => ({ kind: 'missing', plan: 'stopped' }),
        ensureRunning: async () => ({
          kind: 'blocked',
          reason: 'The rootless Docker service failed to start.',
          remediation: [{ title: 'Retry setup', command: 'kovo setup --json' }],
        }),
      }),
      browserSignIn: async () => assert.fail('never sign in against a dead server'),
    },
  })
  assert.equal(blocked.code, 4)
  assert.match(blocked.data.message, /rootless Docker service failed/)
})

test('a second setup reports the live run, status hides stale reasons, and a stale lock is taken over', async t => {
  const { calls, cli, home, setup } = harness(t)
  setup.browserSignIn = async () => ({
    kind: 'needs_human',
    reason: 'Waiting for the OpenRouter sign-in.',
    action: 'Sign in.',
    url: 'https://openrouter.ai/auth?x=1',
  })
  assert.equal((await cli(['setup', '--json'])).code, 3)
  const lock = join(home, 'run', 'setup.lock')
  assert.equal(existsSync(lock), false, 'a finished run releases its lock')
  const owner = { pid: process.ppid, step: 'model_key', startedAt: new Date().toISOString() }
  writeFileSync(lock, JSON.stringify(owner))
  calls.length = 0
  const busy = await cli(['setup', '--json'])
  assert.equal(busy.code, 3)
  assert.equal(busy.data.setupRun.kind, 'already_running')
  assert.equal(busy.data.setupRun.step, 'model_key')
  assert.equal(busy.envelope?.remediation[0]?.command, 'kovo status --json')
  assert.deepEqual(calls, [], 'the second run does no work')
  const status = await cli(['status', '--json'])
  assert.equal(status.data.next.kind, 'running')
  assert.match(status.data.message, /running \(step: model_key\)/)
  assert.ok(!JSON.stringify(status.data).includes('Waiting for the OpenRouter sign-in'))
  assert.equal(
    JSON.parse(readFileSync(lock, 'utf8')).pid,
    process.ppid,
    'status never takes the lock',
  )

  writeFileSync(lock, JSON.stringify({ ...owner, pid: 2 ** 30 }))
  const resumed = await cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(resumed.code, 0, resumed.stderr)
  assert.equal(existsSync(lock), false)
})

test('a managed engine that cannot start points stack commands at kovo setup with a redacted reason', async () => {
  const stackModule = '../packages/cli/src/stack.mjs'
  const { managedEngineError } = await import(stackModule)
  const restart = managedEngineError({ kind: 'restart_required' })
  assert.match(restart.message, /Windows needs a restart/)
  assert.match(restart.hint, /kovo setup --json/)
  assert.equal(
    managedEngineError({ kind: 'missing', plan: 'not installed' }).message,
    'not installed',
  )
  const blocked = managedEngineError({ kind: 'blocked', reason: 'service failed' })
  assert.equal(blocked.message, 'service failed')
  assert.match(blocked.hint, /kovo setup --json/)
})

test('Windows restart prompt is never blocked by a pending sign-in or an unpicked app', async t => {
  const { calls, win, cli, setup } = parkedWindows(t)
  setup.browserSignIn = waitingSignIn
  setup.listCandidates = async () => [{ kind: 'ask_folder' }]
  const waiting = await cli(['setup', '--json'])
  assert.equal(waiting.code, 3, waiting.stderr)
  assert.deepEqual(
    waiting.envelope?.remediation.map(item => item.command),
    ['kovo setup --restart-now --json', 'kovo setup --restart-later --json'],
  )
  // The guide has the agent relay `message`: it carries the sign-in link and the app question, then the restart choice.
  assert.equal(
    waiting.data.message,
    'Waiting for the OpenRouter sign-in. Which app should Kovo test? Choose a folder, a GitHub repository or a running ' +
      'URL. Windows needs to restart to finish Kovo. Choose Restart now or Later.',
  )
  assert.deepEqual(waiting.envelope?.warnings, [])
  assert.equal(waiting.data.signInUrl, signInUrl)
  assert.equal(waiting.data.images, 'started')
  assert.deepEqual(win, ['prefetch:2'])
  assert.deepEqual(calls, ['preflight', 'runtime'])
})

test('the post-restart "Kovo setup" window prints one line per step and toasts when it needs the user', async t => {
  const { cli, setup, state, toasts, home } = parkedWindows(t)
  setup.browserSignIn = waitingSignIn
  assert.equal((await cli(['setup', '--json', '--app-current'])).code, 3)
  assert.equal((await cli(['setup', '--json', '--restart-later'])).code, 3)
  // A fresh logon: the task runs `kovo setup --resume` in a visible console (a TTY) that must never prompt.
  state.rebooted = true
  const window = await cli(['setup', '--resume'], { env: { KOVO_SETUP_WINDOW: '1' } })
  assert.equal(window.code, 3)
  assert.match(window.stderr, /\[2\/7\] Preparing the sandbox/)
  assert.match(window.stderr, /\[3\/7\] Starting Kovo/)
  assert.match(window.stderr, /\[4\/7\] Connecting OpenRouter/)
  assert.match(window.stderr, /Waiting for the OpenRouter sign-in/)
  assert.deepEqual(toasts, [
    { title: 'Kovo setup needs you', body: 'Waiting for the OpenRouter sign-in.', url: signInUrl },
  ])
  const log = readFileSync(join(home, 'logs', 'setup.log'), 'utf8')
  for (const step of ['preflight', 'runtime', 'start', 'model_key'])
    assert.match(log, new RegExp(`step=${step} outcome=\\w+ ms=\\d+`))
})

for (const choice of ['now', 'later'] as const) {
  const delivery = choice === 'now' ? 'browser + toast' : 'toast'
  test(`after "Restart ${choice}" the dashboard is delivered by ${delivery} and the logon task removed`, async t => {
    const { win, toasts, cli, setup, state } = parkedWindows(t)
    Object.assign(setup, {
      presentDashboard: undefined,
      restartNow: async () => ({ kind: 'restarting' }),
      browserSignIn: async () => ({ kind: 'staged' }),
    })
    assert.equal((await cli(['setup', '--json', '--app-current'])).code, 3)
    assert.equal((await cli(['setup', '--json', `--restart-${choice}`])).code, 3)
    state.rebooted = true
    const done = await cli(['setup', '--json', '--resume'], {
      setup: {
        browserSignIn: async () => ({
          kind: 'ready',
          source: 'oauth',
          profileId: 'p',
          profileName: 'OpenRouter',
          model: 'm',
          credit: { kind: 'ok', balanceUsd: 1 },
        }),
      },
    })
    assert.equal(done.code, 0, done.stderr)
    if (choice === 'now') {
      assert.ok(win.indexOf('open_dashboard') < win.indexOf('toast:Kovo is ready:'))
      assert.deepEqual(toasts.at(-1), {
        title: 'Kovo is ready',
        body: 'Your dashboard is open in the browser.',
        url: undefined,
      })
    } else {
      assert.ok(!win.includes('open_dashboard'))
      assert.equal(toasts.at(-1)?.url, pairing, 'the single-use link rides on the toast click only')
    }
    assert.equal(win.at(-1), 'unregister_task')
  })
}

const NO_KVM =
  'Your user cannot open /dev/kvm. Log into the desktop session on this machine (that grants access).'
const savedRuntime = (stateFile: string) => JSON.parse(readFileSync(stateFile, 'utf8')).runtime

test('Linux setup selects the Kovo VM by default and mirrors the repo into it for the lab', async t => {
  const { calls, vm, cli, repo, stateFile } = harness(t)
  const result = await cli(['setup', '--json', '--app-current'])
  assert.equal(result.code, 0, result.stderr)
  assert.equal(result.data.message.startsWith('Kovo is ready.'), true, result.data.message)
  assert.deepEqual(savedRuntime(stateFile), { setting: 'vm', engine: 'vm' })
  assert.deepEqual(result.data.runtime, { setting: 'vm', engine: 'vm' })
  assert.deepEqual(vm, [`mirror:${repo}`])
  const lab = result.data.steps.find((step: { step: string }) => step.step === 'lab_boot')
  assert.deepEqual(lab.details.source, { kind: 'vm', path: repo })
  assert.equal(
    calls.filter(call => call === 'runtime').length,
    1,
    'the sandbox installs once (in its job)',
  )
})

test('without usable KVM setup falls back to native Docker and the envelope says why, once', async t => {
  const { vm, cli, setup, repo, stateFile } = harness(t)
  setup.probeKvm = async () => ({ kind: 'no_kvm', reason: NO_KVM })
  const first = await cli(['setup', '--json'])
  assert.equal(first.code, 3)
  assert.equal(
    first.data.message,
    `No usable KVM, so Kovo uses Docker on this machine instead of the Kovo VM: ${NO_KVM} ` +
      'Which app should Kovo test? The current repository is repo.',
  )
  assert.deepEqual(savedRuntime(stateFile), { setting: 'vm', engine: 'native', fallback: NO_KVM })
  const done = await cli(['setup', '--json', '--app-current'])
  assert.equal(done.code, 0, done.stderr)
  assert.match(
    done.data.message,
    /^Kovo is ready\./,
    'the runtime step passed: no repeat of the reason',
  )
  const lab = done.data.steps.find((step: { step: string }) => step.step === 'lab_boot')
  assert.deepEqual(lab.details.source, { kind: 'host', path: repo })
  assert.deepEqual(vm, [], 'native Docker reads the repo in place')
})

test('setup --runtime native after a VM install stops the VM and redoes the sandbox steps, keeping the app', async t => {
  const { calls, vm, cli, repo, stateFile } = harness(t)
  assert.equal((await cli(['setup', '--json', '--app-current'])).code, 0)
  const installs = calls.filter(call => call === 'runtime').length
  const switched = await cli(['setup', '--json', '--runtime', 'native'])
  assert.equal(switched.code, 0, switched.stderr)
  assert.match(
    switched.data.message,
    /^Kovo now runs on Docker on this machine; setup prepares and starts it again\. Kovo is ready\./,
  )
  assert.deepEqual(savedRuntime(stateFile), { setting: 'native', engine: 'native' })
  assert.deepEqual(switched.data.app, { kind: 'repo', path: repo })
  assert.equal(calls.filter(call => call === 'runtime').length, installs + 1)
  assert.deepEqual(vm, [`mirror:${repo}`, 'stop:vm'])
  const again = await cli(['setup', '--json', '--runtime', 'native'])
  assert.equal(again.code, 0)
  assert.equal(
    calls.filter(call => call === 'runtime').length,
    installs + 1,
    'same engine: nothing redone',
  )
})

test('--runtime accepts vm or native, on Linux only', async t => {
  const linux = harness(t)
  const bad = await linux.cli(['setup', '--json', '--runtime', 'qemu'])
  assert.equal(bad.code, AGENT_EXIT_CODES.usage)
  assert.equal(bad.data.message, '--runtime must be vm or native.')
  const windows = harness(t, 'win32')
  const elsewhere = await windows.cli(['setup', '--json', '--runtime', 'vm'])
  assert.equal(elsewhere.code, AGENT_EXIT_CODES.usage)
  assert.deepEqual(linux.calls, [])
})

test('after a host reboot status reports the stopped Kovo VM and setup starts it again', async t => {
  const { calls, cli, setup } = harness(t)
  assert.equal((await cli(['setup', '--json', '--app-current'])).code, 0)
  let up = false
  setup.checkHealth = async () => ({ ok: up, status: up ? 200 : 0 })
  setup.vmState = async () => (up ? 'running' : 'stopped')
  const status = await cli(['status', '--json'])
  assert.equal(status.code, 0)
  assert.equal(
    status.data.message,
    'Kovo is not running (for example after a restart). Run setup to start it again. The Kovo VM is stopped; setup starts it.',
  )
  assert.deepEqual(status.data.live, { kind: 'down', vm: 'stopped' })
  const before = calls.filter(call => call === 'ensure_running').length
  setup.startStack = async () => {
    up = true
    return { config: { url: 'http://127.0.0.1:8000', origin: 'http://127.0.0.1:8000' } }
  }
  const resumed = await cli(['setup', '--json'])
  assert.equal(resumed.code, 0, resumed.stderr)
  assert.equal(
    calls.filter(call => call === 'ensure_running').length,
    before + 1,
    'the start job revives the VM',
  )
})

for (const platform of ['darwin', 'linux'] as const) {
  test(`${platform} setup hands the sign-in link straight to the OS launcher and writes no file`, async t => {
    const { cli, home } = harness(t, platform)
    const launched: Array<[string, string[]]> = []
    const result = await cli(['setup', '--json', '--app-current'], {
      runner: async (cmd: string, args: string[]) => {
        launched.push([cmd, args])
        return { code: 0, stdout: '', stderr: '' }
      },
      setup: { presentDashboard: undefined },
    })
    assert.equal(result.code, 0, result.stderr)
    assert.deepEqual(launched, [[platform === 'darwin' ? 'open' : 'xdg-open', [pairing]]])
    assert.ok(!existsSync(join(home, 'dashboard-sign-in.html')))
  })
}
