// Hermetic `kovo setup` harness shared by the setup flow tests: every host effect (processes, network, browser,
// Windows runtime) is a recorded fake and background jobs run inline, so no real Docker, WSL or home is touched.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { parseAgentEnvelope } from '../../src/shared/agent-contract/envelope.ts'
import { looksAtDrives, NO_DRIVES } from './closed-distro.ts'
import { repeatedFacts } from './envelope-repeats.ts'
import './no-outside-fetch.ts'
import { runUntilItWaits } from './job-turn.ts'
import { fittingRunner } from './windows-command-line.ts'
import { userPathRegistry } from './windows-user-path.ts'

type JobClock = { sleep: (ms: number) => Promise<void> }
type Runner = (command: string, args: string[], options?: object) => Promise<unknown>

const cliModule = '../../packages/cli/src/cli.mjs'
const { runCli } = await import(cliModule)
const jobsModule = '../../packages/cli/src/setup-jobs.mjs'
const jobs = await import(jobsModule)
const labEngineModule = '../../packages/cli/src/lab-engine.mjs'
const { labEngine } = await import(labEngineModule)
const signInModule = '../../packages/cli/src/openrouter-signin.mjs'
const { pendingKeyFile, pendingKeyHead } = await import(signInModule)

export const sessionToken = 'b'.repeat(64)
export const pairing = 'http://127.0.0.1:8000/_kovo/auth/pair?token=private-pairing-value'

/** What setup asks Docker before a first boot: the containers of one lab, then its volumes. */
const asksForLab = (args: string[]) =>
  /^(ps -aq|volume ls -q) --filter label=com\.docker\.compose\.project=kovo-lab-\S+$/.test(
    args.join(' '),
  )

const OPENROUTER = { provider: 'openrouter', region: 'any' }
/** DPAPI stand-in: unreadable at a glance, so a test can look for the key in everything Kovo wrote. */
const dpapiFake = {
  stageModel: async (
    _ctx: unknown,
    home: string,
    { key, source, credit, place = OPENROUTER }: any,
  ) => {
    mkdirSync(home, { recursive: true })
    const text = JSON.stringify({ key, source, credit })
    const kept = `${pendingKeyHead(place)}${Buffer.from(text).toString('hex')}`
    writeFileSync(pendingKeyFile(home), kept, { mode: 0o600 })
  },
  readStagedModel: async (_ctx: unknown, home: string) => {
    const hex = readFileSync(pendingKeyFile(home), 'utf8').split('\n').at(-1) ?? ''
    return JSON.parse(Buffer.from(hex, 'hex').toString('utf8'))
  },
}

export function harness(t: TestContext, platform = 'linux') {
  const user = mkdtempSync(join(tmpdir(), 'kovo-setup-flow-'))
  t.after(() => rmSync(user, { force: true, recursive: true }))
  const home = join(user, '.kovo')
  const repo = join(user, 'repo')
  mkdirSync(repo)
  const stateFile = join(home, 'setup-state.json')
  const localUrl = 'http://127.0.0.1:8000'
  const calls: string[] = []
  const win: string[] = []
  const vm: string[] = []
  /** The jobs that had to wait for their turn: a command of the harness ends with them. */
  const behind: Promise<unknown>[] = []
  const userPath = userPathRegistry()
  const toasts: { title: string; body: string; url?: string }[] = []
  const model = {
    kind: 'ready',
    source: 'oauth',
    profileId: 'profile',
    profileName: 'OpenRouter',
    model: 'deepseek/deepseek-v4.1-flash-1017',
    credit: { kind: 'ok', balanceUsd: 2 },
  }
  const readyRuntime = {
    kind: 'ready',
    engine: platform === 'win32' ? 'wsl-kovo' : 'docker',
    composeArgv: (args: string[]) => ['docker', 'compose', ...args],
    dockerArgv: (args: string[]) => ['docker', ...args],
  }
  const setup = {
    interactive: true, // --json must suppress prompting even when there is a terminal.
    // Also when the tests run in a terminal: `setup-window-progress.test.mjs` has a stand-in console.
    screen: { kind: 'plain' } as Record<string, unknown>,
    // Background jobs run inline with these same fakes: tests never spawn a detached process.
    spawnJob:
      (ctx: unknown, deps: unknown) =>
      async (jobHome: string, name: string, task: unknown, startedAt: number) => {
        const { ends, pauses } = runUntilItWaits(ctx as JobClock, name, own =>
          jobs.runJobTask(own, jobHome, name, task, deps, startedAt),
        )
        await pauses
        behind.push(ends) // Only now: a test may hold a job back until the command has answered.
        return process.pid
      },
    labLive: async (): Promise<Record<string, unknown>> => ({ kind: 'live' }),
    // The server has no scan at work. Whether one runs has tests of its own (`running-scans-all-counted.test.ts`).
    sandboxUse: async (): Promise<Record<string, unknown>> => ({
      project: 'kovo',
      scans: { kind: 'none' },
    }),
    // The engine of the test's `runner`, on which no lab has left anything. A test about what is there brings an engine of its own.
    labEngine: (ctx: unknown, home: string): Record<string, unknown> => {
      const engine = labEngine(ctx, home)
      const docker = async (args: string[], ...rest: unknown[]) =>
        asksForLab(args) ? { code: 0, stdout: '', stderr: '' } : engine.docker(args, ...rest)
      return { ...engine, docker }
    },
    // No recorded live proof: every call probes in full (`setup-fast-and-credit.test.mjs` runs the real one).
    liveProof: {
      observe: async () => ({ kind: 'unknown' }),
      save: async () => assert.fail('nothing was observed'),
      holds: async () => false,
    },
    // Linux Kovo VM ports: KVM is usable unless a test says otherwise; the guest copy and engine switches are recorded.
    probeKvm: async (): Promise<Record<string, unknown>> => ({ kind: 'kvm' }),
    stopSandbox: async (_ctx: unknown, _home: string, engine: string) => {
      vm.push(`stop:${engine}`)
      return { kind: 'stopped' }
    },
    vmState: async (): Promise<string | null> => null,
    mirrorLabRepo: async (_ctx: unknown, path: string): Promise<Record<string, unknown>> => {
      vm.push(`mirror:${path}`)
      return { kind: 'mirrored', files: 1 }
    },
    publishLabPorts: async (): Promise<Record<string, unknown>> => ({ kind: 'ports', ports: [] }),
    preflight: async () => {
      calls.push('preflight')
      return { kind: 'ready', facts: {}, checks: [], warnings: [] }
    },
    runtime: () => ({
      install: async (): Promise<Record<string, unknown>> => {
        calls.push('runtime')
        return readyRuntime
      },
      detect: async (): Promise<Record<string, unknown>> => ({
        kind: 'missing',
        plan: 'waiting for reboot',
      }),
      ensureRunning: async (): Promise<Record<string, unknown>> => {
        calls.push('ensure_running')
        return readyRuntime
      },
    }),
    // A scan worker starts (`setup-scan-worker-ready.test.mjs` runs the real check).
    scanWorkerReady: async (): Promise<Record<string, unknown>> => ({ kind: 'started' }),
    scanWorkerRemembered: async (): Promise<Record<string, unknown> | null> => ({
      kind: 'started',
    }),
    engineLimits: async (): Promise<Record<string, unknown>> => ({ kind: 'on' }),
    checkHealth: async () => ({ ok: true, status: 200 }),
    // The engine has Kovo's images (`windows-run3-small.test.mjs` runs the real look at them).
    imageDownloads: async (): Promise<{ image: string; mb: number | null; older: boolean }[]> => [],
    startStack: async () => {
      calls.push('start')
      return { config: { url: localUrl, origin: localUrl } }
    },
    readContainerSessionToken: async () => sessionToken,
    listCandidates: async (): Promise<Record<string, unknown>[]> => [
      { kind: 'cwd_repo', pick: { kind: 'repo', name: 'repo', path: repo } },
    ],
    resolveChoice: async (_ctx: unknown, choice: { kind: string; url: string }) => {
      calls.push('app')
      return {
        kind: 'resolved',
        app:
          choice.kind === 'running_url'
            ? { kind: 'url', origin: choice.url }
            : { kind: 'repo', path: repo },
      }
    },
    // Reads the picked folder with git; tests that need it pass the real one (`crlfScripts: undefined`).
    crlfScripts: async (): Promise<string[]> => [],
    // The browser sign-in is a detached listener; tests must never spawn it. A test about the link that is given before Kovo runs
    // brings a sign-in of its own.
    browserSignIn: async (
      _ctx?: unknown,
      _home?: unknown,
      options?: { sink: string },
    ): Promise<Record<string, unknown>> => {
      if (options?.sink === 'stage') return { kind: 'staged' }
      calls.push('model_key')
      return { ...model, said: [] }
    },
    // Windows keeps no OPENROUTER_API_KEY for the user.
    windowsUserKey: async () => '',
    // A typed, piped or found key: OpenRouter accepts it. Kovo keeps a given one in the temp home, and the key step saves it.
    prepareOpenRouter: async (
      _ctx: unknown,
      options: {
        readStdin?: () => Promise<string>
        found?: { key: string; source: string }
      },
    ): Promise<Record<string, unknown>> => ({
      kind: 'prepared',
      key:
        options.found?.key ??
        (options.readStdin ? await options.readStdin() : 'sk-or-v1-piped-key'),
      source: options.found?.source ?? 'stdin',
      credit: model.credit,
      answer: () => {},
    }),
    // The server has no other model than the one that setup saves.
    listSavedModels: async (): Promise<Record<string, unknown>[]> => [],
    listSavedKeys: async (): Promise<Record<string, unknown>[]> => [],
    saveOpenRouter: async (
      _ctx: unknown,
      _conn: unknown,
      prepared: Record<string, unknown>,
    ): Promise<Record<string, unknown>> => {
      calls.push('model_key_direct')
      return { ...model, source: prepared.source, credit: prepared.credit }
    },
    // Real, except for the encryption of Windows, which needs PowerShell.
    ...(platform === 'win32' ? dpapiFake : {}),
    labBoot: async (_ctx: unknown, input: Record<string, any>) => {
      calls.push('lab_boot')
      assert.equal(input.repo, repo)
      // Windows boots from the repo copy inside the kovo distro; elsewhere from the repo itself.
      const source = await input.labSource()
      assert.equal(source.path, platform === 'win32' ? '/var/lib/kovo/apps/repo-0123abcd' : repo)
      assert.equal(input.home, home)
      assert.equal(typeof input.engine.docker, 'function')
      return {
        kind: 'ready',
        origin: 'http://web:3000',
        projectId: 'project-1',
        services: [{ name: 'web', healthy: true }],
        blockedHosts: [],
        baseImageRegistries: [],
        vendors: [],
        buildHosts: { kind: 'not_built' },
      }
    },
    // Setup ends in the chat: it never opens a browser or spends a one-time sign-in link.
    openBrowser: async (_ctx: unknown, url: string) => {
      assert.fail(`Unexpected browser open ${url}`)
    },
    mintPairingLink: async (): Promise<{ url: string }> => {
      assert.fail('Unexpected one-time sign-in link')
    },
    bootId: async () => 'before',
    ask: async (_question: string): Promise<string> => {
      assert.fail('Unexpected terminal prompt')
    },
    // Windows host effects: recorded in `win`, never real processes.
    startImagePrefetch: async (_ctx: unknown, input: { images: string[] }) => {
      win.push(`prefetch:${input.images.length}`)
      return { kind: 'started', pid: 1 }
    },
    notify: async (_ctx: unknown, title: string, body: string, url?: string) => {
      win.push(`toast:${title}:${url ?? ''}`)
      toasts.push({ title, body, url })
      return { kind: 'toast' }
    },
    unregisterResumeTask: async () => {
      win.push('unregister_task')
      return { kind: 'removed' }
    },
    importRepo: async (_ctx: unknown, path: string) => {
      win.push(`import:${path}`)
      return { kind: 'imported', distroPath: '/var/lib/kovo/apps/repo-0123abcd' }
    },
  }

  async function cli(args: string[], overrides: Record<string, unknown> = {}) {
    let stdout = ''
    let stderr = ''
    const run =
      (overrides.runner as Runner | undefined) ??
      (async (cmd: string, args: string[]) => {
        if (cmd === 'wsl' && looksAtDrives(args)) return NO_DRIVES
        // Setup's last question: whether git has new files in `.kovo/` (`lab-commit-offer.test.mjs`).
        if (cmd === 'git' && args.includes('--others')) return { code: 0, stdout: '', stderr: '' }
        return assert.fail(`Unexpected process ${cmd}`)
      })
    const code = await runCli(args, {
      env: {},
      cwd: repo,
      homedir: user,
      platform,
      request: async (url: string) => {
        assert.fail(`Unexpected network request ${url}`)
      },
      // No AppArmor sysctl of this computer: Ubuntu 24.04 restricts user namespaces and the preflight of `kovo up` refuses.
      readTextFile: (path: string) => {
        throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
      },
      stdout: (chunk: string) => {
        stdout += chunk
      },
      stderr: (chunk: string) => {
        stderr += chunk
      },
      ...overrides,
      runner: fittingRunner(
        async (cmd: string, args: string[], options?: object) =>
          userPath.run(cmd, args, options) ?? run(cmd, args, options),
      ),
      setup: Object.fromEntries(
        Object.entries({ ...setup, ...((overrides.setup as object) ?? {}) }).filter(
          ([, value]) => value !== undefined,
        ),
      ),
    })
    await Promise.all(behind.splice(0))
    const envelope = args.includes('--json') ? parseAgentEnvelope(JSON.parse(stdout.trim())) : null
    if (envelope) {
      assert.equal(stdout.trim().split('\n').length, 1)
      assert.equal(code, envelope.exitCode)
      // Each fact once: only `--full` returns the step records that restate the message.
      // The answer about a scan is for CI too, and has the report and the question in fields of their own.
      const isAboutRun = args[0] === 'scan' || 'runId' in (envelope.data as object)
      if (!args.includes('--full') && !isAboutRun)
        assert.deepEqual(
          // The link of a sign-in is a field of its own beside the text for the user, also in `kovo wait`, which has no `--full`.
          repeatedFacts(envelope).filter(
            repeat => repeat !== 'data.signInUrl repeated in data.message',
          ),
          [],
          stdout,
        )
    }
    // The one-time link is printed only as the undelivered dashboard's relayable sign-in link, never on stderr.
    const offered = (envelope?.data as Record<string, unknown> | undefined)?.signInUrl === pairing
    if (!offered) assert.ok(!stdout.includes(pairing))
    assert.ok(!stderr.includes(pairing))
    assert.ok(!stdout.includes(sessionToken) && !stderr.includes(sessionToken))
    return { code, envelope, stdout, stderr, data: envelope?.data as Record<string, any> }
  }
  return {
    calls,
    win,
    vm,
    toasts,
    userPath,
    cli,
    home,
    repo,
    setup,
    stateFile,
    readyRuntime,
    model,
    localUrl,
  }
}

/** The listener of a browser sign-in has saved this key in the server, which has it from then on. */
export function serverHasKeyOf(
  h: { setup: { listSavedModels: () => Promise<Record<string, unknown>[]> } },
  profile: { profileId: string; profileName: string; model: string },
) {
  const { profileId: id, profileName: name, model } = profile
  const endpoint = 'https://openrouter.ai/api/v1'
  h.setup.listSavedModels = async () => [{ id, name, model, endpoint, enabled: true }]
}

/** A Windows harness parked on restart_required until `state.rebooted`; the engine exists only after it. */
export function parkedWindows(t: TestContext) {
  const h = harness(t, 'win32')
  const state = { rebooted: false }
  h.setup.bootId = async () => (state.rebooted ? 'after' : 'before')
  h.setup.runtime = () => ({
    install: async () => {
      h.calls.push('runtime')
      return state.rebooted
        ? h.readyRuntime
        : { kind: 'restart_required', resumeCommand: 'kovo setup --resume' }
    },
    detect: async () =>
      state.rebooted ? h.readyRuntime : { kind: 'missing', plan: 'waiting for reboot' },
    ensureRunning: async () => h.readyRuntime,
  })
  return { ...h, state }
}
export const signInUrl = 'https://openrouter.ai/auth?callback_url=http%3A%2F%2F127.0.0.1%3A3000'
export const waitingSignIn = async () => ({
  kind: 'needs_human',
  reason: 'Waiting for the OpenRouter sign-in.',
  action: 'Sign in to OpenRouter in the browser.',
  url: signInUrl,
})
