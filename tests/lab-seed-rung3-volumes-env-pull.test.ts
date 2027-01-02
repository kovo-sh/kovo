/**
 * Lab stack seams for OSS compose fixtures: stack-private named volumes lower to per-run labelled volumes (host bind
 * mounts still fail closed), mixed-case env keys are admitted, an early container exit surfaces its `State` before
 * removal, the seed pin pulls a missing image before reading its digest, and `kovo seed --help` documents the
 * local-lab opt-in. Every Docker argv is checked against the SANDBOX-RULE grammar.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { LabRunner } from '../src/server/lab-runner.ts'
import {
  buildLabContainerRunArgs,
  parseAndSanitizeComposeYaml,
  validateEnvMap,
} from '../src/server/lab-proxy.ts'
import { assertLabNamedVolumesUnshared } from '../src/server/runtime/lab/lab-proxy-compose.ts'
import { provisionLabNamedVolumes } from '../src/server/runtime/lab/lab-runner-base.ts'
import { withLabContainerExitDiagnostics } from '../src/server/runtime/lab/lab-container-exit-diagnostics.ts'
import type {
  LaunchLabServiceParams,
  LaunchedLabService,
} from '../src/server/runtime/lab/lab-runner-types.ts'
import { newLabLaunchProfile } from '../src/server/runtime/lab/lab-launch-profile.ts'
import type { LabRunId } from '../src/server/runtime/lab/lab-run-id.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  createSeedLabPort,
  type SeedDockerCli,
  type SeedLabRunner,
} from '../src/server/app/cli/seed-cli-ports.ts'
import { formatSeedCliHelp } from '../src/server/app/cli/seed-cli-args.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-lab-rung3-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const compose = (volumes: string): string =>
  `services:\n  app:\n    image: gitapp/gitapp:1.22-rootless\n    volumes:\n${volumes}`

/** One recording DockerRunner: every argv must pass the SANDBOX-RULE grammar before `answer` sees it. */
function sandboxDocker(answer: (args: readonly string[]) => string) {
  const calls: string[][] = []
  const docker = async (args: string[]): Promise<string> => {
    assertSandboxRuleArgv(args, 'lab')
    calls.push(args)
    return answer(args)
  }
  return { docker, calls }
}

describe('stack-private compose named volumes', () => {
  it('lowers name:/target to a labelled per-run volume while host bind mounts stay rejected', async () => {
    const [service] = parseAndSanitizeComposeYaml(
      compose('      - gitapp-data:/data\n      - cfg:/etc-app:ro\n'),
    )
    assert.deepEqual(service.namedVolumes, [
      { name: 'gitapp-data', target: '/data', readOnly: false },
      { name: 'cfg', target: '/etc-app', readOnly: true },
    ])
    for (const [label, entry, pattern] of [
      ['host bind', '      - /host:/data\n', /no host bind mounts/],
      ['relative bind', '      - ./data:/data\n', /no host bind mounts/],
      ['anonymous', '      - /data\n', /anonymous volumes/],
      ['root target', '      - data:/\n', /volume target "\/"/],
      ['system target', '      - data:/etc\n', /volume target "\/etc"/],
      ['run target', '      - data:/var/run/x\n', /volume target/],
      ['selinux mode', '      - data:/data:z\n', /"ro" \/ "rw"/],
      [
        'mount option',
        '      - type: volume\n        source: data\n        target: /data\n        volume:\n          nocopy: true\n',
        /volume options volume/,
      ],
      ['tmpfs', '      - type: tmpfs\n        target: /cache\n', /no host bind mounts or tmpfs/],
      ['duplicate target', '      - a:/data\n      - b:/data\n', /duplicate volume target/],
    ] as const) {
      assert.throws(() => parseAndSanitizeComposeYaml(compose(entry)), pattern, label)
    }
    assert.throws(
      () =>
        assertLabNamedVolumesUnshared(
          parseAndSanitizeComposeYaml(
            'services:\n  app:\n    image: a:1\n    volumes:\n      - shared:/data\n' +
              '  worker:\n    image: a:1\n    volumes:\n      - shared:/srv\n',
          ),
        ),
      /shared compose volume "shared"/,
    )

    const { docker, calls } = sandboxDocker(() => '')
    const volumes: string[] = []
    const mountArgs = await provisionLabNamedVolumes(docker, {
      runId: 'run-rung3',
      service: {
        ...service,
        namedVolumes: [
          ...(service.namedVolumes ?? []),
          { name: 'pg', target: '/pgdata', readOnly: false },
        ],
      },
      containerUser: '10001:10001',
      overlayTargets: ['/pgdata'],
      volumes,
      signal: undefined,
    })
    assert.equal(
      volumes.length,
      2,
      'a mount onto the DB overlay data dir is lowered by the overlay, not re-mounted',
    )
    for (const [index, volume] of volumes.entries()) {
      assert.match(volume, /^kovo-lab-vol-runrung3-app/)
      assert.deepEqual(calls[index], [
        'volume',
        'create',
        '--label',
        'dev.kovo.lab=1',
        '--label',
        'dev.kovo.run=run-rung3',
        '--label',
        'dev.kovo.service=app',
        volume,
      ])
    }
    assert.deepEqual(mountArgs, [
      '--mount',
      `type=volume,source=${volumes[0]},target=/data`,
      '--mount',
      `type=volume,source=${volumes[1]},target=/etc-app,readonly`,
    ])
    // The volume mounts ride the unchanged hardened argv: still --read-only, cap-dropped, no-new-privileges.
    const runArgs = buildLabContainerRunArgs({
      containerName: 'kovo-lab-app-1',
      networkName: 'kovo-lab-net',
      runId: 'run-rung3',
      serviceName: 'app',
      imageName: 'gitapp/gitapp:1.22-rootless',
      cmd: [],
      internalPort: 3000,
      mountArgs,
      env: {},
      extraEnv: {},
      memoryLimit: '512m',
      cpus: '1',
      pidsLimit: 256,
      user: '10001:10001',
      readOnly: true,
      writableTmpfs: [],
      extraLabels: { 'dev.kovo.owner-pid': '4242' },
      resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
      networkIdentity: { kind: 'service_aliases' },
    })
    assertSandboxRuleArgv(runArgs, 'lab')
    for (const flag of ['--read-only', 'ALL', 'no-new-privileges'])
      assert.ok(runArgs.includes(flag), flag)
  })
})

describe('lab env keys', () => {
  it('admits mixed-case OSS keys and still rejects metacharacters, loader keys, and overlong keys', () => {
    validateEnvMap({ GITAPP__database__DB_TYPE: 'sqlite3', app_secret: 'x' }, 'service "app"')
    assert.throws(
      () => validateEnvMap({ 'BAD-KEY': '1' }, 'service "app"'),
      /Unsafe environment variable key/,
    )
    assert.throws(
      () => validateEnvMap({ LD_PRELOAD: '/x.so' }, 'service "app"'),
      /Forbidden unsafe environment/,
    )
    assert.throws(
      () => validateEnvMap({ [`K${'a'.repeat(128)}`]: '1' }, 'service "app"'),
      /Unsafe environment/,
    )
  })
})

/** Exposes the protected launch so the real wiring (provision → run → inspect → diagnose → remove) runs end to end. */
class LaunchProbe extends LabRunner {
  launch(params: Omit<LaunchLabServiceParams, 'profile'>): Promise<LaunchedLabService> {
    const profile = newLabLaunchProfile({ fsSentinelMount: undefined, bootOrigins: new Map() })
    return this.launchServiceContainer({ ...params, profile })
  }
}

describe('early lab container exit', () => {
  it('surfaces State.ExitCode / OOMKilled / healthcheck output before the container is removed', async () => {
    const state = {
      Status: 'exited',
      ExitCode: 1,
      OOMKilled: false,
      Error: '',
      Health: {
        Status: 'unhealthy',
        Log: [{ ExitCode: 1, Output: 'mkdir /data/git: permission denied\n' }],
      },
    }
    const { docker, calls } = sandboxDocker(args => {
      // An image-declared non-root user keeps the fresh named volume (it inherits the image's ownership of /data).
      if (args[0] === 'image' && args[1] === 'inspect') return '1000:1000'
      if (args[0] === 'inspect' && args.includes('{{json .State}}')) return JSON.stringify(state)
      if (args[0] === 'inspect' && args.includes('{{.ID}}')) return 'a'.repeat(64)
      if (args[0] === 'logs') return 'starting gitapp\nfatal: cannot create /data/git\n'
      return ''
    })
    const runner = new LaunchProbe({
      listSqliteFiles: noSqliteSearch,
      docker,
      stateDir: join(scratch, 'state'),
      env: {},
    })
    const repo = mkdtempSync(join(scratch, 'repo-'))
    await assert.rejects(
      runner.launch({
        runId: 'run-early-exit' as LabRunId,
        networkName: 'kovo-lab-net',
        sanitizedRepoDir: repo,
        service: {
          name: 'app',
          image: 'gitapp/gitapp:1.22-rootless',
          command: ['gitapp', 'web'],
          internalPort: 3000,
          namedVolumes: [{ name: 'gitapp-data', target: '/data', readOnly: false }],
        },
        labConfig: {},
        isPrimary: true,
      }),
      (err: Error) => {
        assert.match(err.message, /Failed to resolve internal bridge IP/)
        assert.match(err.message, /status=exited exitCode=1 oomKilled=false health=unhealthy/)
        assert.match(err.message, /permission denied/)
        assert.match(
          err.message,
          /logs\(tail 40\):\nstarting gitapp\nfatal: cannot create \/data\/git\)$/,
        )
        return true
      },
    )
    const order = calls.map(args => args.slice(0, 2).join(' '))
    const runAt = order.indexOf('run -d')
    const stateAt = calls.findIndex(args => args.includes('{{json .State}}'))
    const rmAt = order.indexOf('container rm')
    assert.ok(
      runAt > order.indexOf('volume create') && stateAt > runAt && rmAt > stateAt,
      order.join(' | '),
    )
    assert.ok(
      calls[runAt].some(arg => /^type=volume,source=kovo-lab-vol-.*,target=\/data$/.test(arg)),
    )
    assert.ok(
      order.includes('volume rm'),
      'the per-run named volume is reaped with the failed container',
    )
  })

  it('bounds the excerpt and reports an inspect failure instead of swallowing it', async () => {
    const huge = { Status: 'exited', ExitCode: 137, OOMKilled: true, Error: 'x'.repeat(10_000) }
    const logCalls: string[][] = []
    const big = await withLabContainerExitDiagnostics(
      async args => {
        if (args[0] !== 'logs') return JSON.stringify(huge)
        logCalls.push(args)
        return `${'early line\n'.repeat(1_000)}last line\n`
      },
      'c1',
      new Error('boom'),
    )
    assert.deepEqual(logCalls, [['logs', '--tail', '40', 'c1']], 'one bounded --tail 40 logs read')
    assert.match(big.message, /^boom \(lab container c1: status=exited exitCode=137 oomKilled=true/)
    assert.match(
      big.message,
      /\[truncated \d+ bytes\]; logs\(tail 40, truncated: last 4096 of \d+ bytes\):\n/,
    )
    assert.match(big.message, /last line\)$/, 'the newest log bytes are kept')
    const gone = await withLabContainerExitDiagnostics(
      async () => {
        throw new Error('Docker command failed (inspect): No such object: c2')
      },
      'c2',
      new Error('boom'),
    )
    assert.match(
      gone.message,
      /state unavailable: Docker command failed \(inspect\): No such object: c2/,
    )
    assert.match(
      gone.message,
      /; logs unavailable: Docker command failed \(inspect\): No such object: c2\)$/,
    )
  })
})

describe('kovo seed pin image pull', () => {
  it('pulls an image missing from the local store before reading its digest', async () => {
    const repo = join(scratch, 'pin-repo')
    execFileSync('git', ['init', '-q', repo])
    writeFileSync(join(repo, 'compose.yml'), 'services:\n  app:\n    image: gitapp/gitapp:latest\n')
    const digest = `sha256:${'c'.repeat(64)}`
    let pulled = false
    const calls: string[][] = []
    const docker: SeedDockerCli = {
      listSqliteFiles: noSqliteSearch,
      output: async args => {
        assertSandboxRuleArgv(args, 'lab')
        calls.push([...args])
        if (args[0] === 'pull') {
          pulled = true
          return ''
        }
        if (!pulled)
          throw new Error(
            'Docker command failed (image inspect): No such image: gitapp/gitapp:latest',
          )
        return JSON.stringify([[`gitapp/gitapp@${digest}`], `sha256:${'d'.repeat(64)}`])
      },
      status: async () => 0,
    }
    const runner: SeedLabRunner = {
      startLabTarget: () => Promise.reject(new Error('observePin never boots')),
      supervisor: {
        docker: () => Promise.reject(new Error('observePin never drives the supervisor')),
        ownerExtraLabels: () => ({}),
        removeContainerOutcome: () => Promise.reject(new Error('no container')),
      },
    }
    const signal = AbortSignal.timeout(4000)
    const target = { repo, composeFile: join(repo, 'compose.yml'), composeNetwork: null }
    const pin = await createSeedLabPort({ runner, docker, env: {} }).observePin({ target, signal })
    assert.deepEqual(pin.registryBaseImageDigests, { 'gitapp/gitapp:latest': digest })
    assert.deepEqual(
      calls.map(args => args.slice(0, 2).join(' ')),
      ['image inspect', 'pull --quiet', 'image inspect'],
    )

    const offline: SeedDockerCli = {
      listSqliteFiles: noSqliteSearch,
      output: async args => {
        throw new Error(`Docker command failed (${args[0]}): offline`)
      },
      status: async () => 0,
    }
    await assert.rejects(
      createSeedLabPort({ runner, docker: offline, env: {} }).observePin({ target, signal }),
      /not in the local store \(.*offline\) and pulling it failed: .*offline/,
    )
  })
})

describe('kovo seed --help', () => {
  it('asks for no local-lab opt-in: the lab runner needs none', () => {
    const help = formatSeedCliHelp()
    assert.ok(help.includes('KOVO_INSECURE_NO_SANDBOX=1'), 'the environment section is there')
    assert.ok(!help.includes('KOVO_ALLOW_LOCAL_LAB'))
  })
})
