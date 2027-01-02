import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { channel } from 'node:diagnostics_channel'
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { parseLabBridgeIpv4 } from '../src/server/runtime/lab/sandbox-rule-dns.ts'
import type { LabBridgeIpv4 } from '../src/server/runtime/lab/sandbox-rule-dns.ts'
import { buildLabProxyRunArgs, runDocker, spawnDockerSync } from '../src/server/lab-proxy.ts'
import {
  buildLabContainerRunArgs,
  buildLabNetworkCreateArgs,
} from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import { sqliteClientArgv } from '../src/server/runtime/lab/db-plant-sqlite-client.ts'
import { seededRootProbeArgv } from '../src/server/runtime/lab/lab-fork-snapshot-pod.ts'
import { volumeReaderArgv } from '../src/server/runtime/lab/lab-volume-tar-stream.ts'
import {
  assertSandboxRuleArgv,
  type SandboxRuleRole,
  type SandboxRuleVerb,
} from '../src/server/runtime/lab/sandbox-rule.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'

const IMAGE = 'node:24-bookworm-slim'

function admittedBridgeIp(value: string): LabBridgeIpv4 {
  const parsed = parseLabBridgeIpv4(value)
  assert.equal(parsed.kind, 'admitted', value)
  return parsed.kind === 'admitted' ? parsed.ip : assert.fail(value)
}

function labRunArgs(): string[] {
  return buildLabContainerRunArgs({
    containerName: 'kovo-lab-app-abc',
    networkName: 'kovo-lab-run-abc',
    runId: 'run-1',
    serviceName: 'app',
    imageName: IMAGE,
    cmd: ['node', 'server.js'],
    internalPort: 8080,
    mountArgs: [
      '--mount',
      'type=volume,source=kovo-lab-vol-run1-app-1a2b3c4d,target=/var/lib/data',
    ],
    env: { APP_MODE: 'lab' },
    extraEnv: {},
    memoryLimit: '512m',
    cpus: '1',
    pidsLimit: 256,
    user: '1000:1000',
    writableTmpfs: ['/var/run/app:rw,nosuid,nodev,size=16m,uid=1000,gid=1000,mode=0775'],
    extraLabels: { 'dev.kovo.owner-pid': '4242' },
    resolver: { kind: 'lab_sinkhole', ip: admittedBridgeIp('10.220.4.14') },
    networkIdentity: { kind: 'service_aliases' },
  })
}

/** Insert `extra` flags just before the `--` image separator of a run argv. */
function withFlags(base: readonly string[], extra: readonly string[]): string[] {
  const sep = base.indexOf('--')
  return [...base.slice(0, sep), ...extra, ...base.slice(sep)]
}

function withoutFlag(base: readonly string[], flag: string): string[] {
  const at = base.indexOf(flag)
  assert.ok(at >= 0, `${flag} present in base argv`)
  return [...base.slice(0, at), ...base.slice(at + 2)]
}

/** {@link labRunArgs} naming no log driver. */
const undrivenRunArgs = (): string[] => withoutFlag(labRunArgs(), '--log-driver')

function rejects(
  verb: SandboxRuleVerb,
  argv: readonly string[],
  role: SandboxRuleRole = 'lab',
  code?: RegExp,
): void {
  assert.throws(
    () => assertSandboxRuleArgv(argv, role),
    (err: unknown) => {
      assert.ok(
        err instanceof Error && err.name === 'SandboxRuleViolation',
        `violation for ${argv.join(' ')}`,
      )
      if (code) assert.match(err.message, code)
      return true
    },
    `expected rejection: ${verb} ${argv.join(' ')}`,
  )
}

function admits(
  verb: SandboxRuleVerb,
  argv: readonly string[],
  role: SandboxRuleRole = 'lab',
): void {
  assert.equal(assertSandboxRuleArgv(argv, role), verb, `expected admission: ${argv.join(' ')}`)
}

describe('SANDBOX-RULE argv monitor: admitted lab argvs', () => {
  test('real lab producers (app run, internal network, proxy run) pass the grammar', () => {
    admits('run', labRunArgs())
    admits('network', buildLabNetworkCreateArgs('run-1', 'kovo-lab-run-abc', '10.220.0.16/28'))
    admits(
      'run',
      buildLabProxyRunArgs({
        portability: ROOTFUL_DOCKER_PLAN,
        containerName: 'kovo-lab-proxy-abc',
        networkName: 'kovo-lab-run-abc',
        runId: 'run-1',
        proxyDir: '/tmp/kovo-lab-proxy-run-abc123',
        user: '1000:1000',
        ingress: { kind: 'live_and_forks', targetHost: 'kovo-lab-app-abc', targetPort: 8080 },
        ownerLabels: { 'dev.kovo.owner-pid': '4242' },
      }),
      'relay',
    )
  })

  test('relay role passes only with --log-driver none (space or = spelling)', () => {
    admits('run', withFlags(undrivenRunArgs(), ['--log-driver', 'none']), 'relay')
    admits(
      'create',
      withFlags(['create', ...undrivenRunArgs().slice(2)], ['--log-driver=none']),
      'relay',
    )
  })

  test('equivalent = and short spellings of hardening flags pass', () => {
    const spelled = [
      'run',
      '--rm',
      '--network=none',
      '-u1000:1000',
      '--cap-drop=all',
      '--security-opt=no-new-privileges:true',
      '--read-only',
      '--log-driver=none',
      '-di',
      '-e',
      'A=1',
      IMAGE,
      'sh',
      '-c',
      'echo --privileged',
    ]
    admits('run', spelled)
  })

  test('volume clone, build, volume, network, lifecycle and inspect verbs pass', () => {
    admits('run', [
      'run',
      '--rm',
      '--pull=never',
      '--network',
      'none',
      '--user',
      '1000:1000',
      '--cap-drop',
      'ALL',
      '--security-opt',
      'no-new-privileges',
      '--read-only',
      '--log-driver',
      'none',
      '--label',
      'dev.kovo.lab=1',
      '--entrypoint',
      'cp',
      '--mount',
      'type=volume,source=src-vol,target=/kovo-clone-src,readonly',
      '--mount',
      'type=volume,source=dst-vol,target=/var/lib/postgresql/data',
      '--mount',
      'type=bind,source=/home/lab/.cache/kovo/sentinel,target=/kovo-sentinel,readonly',
      '-v',
      'named-vol:/data:ro',
      '--',
      IMAGE,
      '-a',
      '/kovo-clone-src/.',
      '/var/lib/postgresql/data/',
    ])
    admits('build', [
      '--config',
      '/home/lab/.cache/kovo/anon-docker-config',
      'build',
      '--pull=false',
      '--network',
      'none',
      '-f',
      '/home/lab/repo/Dockerfile',
      '-t',
      'kovo-lab-img-abc',
      '--',
      '/home/lab/repo',
    ])
    admits('volume', ['volume', 'create', '--label', 'dev.kovo.lab=1', 'kovo-lab-vol-a'])
    admits('volume', ['volume', 'rm', '-f', 'kovo-lab-vol-a'])
    admits('volume', ['volume', 'inspect', '-f', '{{.Name}}', 'kovo-lab-vol-a'])
    admits('network', ['network', 'rm', 'kovo-lab-run-abc'])
    admits('network', ['network', 'ls', '-q', '--filter', 'label=dev.kovo.lab=1'])
    admits('network', ['network', 'disconnect', '--force', 'operator-net', 'kovo-lab-ext-abc'])
    admits('ps', ['ps', '-aq', '--filter', 'label=dev.kovo.lab=1'])
    // The seed lab port's container lookup (seed-cli-ports exactlyOneContainer) lists full ids.
    admits('ps', ['ps', '-q', '--no-trunc', '--filter', 'publish=8080'])
    admits('start', ['start', 'kovo-lab-app-abc'])
    admits('stop', ['stop', '-t', '5', 'kovo-lab-app-abc'])
    admits('rm', ['rm', '-f', '-v', 'kovo-lab-app-abc'])
    admits('container', ['container', 'rm', '--force', 'kovo-lab-ext-abc'])
    admits('container', ['container', 'start', '--attach', '--interactive', 'kovo-lab-app-abc'])
    admits('inspect', [
      'inspect',
      '-f',
      '{{.State.Status}} exit={{.State.ExitCode}}',
      'kovo-lab-proxy-abc',
    ])
    admits('inspect', ['inspect', '--type', 'container', '--format', '{{json .}}', 'a'.repeat(64)])
    admits('image', ['image', 'inspect', '-f', '{{json .Config.ExposedPorts}}', '--', IMAGE])
    admits('image', ['image', 'rm', '--force', 'kovo-lab-img-abc'])
    admits('image', ['image', 'pull', IMAGE])
    admits('pull', ['pull', '-q', IMAGE])
    admits('exec', ['exec', 'kovo-lab-proxy-abc', 'node', '-e', 'process.exit(0)'])
    admits('exec', ['exec', '-i', '-u', '1000', 'kovo-lab-app-abc', 'id', '-u'])
    admits('cp', ['cp', 'kovo-lab-app-abc:/srv/app', '-'])
    admits('cp', ['cp', '-L', 'kovo-lab-app-abc:/data/app.db', '-'])
  })
})

describe('SANDBOX-RULE argv monitor: --add-host targets', () => {
  test('admits only loopback pins, for every role', () => {
    for (const role of ['lab', 'worker', 'relay'] as const) {
      const base = withFlags(undrivenRunArgs(), ['--log-driver', 'none'])
      for (const entry of ['svc.internal:127.0.0.1', 'app_db_1:127.0.0.1']) {
        admits('run', withFlags(base, ['--add-host', entry]), role)
        admits('run', withFlags(base, [`--add-host=${entry}`]), role)
      }
    }
  })

  test('refuses every RFC 1918 container-bridge pin, lab forks included (forks are isolated by network)', () => {
    for (const role of ['lab', 'worker', 'relay'] as const) {
      const base = withFlags(undrivenRunArgs(), ['--log-driver', 'none'])
      for (const entry of [
        'postgres:172.18.0.9',
        'db:10.88.0.5',
        'pg:192.168.10.4',
        'app_db_1:172.31.255.254',
      ])
        rejects('run', withFlags(base, ['--add-host', entry]), role, /forbidden_value/)
    }
  })
})

describe('SANDBOX-RULE argv monitor: --hostname and --domainname', () => {
  test('admits a plain host name, never one that could write its own /etc/hosts entry', () => {
    for (const flag of ['--hostname', '--domainname']) {
      for (const name of ['broker-1', '0a1b2c3d4e5f', 'app_a.example.test'])
        admits('run', withFlags(labRunArgs(), [flag, name]))
      for (const name of ['', '-x', 'a b', 'a\n10.0.0.1 db', 'a\tdb', 'a:b'])
        rejects('run', withFlags(labRunArgs(), [flag, name]), 'lab', /forbidden_value/)
    }
  })
})

describe('SANDBOX-RULE argv monitor: network connect', () => {
  test('admits joining one lab container to one lab network, under plain aliases only', () => {
    admits('network', [
      'network',
      'connect',
      'kovo-lab-forknet-0011aabbccdd',
      'kovo-lab-attachproxy-1',
    ])
    admits('network', [
      'network',
      'connect',
      '--alias',
      'db',
      '--alias=app-db-1',
      'kovo-lab-forknet-0011aabbccdd',
      'kovo-lab-forkpg-1',
    ])
    // A peer attested on the live network joins by its engine id (full or short form).
    admits('network', ['network', 'connect', 'kovo-lab-forknet-0011aabbccdd', 'c'.repeat(64)])
    admits('network', ['network', 'connect', 'kovo-lab-forknet-0011aabbccdd', '0123456789ab'])
  })

  test('refuses a non-Kovo network or a non-Kovo / unvalidated container target', () => {
    const fork = 'kovo-lab-forknet-0011aabbccdd'
    const forbidden: readonly (readonly [readonly string[], RegExp])[] = [
      // A live compose sibling by name: never joined to a fork bridge.
      [['network', 'connect', fork, 'app-a-pgbouncer-1'], /forbidden_value.*Kovo-managed/],
      [['network', 'connect', fork, 'worker'], /forbidden_value/],
      // Not an engine id: wrong length, upper case, or non-hex.
      [['network', 'connect', fork, 'c'.repeat(63)], /forbidden_value/],
      [['network', 'connect', fork, 'C'.repeat(64)], /forbidden_value/],
      [['network', 'connect', fork, 'g'.repeat(12)], /forbidden_value/],
      // A `kovo-` prefix with a non-plain spelling, or a flag smuggled as the container.
      [['network', 'connect', fork, 'kovo-lab-x:y'], /forbidden_value/],
      [['network', 'connect', fork, 'kovo-'], /forbidden_value/],
      [['network', 'connect', fork, '--privileged'], /flag_not_allowlisted|malformed/],
      // Any network that is not a Kovo lab bridge (a live compose network, a bare name).
      [
        ['network', 'connect', 'app-a_default', 'kovo-lab-attachproxy-1'],
        /forbidden_value.*lab network/,
      ],
      [['network', 'connect', 'bridge', 'c'.repeat(64)], /forbidden_value/],
    ]
    for (const [argv, code] of forbidden) rejects('network', argv, 'lab', code)
  })

  test('refuses host / container networks, bad aliases, address pins and every other flag', () => {
    const forbidden: readonly (readonly [readonly string[], RegExp])[] = [
      [['network', 'connect', 'host', 'c'], /forbidden_value/],
      [['network', 'connect', 'container:abc', 'c'], /forbidden_value/],
      [['network', 'connect', 'n'], /missing_required/],
      [['network', 'connect', 'n', 'c', 'd'], /malformed/],
      [['network', 'connect', '--alias', 'db:5432', 'n', 'c'], /forbidden_value/],
      [['network', 'connect', '--alias', '-db', 'n', 'c'], /forbidden_value/],
      [['network', 'connect', '--alias', 'db pg', 'n', 'c'], /forbidden_value/],
      [['network', 'connect', '--ip', '172.18.0.9', 'n', 'c'], /flag_not_allowlisted/],
      [['network', 'connect', '--ip6', 'fe80::1', 'n', 'c'], /flag_not_allowlisted/],
      [['network', 'connect', '--link', 'db:db', 'n', 'c'], /flag_not_allowlisted/],
      [['network', 'connect', '--driver-opt', 'x=y', 'n', 'c'], /flag_not_allowlisted/],
    ]
    for (const [argv, code] of forbidden) rejects('network', argv, 'lab', code)
  })
})

describe('SANDBOX-RULE argv monitor: network disconnect', () => {
  test('admits detaching one container (by name or engine id) from one network, `--force` only', () => {
    const fork = 'kovo-lab-forknet-0011aabbccdd'
    admits('network', ['network', 'disconnect', fork, 'app-a-cache-1'])
    admits('network', ['network', 'disconnect', '--force', fork, 'c'.repeat(64)])
    admits('network', ['network', 'disconnect', '-f', fork, 'kovo-lab-proxy-abc'])
  })

  test('refuses a missing or extra positional and every other flag', () => {
    const forbidden: readonly (readonly [readonly string[], RegExp])[] = [
      [['network', 'disconnect', '--force', 'n'], /missing_required/],
      [['network', 'disconnect', 'n', 'c', 'd'], /malformed/],
      [['network', 'disconnect', '--alias', 'db', 'n', 'c'], /flag_not_allowlisted/],
      [['network', 'disconnect', '--ip', '10.220.0.9', 'n', 'c'], /flag_not_allowlisted/],
      [['network', 'disconnect', '--link', 'db:db', 'n', 'c'], /flag_not_allowlisted/],
    ]
    for (const [argv, code] of forbidden) rejects('network', argv, 'lab', code)
  })
})

describe('SANDBOX-RULE argv monitor: rejected run/create flags', () => {
  const forbidden: readonly (readonly string[])[] = [
    ['--privileged'],
    ['--privileged=true'],
    ['--network', 'host'],
    ['--network=host'],
    ['--network', 'HOST'],
    ['--network', 'container:kovo-lab-app-abc'],
    ['--network=container:abc'],
    ['--network', 'ns:/proc/1/ns/net'],
    ['--net', 'host'],
    ['--volumes-from', 'other'],
    ['--volumes-from=other'],
    ['--cgroupns', 'host'],
    ['--cgroupns=host'],
    ['--cgroup-parent', '/system.slice'],
    ['--runtime', 'runc'],
    ['--runtime=sysbox-runc'],
    ['--security-opt', 'seccomp=unconfined'],
    ['--security-opt=seccomp:unconfined'],
    ['--security-opt', 'apparmor=unconfined'],
    ['--security-opt', 'apparmor:unconfined'],
    ['--security-opt', 'label=disable'],
    ['--security-opt', 'label:disable'],
    ['--security-opt', 'systempaths=unconfined'],
    ['--security-opt', 'no-new-privileges:false'],
    ['--add-host', 'host.docker.internal:host-gateway'],
    ['--add-host=x:1.2.3.4'],
    ['--group-add', '0'],
    ['--group-add=docker'],
    ['--add-host', 'foo:host-gateway'],
    ['--add-host', 'pg:169.254.169.254'],
    ['--add-host', 'pg:8.8.8.8'],
    ['--add-host', 'pg:host-gateway'],
    ['--add-host', 'pg:0.0.0.0'],
    ['--add-host', 'pg:172.32.0.1'],
    ['--add-host', 'pg:172.15.255.254'],
    ['--add-host', 'pg:192.169.0.1'],
    ['--add-host', 'pg:127.0.0.2'],
    ['--add-host', 'pg:010.0.0.1'],
    ['--add-host', 'pg:10.1'],
    ['--add-host', 'pg:fe80::1'],
    ['--add-host', 'pg:::1'],
    ['--add-host', 'pg=172.18.0.9'],
    ['--add-host', '-pg:172.18.0.9'],
    ['--add-host', ':172.18.0.9'],
    ['--userns', 'keep-id:uid=0,gid=0'],
    ['--mount', 'type=volume,source=v,target=/d,relabel=private'],
    ['--sysctl', 'net.ipv4.ip_forward=1'],
    ['--sysctl=kernel.shm_rmid_forced=1'],
    ['--device', '/dev/sda'],
    ['--device=/dev/kvm'],
    ['--device-cgroup-rule', 'a *:* rwm'],
    ['--device-cgroup-rule=c 1:3 mr'],
    ['--gpus', 'all'],
    ['--gpus=all'],
    ['-p', '8080:80'],
    ['-p8080:80'],
    ['--publish', '80'],
    ['--publish=127.0.0.1:80:80'],
    // A fork is reached through its run's `fork.sock`: not even an ephemeral loopback port is ever published.
    ['--publish', '127.0.0.1:0:3000'],
    ['--publish', '[::1]:0:3000'],
    ['-P'],
    ['--publish-all'],
    ['-itp', '80:80'],
    ['--pid', 'host'],
    ['--ipc=host'],
    ['--uts', 'host'],
    ['--userns', 'host'],
    ['--cap-add', 'SYS_ADMIN'],
    ['--cap-add=ALL'],
    ['--cap-drop', 'NET_RAW'],
    ['--env-file', '/etc/environment'],
    ['-e', 'HOME'],
    ['--restart', 'always'],
    ['--log-driver', 'syslog'],
    ['--log-opt', 'max-size=1m'],
    ['--pids-limit', '-1'],
    ['--pull', 'always'],
    ['--read-only=yes'],
    ['--user', '0'],
    ['--user', '0:0'],
    ['--user', '00:1000'],
    ['--user', '1000:0'],
    ['--user=root'],
    ['-u', '0:1000'],
    ['-u0:1000'],
    ['-u=0:0'],
    ['-v', '/var/run/docker.sock:/var/run/docker.sock'],
    ['--volume=/run/docker.sock:/s'],
    ['-v/var/run/docker.sock:/s'],
    ['-v', '/var/run:/r'],
    ['-v', '/run:/r'],
    ['-v', '/:/host'],
    ['-v', '/var:/v'],
    ['-v', '/run/user/1000:/x'],
    ['-v', '/home/lab/.docker/run/docker.sock:/s'],
    ['-v', '/run/podman/podman.sock:/s:ro'],
    ['-v', '/var/run/../run/docker.sock:/s'],
    ['-v', 'relative/dir:/s'],
    ['-v', 'named:/data:rshared'],
    ['--mount', 'type=bind,source=/var/run/docker.sock,target=/s'],
    ['--mount=type=bind,src=/run/user/1000,target=/s'],
    ['--mount', 'type=bind,source=/,target=/host,readonly'],
    ['--mount', 'type=bind,source=/home/lab/.docker,target=/cfg'],
    ['--mount', 'type=bind,target=/s'],
    ['--mount', 'type=Bind,source=/var/run/docker.sock,target=/s'],
    ['--mount', 'type=volume,source=v,target=/d,volume-driver=local'],
    ['--mount', 'type=volume,source=v,target=/d,volume-opt=type=none,volume-opt=device=/'],
    ['--mount', 'type=bind,source=/srv/x,target=/x,bind-propagation=rshared'],
    ['--mount', 'type=npipe,source=x,target=/x'],
    ['--mount', 'type=bind,source=/srv/a,source=/var/run/docker.sock,target=/x'],
    ['--mount', 'type=bind,"source=/var/run/docker.sock",target=/x'],
    ['--some-future-flag'],
    ['--some-future-flag=1'],
    ['-Z'],
  ]

  for (const extra of forbidden) {
    test(`run and create reject ${extra.join(' ')}`, () => {
      rejects('run', withFlags(labRunArgs(), extra))
      rejects('create', withFlags(['create', ...labRunArgs().slice(2)], extra))
      rejects('container', withFlags(['container', ...labRunArgs()], extra))
    })
  }

  test('missing hardening flags fail as missing_required', () => {
    const base = labRunArgs()
    rejects('run', withoutFlag(base, '--cap-drop'), 'lab', /missing_required.*cap-drop/)
    rejects(
      'run',
      withoutFlag(base, '--security-opt'),
      'lab',
      /missing_required.*no-new-privileges/,
    )
    rejects('run', withoutFlag(base, '--user'), 'lab', /missing_required.*--user/)
    rejects('run', withoutFlag(base, '--network'), 'lab', /missing_required.*--network/)
    const undriven = undrivenRunArgs()
    rejects('run', undriven, 'relay', /missing_required.*log-driver none/)
    rejects('run', withFlags(undriven, ['--log-driver', 'json-file']), 'relay', /forbidden_value/)
    rejects('run', [
      'run',
      '--network',
      'none',
      '-u',
      '1000:1000',
      '--cap-drop',
      'ALL',
      '--security-opt',
      'no-new-privileges',
    ])
  })

  test('every run and create names its log driver, in each role and spelling of the verb', () => {
    const undriven = undrivenRunArgs()
    const missing = /missing_required.*explicit --log-driver/
    for (const role of ['lab', 'worker'] as const) {
      rejects('run', undriven, role, missing)
      rejects('container', ['container', ...undriven], role, missing)
      const create = ['create', ...undriven.slice(2)]
      rejects('create', create, role, missing)
      rejects('container', ['container', ...create], role, missing)
      admits('create', withFlags(create, ['--log-driver', 'none']), role)
      for (const driver of ['none', 'json-file'])
        admits('run', withFlags(undriven, ['--log-driver', driver]), role)
    }
    // Naming it for the container's own command names none for the engine.
    rejects('run', [...undriven, '--log-driver', 'none'], 'lab', missing)
  })

  test('every helper that prints what it reads is unlogged; the volume reader admits nothing else', () => {
    const reader = volumeReaderArgv(
      { volume: 'app-1_data', mountedAt: '/kovo-from', entry: '.' },
      { image: IMAGE, name: 'kovo-lab-volread-1', labels: [], reader: { kind: 'root' } },
    )
    const probe = seededRootProbeArgv({ user: '1000:1000', seed: { image: IMAGE, dir: '/data' } })
    const sqlite = sqliteClientArgv(
      { engine: 'sqlite', container: 'app-a', file: '/data/app.db' },
      { kind: 'helper_container', user: '1000:1000' },
      'select 1',
      'read',
    )
    for (const argv of [reader, probe, sqlite]) {
      admits('run', argv)
      assert.equal(argv[argv.indexOf('--log-driver') + 1], 'none')
      rejects('run', withoutFlag(argv, '--log-driver'))
    }
    rejects('run', reader.with(reader.indexOf('--log-driver') + 1, 'json-file'))
  })

  test('flags after the image are the container command, not engine flags', () => {
    admits('run', [...labRunArgs(), '--privileged', '-p', '80'])
  })
})

describe('SANDBOX-RULE argv monitor: rejected verbs and per-verb grammars', () => {
  test('exec as uid 0 or privileged is rejected in every spelling', () => {
    for (const argv of [
      ['exec', '-u', '0', 'c', 'id'],
      ['exec', '-u0', 'c', 'id'],
      ['exec', '-u', '0:1000', 'c', 'id'],
      ['exec', '--user=0', 'c', 'id'],
      ['exec', '--user', 'root', 'c', 'id'],
      ['exec', '-itu0', 'c', 'sh'],
      ['exec', '--privileged', 'c', 'id'],
      ['exec', '--privileged=true', 'c', 'id'],
      ['exec', '-e', 'PATH', 'c', 'id'],
      ['exec', 'c'],
    ]) {
      rejects('exec', argv)
      rejects('container', ['container', ...argv])
    }
  })

  test('the S_0 freeze verbs take full container ids only, and commit never drops the pause', () => {
    const id = 'ab'.repeat(32)
    const image = `kovo-lab-s0:${'0f'.repeat(12)}`
    for (const argv of [
      ['pause', id, 'cd'.repeat(32)],
      ['unpause', id],
      ['diff', id],
      ['commit', '--pause=false', id, image],
    ])
      assert.equal(assertSandboxRuleArgv(argv, 'lab'), argv[0])
    const refused: [SandboxRuleVerb, string[]][] = [
      ['pause', ['pause']],
      ['pause', ['pause', 'app-a-kv']],
      ['pause', ['pause', id, id.slice(0, 12)]],
      ['unpause', ['unpause', 'app-a-kv']],
      ['diff', ['diff', id, id]],
      ['commit', ['commit', id, image]],
      ['commit', ['commit', '--pause', id, image]],
      ['commit', ['commit', '--pause=true', id, image]],
      ['commit', ['commit', '--pause=false', '--pause=true', id, image]],
      ['commit', ['commit', '--pause=false', id]],
      ['commit', ['commit', '--pause=false', id, 'node:24-bookworm-slim']],
      ['commit', ['commit', '--pause=false', 'app-a-kv', image]],
      ['commit', ['commit', '--pause=false', id, image, 'more']],
    ]
    for (const [verb, argv] of refused) rejects(verb, argv, 'lab', /forbidden_value/)
    rejects('commit', ['commit', '--pause=false', '--message', 'x', id, image], 'lab', /flag_not/)
    for (const role of ['relay', 'worker'] as const)
      rejects('pause', ['pause', id], role, /forbidden_value/)
    for (const verb of ['pause', 'unpause', 'commit'])
      rejects('container', ['container', verb, id], 'lab', /unknown_verb/)
  })

  test('cp, commit, unknown verbs and sub-verbs are rejected', () => {
    const unknown = (verb: string): SandboxRuleVerb => verb as SandboxRuleVerb
    // Only out of a container, only as an archive on stdout, and only for the lab.
    for (const words of [
      ['c:/etc/shadow', '/tmp/x'],
      ['/etc/shadow', '-'],
      ['-', 'c:/tmp'],
      ['c:relative', '-'],
      ['c:/data', '-', 'more'],
      ['c:/data'],
    ])
      rejects('cp', ['cp', ...words], 'lab', /forbidden_value/)
    rejects('cp', ['cp', '-a', 'c:/data', '-'], 'lab', /flag_not_allowlisted/)
    for (const role of ['relay', 'worker'] as const)
      rejects('cp', ['cp', 'c:/data', '-'], role, /forbidden_value/)
    rejects(
      'commit',
      ['commit', '--change', 'USER root', 'c', 'img'],
      'lab',
      /flag_not_allowlisted/,
    )
    rejects(unknown('system'), ['system', 'prune', '-af'], 'lab', /unknown_verb/)
    rejects('container', ['container', 'cp', 'c:/etc/shadow', '/tmp/x'], 'lab', /unknown_verb/)
    rejects('container', ['container', 'commit', '--change', 'USER 0', 'c'], 'lab', /unknown_verb/)
    rejects('image', ['image', 'import', 'https://example.test/rootfs.tar'], 'lab', /unknown_verb/)
    // `image load` has no production producer, so the sub-verb is not in the grammar at all.
    rejects('image', ['image', 'load'], 'lab', /unknown_verb/)
    rejects('image', ['image', 'load', '-i', '/tmp/x.tar'], 'lab', /unknown_verb/)
    rejects('volume', ['volume', 'prune', '-f'], 'lab', /unknown_verb/)
    rejects('network', ['network'], 'lab', /unknown_verb/)
  })

  test('global options other than --config are rejected', () => {
    rejects(
      'run',
      ['--host', 'tcp://10.0.0.1:2375', ...labRunArgs()],
      'lab',
      /global option --host/,
    )
    rejects('run', ['-H', 'tcp://10.0.0.1:2375', ...labRunArgs()], 'lab', /global option -H/)
    rejects('run', ['--context=remote', ...labRunArgs()], 'lab', /global option --context/)
    rejects('build', ['--config'], 'lab', /malformed/)
  })

  test('volume create rejects driver options in every spelling', () => {
    for (const argv of [
      ['volume', 'create', '-o', 'type=none', 'v'],
      ['volume', 'create', '--opt', 'device=/', 'v'],
      ['volume', 'create', '--opt=o=bind', 'v'],
      ['volume', 'create', '-otype=none', 'v'],
      ['volume', 'create', 'v', '-o', 'device=/'],
      ['volume', 'create', '--driver', 'local', 'v'],
      ['volume', 'create', '-d', 'local', 'v'],
      ['volume', 'create', '--driver=nfs', 'v'],
    ]) {
      rejects('volume', argv, 'lab', /flag_not_allowlisted/)
    }
  })

  test('build rejects output, contexts, entitlements, secrets, ssh and networked builds', () => {
    const base = ['build', '--pull=false', '--network', 'none', '-t', 'img', '/home/lab/repo']
    for (const extra of [
      ['--output', 'type=local,dest=/'],
      ['-o', '/'],
      ['--output=type=tar,dest=/tmp/x'],
      ['--build-context', 'host=/'],
      ['--build-context=x=docker-image://alpine'],
      ['--allow', 'network.host'],
      ['--allow=security.insecure'],
      ['--secret', 'id=x,src=/etc/shadow'],
      ['--secret=id=x,src=/root/.ssh/id_rsa'],
      ['--ssh', 'default'],
      ['--ssh=default=/run/user/1000/ssh-agent'],
      ['--build-arg', 'X=1'],
    ]) {
      rejects(
        'build',
        [...base.slice(0, -1), ...extra, base.at(-1) ?? ''],
        'lab',
        /flag_not_allowlisted/,
      )
    }
    rejects('build', ['build', '--network', 'host', '/home/lab/repo'], 'lab', /forbidden_value/)
    rejects('build', ['build', '--network=default', '/home/lab/repo'], 'lab', /forbidden_value/)
    rejects('build', ['build', '/home/lab/repo'], 'lab', /missing_required/)
    rejects(
      'build',
      ['build', '--network', 'none', 'https://example.test/repo.git'],
      'lab',
      /forbidden_value/,
    )
    rejects('build', ['build', '--network', 'none', '-'], 'lab')
  })

  test('network create requires an internal plain bridge', () => {
    rejects('network', ['network', 'create', 'n'], 'lab', /missing_required.*--internal/)
    rejects('network', ['network', 'create', '--internal=false', 'n'], 'lab', /missing_required/)
    rejects(
      'network',
      ['network', 'create', '--internal', '--driver', 'macvlan', 'n'],
      'lab',
      /forbidden_value/,
    )
    rejects(
      'network',
      ['network', 'create', '--internal', '-d', 'host', 'n'],
      'lab',
      /forbidden_value/,
    )
    rejects(
      'network',
      ['network', 'create', '--internal', '-o', 'parent=eth0', 'n'],
      'lab',
      /forbidden_value/,
    )
    rejects(
      'network',
      ['network', 'create', '--internal', '--attachable', 'n'],
      'lab',
      /flag_not_allowlisted/,
    )
  })

  test('lifecycle verbs reject unknown flags, including after positionals', () => {
    rejects('rm', ['rm', 'c', '--privileged'], 'lab', /flag_not_allowlisted/)
    rejects('start', ['start', '--checkpoint', 'x', 'c'], 'lab', /flag_not_allowlisted/)
    rejects('inspect', ['inspect', '--type', 'plugin', 'x'], 'lab', /forbidden_value/)
    rejects('pull', ['pull', '--platform', 'linux/amd64', IMAGE], 'lab', /flag_not_allowlisted/)
    rejects('pull', ['pull', IMAGE, 'second'], 'lab', /malformed/)
    rejects('stop', ['stop', '-t', '-1', 'c'], 'lab', /forbidden_value/)
    rejects('rm', ['rm'], 'lab', /missing_required/)
  })
})

describe('ContainerEngineRunner spawn choke point', () => {
  const shimDir = mkdtempSync(join(tmpdir(), 'kovo-sandbox-rule-shim-'))
  const marker = join(shimDir, 'spawned')
  writeFileSync(
    join(shimDir, 'docker'),
    [
      '#!/bin/sh',
      `printf 'spawned' > '${marker}'`,
      'if [ "$2" = "fail-me" ]; then printf "no such object" >&2; exit 3; fi',
      'if [ "$2" = "hang-me" ]; then PATH=/usr/bin:/bin exec sleep 30; fi',
      'printf "%s|" "$@"',
      '',
    ].join('\n'),
  )
  chmodSync(join(shimDir, 'docker'), 0o755)
  const allowlistChecked = channel('lab.sandbox_rule.allowlist_checked')
  const counts: unknown[] = []
  const count = (message: unknown) => counts.push(message)
  const originalEnv = { PATH: process.env.PATH, DOCKER_HOST: process.env.DOCKER_HOST }

  before(() => {
    process.env.PATH = shimDir
    process.env.DOCKER_HOST = 'unix:///run/kovo-test/docker.sock'
    allowlistChecked.subscribe(count)
  })
  after(() => {
    for (const [name, value] of Object.entries(originalEnv)) {
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
    allowlistChecked.unsubscribe(count)
    rmSync(shimDir, { recursive: true, force: true })
  })

  test('the production runner forwards admitted argv and counts it', async () => {
    const argv = ['inspect', '-f', '{{.Id}}', 'kovo-lab-app-abc']
    assert.equal(await runDocker(argv, AbortSignal.timeout(4_000)), `${argv.join('|')}|`)
    assert.deepEqual(counts.splice(0), [{ by: 1, verb: 'inspect' }])
    assert.equal(existsSync(marker), true)
  })

  test('the production runner refuses unsafe argv and relay argv that leaves logging enabled', async () => {
    rmSync(marker, { force: true })
    await assert.rejects(
      runDocker(withFlags(labRunArgs(), ['--privileged'])),
      /SANDBOX-RULE violation \[flag_not_allowlisted\] run: --privileged/,
    )
    await assert.rejects(
      runDocker(undrivenRunArgs(), undefined, 'relay'),
      /missing_required.*log-driver none/,
    )
    assert.equal(counts.length, 0)
    assert.equal(existsSync(marker), false)
  })

  test('exit-time cleanup validates and counts through the same runner', () => {
    const argv = ['ps', '-aq', '--filter', 'label=dev.kovo.lab=1']
    assert.equal(spawnDockerSync(argv), `${argv.join('|')}|`)
    assert.deepEqual(counts.splice(0), [{ by: 1, verb: 'ps' }])
    assert.equal(existsSync(marker), true)

    rmSync(marker, { force: true })
    assert.equal(spawnDockerSync(['ps', '--some-future-flag']), '')
    assert.equal(existsSync(marker), false)
    assert.equal(counts.length, 0)
  })

  test('engine failures surface stderr; non-Unix endpoints and aborted signals fail closed', async () => {
    await assert.rejects(
      runDocker(['inspect', 'fail-me'], AbortSignal.timeout(4_000)),
      /Docker command failed \(inspect\): no such object/,
    )
    rmSync(marker, { force: true })
    const localHost = process.env.DOCKER_HOST
    process.env.DOCKER_HOST = 'tcp://10.0.0.1:2375'
    try {
      await assert.rejects(runDocker(['inspect', 'c']), /requires a local Docker Unix socket/)
    } finally {
      process.env.DOCKER_HOST = localHost
    }
    const aborted = AbortSignal.abort(new Error('caller aborted'))
    await assert.rejects(runDocker(['inspect', 'c'], aborted), /caller aborted/)
    assert.equal(existsSync(marker), false)
    assert.deepEqual(counts.splice(0), [{ by: 1, verb: 'inspect' }])
  })

  // Hang bound: the hang-me engine stub sleeps 30 s.
  test(
    'aborting a running engine command kills its process group and rejects with the abort reason',
    { timeout: 20_000 },
    async () => {
      const controller = new AbortController()
      const started = Date.now()
      const pending = runDocker(['inspect', 'hang-me'], controller.signal)
      setTimeout(() => controller.abort(new Error('lab teardown')), 100)
      await assert.rejects(pending, /lab teardown/)
      checkPerfBudget({
        file: import.meta.filename,
        name: 'aborted-engine-cli-reaped',
        ms: Date.now() - started,
        budgetMs: 4_000,
      })
    },
  )
})
