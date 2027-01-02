/**
 * A compose service directive the parser admits either reaches the lab container or is refused by name; it is never
 * silently dropped. Runs the real parse, lowering and `LabRunner` launch; only the container engine is faked, and it
 * checks every argv against the SANDBOX-RULE grammar.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { LabRunner } from '../src/server/lab-runner.ts'
import { resolveLabStackServices } from '../src/server/lab-proxy.ts'
import { newLabLaunchProfile } from '../src/server/runtime/lab/lab-launch-profile.ts'
import type { LabConfig } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import type {
  LaunchLabServiceParams,
  LaunchedLabService,
} from '../src/server/runtime/lab/lab-runner-types.ts'
import type { LabRunId } from '../src/server/runtime/lab/lab-run-id.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-compose-directives-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

class LaunchProbe extends LabRunner {
  launch(params: Omit<LaunchLabServiceParams, 'profile'>): Promise<LaunchedLabService> {
    const profile = newLabLaunchProfile({ fsSentinelMount: undefined, bootOrigins: new Map() })
    return this.launchServiceContainer({ ...params, profile })
  }
}

/** The `docker run` argv of the primary service of a stack. */
async function runArgv(stack: {
  composeYaml?: string
  labConfig?: LabConfig
}): Promise<readonly string[]> {
  const labConfig = stack.labConfig ?? {}
  const { primaryService: service } = resolveLabStackServices({ ...stack, labConfig })
  const runs: string[][] = []
  const docker = async (args: string[]): Promise<string> => {
    assertSandboxRuleArgv(args, 'lab')
    if (args[0] === 'run') runs.push(args)
    if (args[0] === 'inspect' && args.includes('{{.Id}}')) return 'a'.repeat(64)
    return args[0] === 'inspect' ? '172.18.0.5' : ''
  }
  const stateDir = join(scratch, 'state')
  const runner = new LaunchProbe({ listSqliteFiles: noSqliteSearch, docker, stateDir, env: {} })
  const sanitizedRepoDir = mkdtempSync(join(scratch, 'repo-'))
  await runner.launch({
    ...{ runId: 'run-directives' as LabRunId, networkName: 'kovo-lab-net', sanitizedRepoDir },
    ...{ service, labConfig, isPrimary: true },
  })
  const [run] = runs
  assert.ok(run, 'a docker run was issued')
  return run
}

const app = (...directives: string[]): string =>
  ['services:', '  app:', '    image: node:24', '    command: npm start']
    .concat(directives.map(line => `    ${line}`))
    .join('\n')

/** What follows every occurrence of `flag`. */
const valuesOf = (argv: readonly string[], flag: string): string[] =>
  argv.flatMap((arg, i) => (argv[i - 1] === flag ? [arg] : []))

test('working_dir is the working directory of the launched container', async () => {
  const argv = await runArgv({ composeYaml: app('working_dir: /srv/app') })
  assert.deepEqual(valuesOf(argv, '--workdir'), ['/srv/app'])
  assert.ok(
    !(await runArgv({ composeYaml: app() })).includes('--workdir'),
    'else the image WORKDIR',
  )
})

for (const [directive, flag, value] of [
  ['cpus: 1.5', '--cpus', '1.50'],
  ['pids_limit: 300', '--pids-limit', '300'],
  ['hostname: app-a', '--hostname', 'app-a'],
  ['container_name: app-a', '--network-alias', 'app-a'],
] as const)
  test(`"${directive}" reaches the container`, async () => {
    assert.ok(valuesOf(await runArgv({ composeYaml: app(directive) }), flag).includes(value))
  })

test('"init: true" reaches the container, and "init: false" is the default', async () => {
  assert.ok((await runArgv({ composeYaml: app('init: true') })).includes('--init'))
  assert.ok(!(await runArgv({ composeYaml: app('init: false') })).includes('--init'))
})

for (const directive of [
  ...['shm_size: 1g', 'platform: linux/arm64', 'tty: true', 'stdin_open: true'],
  ...['ulimits: { nofile: 1024 }', 'oom_score_adj: 100', 'memswap_limit: 2g', 'dns: 10.0.0.1'],
  ...['dns_search: corp.test', 'domainname: corp.test', 'mac_address: "02:42:ac:11:00:02"'],
])
  test(`"${directive}" is refused by name`, async () => {
    const key = directive.slice(0, directive.indexOf(':'))
    await assert.rejects(runArgv({ composeYaml: app(directive) }), new RegExp(`"${key}" rejected`))
  })

test('a directive the lab decides itself, or one that only restates the default, still boots', async () => {
  const image = (argv: readonly string[]) => argv.slice(argv.indexOf('--') + 1)
  const plain = image(await runArgv({ composeYaml: app() }))
  for (const directive of [
    ...['restart: unless-stopped', 'labels: { a: b }', 'stop_grace_period: 5s', 'cap_drop: [ALL]'],
    ...['logging: { driver: json-file }', 'read_only: true', 'tty: false', 'stdin_open: false'],
  ])
    assert.deepEqual(image(await runArgv({ composeYaml: app(directive) })), plain, directive)
})

for (const [refusal, ...directives] of [
  ['"working_dir" rejected', 'working_dir: srv/app'],
  ['"hostname" rejected', 'hostname: "bad name"'],
  ['"init" rejected', 'init: 1'],
  ['"container_name" rejected', 'container_name: App.Web'],
  ['"cpus" rejected', 'cpus: 0'],
  ['"pids_limit" rejected', 'pids_limit: -1'],
  ['conflicts with cpus 1', 'cpus: 1', 'deploy: { resources: { limits: { cpus: "2" } } }'],
  [
    'conflicts with pids_limit 9',
    'pids_limit: 9',
    'deploy: { resources: { limits: { pids: 8 } } }',
  ],
] as const)
  test(`${directives.join(' + ')} is refused`, async () => {
    await assert.rejects(runArgv({ composeYaml: app(...directives) }), new RegExp(refusal))
  })

test('an explicit labConfig service keeps its working directory, host name and init', async () => {
  const service = {
    name: 'app',
    image: 'node:24',
    workingDir: '/srv/app',
    hostname: 'app-a',
    init: true,
  }
  const argv = await runArgv({ labConfig: { services: [service] } })
  assert.deepEqual(valuesOf(argv, '--workdir'), ['/srv/app'])
  assert.deepEqual(valuesOf(argv, '--hostname'), ['app-a'])
  assert.ok(argv.includes('--init'))
})
