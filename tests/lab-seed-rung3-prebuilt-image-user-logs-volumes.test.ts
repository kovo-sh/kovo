/**
 * Lab stack seams for pre-built OSS application images: a compose service with its own `image:` keeps the image CMD /
 * WORKDIR / filesystem (the staged repo is never bind-mounted over `/app`), the container runs as the non-root user the
 * operator, compose or image declares (root and names fall back to `65534:65534`), and stack-private volumes may sit
 * at an `/etc/<app>` config dir while system files, engine sockets and host binds stay rejected. Every Docker argv is
 * checked against the SANDBOX-RULE grammar.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { newRun } from '../src/domain.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { parseAndSanitizeComposeYaml } from '../src/server/lab-proxy.ts'
import type { LabConfig, LabServiceSpec } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import type {
  LaunchLabServiceParams,
  LaunchedLabService,
} from '../src/server/runtime/lab/lab-runner-types.ts'
import { resolveLabServiceUser } from '../src/server/runtime/lab/lab-service-launch.ts'
import { newLabLaunchProfile } from '../src/server/runtime/lab/lab-launch-profile.ts'
import type { LabRunId } from '../src/server/runtime/lab/lab-run-id.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-lab-prebuilt-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const GITAPP = 'gitapp/gitapp:1.22-rootless'

/** Exposes the protected launch so the real wiring (source plan → user → provision → run) runs end to end. */
class LaunchProbe extends LabRunner {
  launch(params: Omit<LaunchLabServiceParams, 'profile'>): Promise<LaunchedLabService> {
    const profile = newLabLaunchProfile({ fsSentinelMount: undefined, bootOrigins: new Map() })
    return this.launchServiceContainer({ ...params, profile })
  }
}

/** A SANDBOX-RULE-checked fake engine answering `image inspect` with `imageUser` and a healthy container. */
function fakeEngine(imageUser: string) {
  const calls: string[][] = []
  const docker = async (args: string[]): Promise<string> => {
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n' // ONBUILD veto: local base, no triggers
    assertSandboxRuleArgv(args, 'lab')
    calls.push(args)
    if (args[0] === 'image' && args[1] === 'inspect') return `${imageUser}\n`
    if (args[0] === 'inspect' && args.includes('{{.ID}}')) return 'a'.repeat(64)
    if (args[0] === 'inspect') return '172.18.0.5'
    return ''
  }
  const runArgv = (): string[] => {
    const run = calls.find(args => args[0] === 'run')
    assert.ok(run, 'a docker run was issued')
    return run
  }
  return { docker, calls, runArgv }
}

async function launch(input: {
  readonly service: LabServiceSpec
  readonly labConfig?: LabConfig
  readonly imageUser?: string
  readonly env?: NodeJS.ProcessEnv
}) {
  const engine = fakeEngine(input.imageUser ?? '')
  const runner = new LaunchProbe({
    listSqliteFiles: noSqliteSearch,
    docker: engine.docker,
    stateDir: join(scratch, 'state'),
    env: input.env ?? {},
  })
  const repo = mkdtempSync(join(scratch, 'repo-'))
  await runner.launch({
    runId: 'run-prebuilt' as LabRunId,
    networkName: 'kovo-lab-net',
    sanitizedRepoDir: repo,
    service: input.service,
    labConfig: input.labConfig ?? {},
    isPrimary: true,
  })
  const run = engine.runArgv()
  return {
    ...engine,
    run,
    repo,
    user: run[run.indexOf('--user') + 1],
    tail: run.slice(run.indexOf('--') + 1),
  }
}

describe('pre-built application images', () => {
  it('keep the image CMD and filesystem when compose omits command:', async () => {
    const { run, tail } = await launch({
      service: { name: 'app', image: GITAPP, internalPort: 3000 },
    })
    assert.deepEqual(tail, [GITAPP], 'no inferred start command overrides the image CMD')
    assert.ok(
      !run.some(arg => arg.includes('target=/app')),
      'the repo is not bind-mounted over /app',
    )
    assert.ok(!run.includes('--workdir'), 'the image WORKDIR is kept')
  })

  it('run an explicit compose command without the repo mount', async () => {
    const { run, tail } = await launch({
      service: { name: 'app', image: GITAPP, command: ['gitapp', 'web'], internalPort: 3000 },
    })
    assert.deepEqual(tail, [GITAPP, 'gitapp', 'web'])
    assert.ok(!run.some(arg => arg.includes('target=/app')))
  })

  it('still launch the staged repo on the labConfig runtime image (air-gapped overlay, never a bind)', async () => {
    const labConfig: LabConfig = { image: 'node:22-slim', startCommand: 'npm start' }
    const { run, tail, repo, calls } = await launch({
      service: {
        name: 'app',
        image: 'node:22-slim',
        startCommand: 'npm start',
        internalPort: 8080,
      },
      labConfig,
    })
    const [overlayTag, ...command] = tail
    assert.match(overlayTag ?? '', /^kovo-lab-img-app-[a-f0-9]{10}:local$/)
    assert.deepEqual(command, ['sh', '-c', 'npm start'])
    const build = calls.find(args => args.includes('build'))
    assert.ok(build, 'the staged repo is baked into a run-scoped overlay image')
    assert.equal(build[build.indexOf('--network') + 1], 'none')
    assert.equal(build[build.indexOf('-t') + 1], overlayTag)
    assert.equal(build.at(-1), repo)
    assert.ok(!run.some(arg => arg.includes('target=/app')), 'the repo is never bind-mounted')
  })
})

describe('lab service user precedence', () => {
  it('honours a non-root image Config.User and a non-root compose user over it', async () => {
    const fromImage = await launch({
      service: { name: 'app', image: GITAPP },
      imageUser: '1000:1000',
    })
    assert.equal(fromImage.user, '1000:1000')
    assert.ok(
      fromImage.calls.some(
        args => args.join(' ') === `image inspect --format {{.Config.User}} ${GITAPP}`,
      ),
    )

    const fromCompose = await launch({
      service: { name: 'app', image: GITAPP, user: '1001:1002' },
      imageUser: '1000:1000',
    })
    assert.equal(fromCompose.user, '1001:1002')
    assert.ok(
      !fromCompose.calls.some(args => args[0] === 'image'),
      'a compose user needs no image inspect',
    )

    const bareUid = await launch({ service: { name: 'app', image: GITAPP }, imageUser: '1000' })
    assert.equal(
      bareUid.user,
      '1000:65534',
      'a bare uid runs with the unprivileged gid, never gid 0',
    )
  })

  it('lets an explicit KOVO_LAB_USER override win', async () => {
    const { user } = await launch({
      service: { name: 'app', image: GITAPP, user: '1001:1001' },
      imageUser: '1000:1000',
      env: { KOVO_LAB_USER: '2000:2000' },
    })
    assert.equal(user, '2000:2000')
  })

  it('keeps the owner uid of a non-root user in group 0 and drops only the root group', async () => {
    for (const declared of ['1001:0', '1001:00', '1001:root']) {
      const fromImage = await launch({
        service: { name: 'app', image: GITAPP },
        imageUser: declared,
      })
      assert.equal(fromImage.user, '1001:65534', `image Config.User ${declared}`)
      const [service] = parseAndSanitizeComposeYaml(
        `services:\n  app:\n    image: ${GITAPP}\n    user: "${declared}"\n`,
      )
      assert.ok(service)
      const fromCompose = await launch({ service, imageUser: '1000:1000' })
      assert.equal(fromCompose.user, '1001:65534', `compose user ${declared}`)
    }
  })

  it('falls back to 65534:65534 for root, empty and non-numeric declarations', async () => {
    for (const imageUser of ['', 'root', '0:0', '0', '0:1000', 'root:root', 'git', 'git:git']) {
      const { user } = await launch({ service: { name: 'app', image: GITAPP }, imageUser })
      assert.equal(user, '65534:65534', `image Config.User ${JSON.stringify(imageUser)}`)
    }
    const rootCompose = await launch({
      service: { name: 'app', image: GITAPP, user: '0:0' },
      imageUser: '1000:1000',
    })
    assert.equal(
      rootCompose.user,
      '65534:65534',
      'a root compose user never falls through to the image user',
    )
    assert.throws(
      () =>
        parseAndSanitizeComposeYaml(`services:\n  app:\n    image: ${GITAPP}\n    user: "0:0"\n`),
      /Forbidden root user/,
    )
    assert.deepEqual(
      parseAndSanitizeComposeYaml(
        `services:\n  app:\n    image: ${GITAPP}\n    user: "1000:1000"\n`,
      )[0]?.user,
      '1000:1000',
    )
  })

  it('records the resolved source and refused declarations as a run event', async t => {
    const store = openPrimedStore(mkdtempSync(join(scratch, 'store-')))
    t.after(() => store.close())
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'app-a prebuilt image',
      seeds: ['https://app-a.example.test'],
    })
    const { id: runId } = store.createRun(
      newRun.parse({
        requestId: randomUUID(),
        projectId: project.id,
        goal: 'Resolve the pre-built image service user',
        capabilityTier: 2,
      }),
    )
    const user = await resolveLabServiceUser({
      docker: async () => 'git\n',
      env: {},
      service: { name: 'app', image: GITAPP },
      imageName: GITAPP,
      signal: undefined,
      storage: store,
      runId,
    })
    assert.equal(user, '65534:65534')
    const events = store
      .eventsAfter(runId, 0)
      .filter(e => e.kind.startsWith('lab.'))
      .map(({ kind, detail }) => ({ kind, detail }))
    assert.deepEqual(events, [
      {
        kind: 'lab.service_user_resolved',
        detail: {
          service: 'app',
          user: '65534:65534',
          source: 'unprivileged_fallback',
          refused: ['image Config.User "git" is not a numeric uid[:gid]'],
        },
      },
    ])
  })
})

describe('stack-private named volumes for non-root app images', () => {
  const compose = (volumes: string): string =>
    `services:\n  app:\n    image: ${GITAPP}\n    volumes:\n${volumes}`

  it('admit /etc/<app> config dirs while system files, sockets and host binds stay rejected', () => {
    const [service] = parseAndSanitizeComposeYaml(
      compose('      - gitapp-data:/var/lib/gitapp\n      - gitapp-config:/etc/gitapp\n'),
    )
    assert.deepEqual(service?.namedVolumes, [
      { name: 'gitapp-data', target: '/var/lib/gitapp', readOnly: false },
      { name: 'gitapp-config', target: '/etc/gitapp', readOnly: false },
    ])
    for (const entry of [
      'cfg:/etc',
      'cfg:/etc/passwd',
      'cfg:/etc/shadow',
      'cfg:/etc/hosts',
      'cfg:/etc/resolv.conf',
      'cfg:/var/run/docker.sock',
      'cfg:/proc/x',
      'cfg:/sys/x',
      'cfg:/dev/x',
      'cfg:/',
    ]) {
      assert.throws(
        () => parseAndSanitizeComposeYaml(compose(`      - ${entry}\n`)),
        /volume target/,
        entry,
      )
    }
    assert.throws(
      () => parseAndSanitizeComposeYaml(compose('      - /srv/gitapp:/etc/gitapp\n')),
      /no host bind mounts/,
    )
  })

  it('mount fresh volumes as the image-declared non-root user so they inherit its ownership', async () => {
    const { run, user, calls } = await launch({
      service: {
        name: 'app',
        image: GITAPP,
        namedVolumes: [
          { name: 'gitapp-data', target: '/var/lib/gitapp', readOnly: false },
          { name: 'gitapp-config', target: '/etc/gitapp', readOnly: false },
        ],
      },
      imageUser: '1000:1000',
    })
    assert.equal(user, '1000:1000')
    const mounts = run.filter(arg => arg.startsWith('type=volume,'))
    assert.equal(mounts.length, 2)
    for (const [index, target] of ['/var/lib/gitapp', '/etc/gitapp'].entries()) {
      // No `volume-nocopy`: the engine seeds each empty volume with the image's ownership of `target` (1000:1000).
      const mount = mounts[index] ?? ''
      assert.ok(
        mount.startsWith('type=volume,source=kovo-lab-vol-') && mount.endsWith(`,target=${target}`),
        mount,
      )
    }
    const order = calls.map(args => args.slice(0, 2).join(' '))
    assert.ok(order.indexOf('image inspect') < order.indexOf('volume create'))
    for (const flag of ['ALL', 'no-new-privileges', '--read-only'])
      assert.ok(run.includes(flag), flag)
  })
})
