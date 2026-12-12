/**
 * LabBootPlan + total fail-closed Compose lowering: four boot topologies, `:ro` bind symlink traversal rejection,
 * top-level volume driver rejection, registered resource clamps with telemetry, the byte-bounded spec intake, the
 * `$0` `--locked` image replay (cache images never run-reaped), and the legacy start-command contract.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  LAB_BOOT_SPEC_MAX_BYTES,
  MAX_LAB_CONTAINER_MEMORY_BYTES,
  MAX_LAB_CONTAINER_PIDS,
} from '../src/server/run-safety-budgets.ts'
import { parseAndSanitizeComposeYaml } from '../src/server/lab-proxy.ts'
import {
  lowerLabImageBuildArgs,
  lowerLabServiceRunArgs,
  lowerLabVolumeCreateArgs,
  planComposeLabBoot,
  planLabImageAcquisition,
  readLabBootSpec,
  resolveLabConfigBootSource,
} from '../src/server/runtime/lab/lab-boot-plan.ts'
import type { LabBootPlan } from '../src/server/runtime/lab/lab-boot-plan.ts'
import { LabBootError } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import type { LabBootErrorCode } from '../src/server/runtime/lab/lab-proxy-spec.ts'

const RUN_ID = 'run-c58-plan'
const IMAGE_ID = `sha256:${'a'.repeat(64)}`

function makeRepo(t: { after: (fn: () => void) => void }): string {
  const repo = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-boot-plan-')))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, 'src'))
  writeFileSync(join(repo, 'src', 'index.js'), 'console.log(1)\n')
  writeFileSync(join(repo, 'Dockerfile'), 'FROM node:24\n')
  mkdirSync(join(repo, 'docker'))
  writeFileSync(join(repo, 'docker', 'app.Dockerfile'), 'FROM node:24 AS runtime\n')
  writeFileSync(join(repo, 'app.env'), 'APP_MODE=lab\nSHARED=from-file\n')
  return repo
}

function plan(repo: string, yaml: string, activeProfiles: string[] = []): LabBootPlan {
  return planComposeLabBoot({
    composeYaml: yaml,
    composeFile: 'compose.yaml',
    repoRoot: repo,
    env: {},
    activeProfiles,
    labConfig: {},
  })
}

function rejectsCode(fn: () => unknown, code: LabBootErrorCode): void {
  assert.throws(fn, (err: unknown) => err instanceof LabBootError && err.code === code, code)
}

describe('compose lowering topologies', () => {
  test('single built service lowers ports, :ro bind, build, env_file, tmpfs, deploy limits, working_dir', t => {
    const repo = makeRepo(t)
    const result = plan(
      repo,
      `services:
  app:
    build:
      context: .
      dockerfile: docker/app.Dockerfile
      target: runtime
      args:
        NODE_ENV: production
    ports: ["127.0.0.1:8080:3000"]
    working_dir: /srv/app
    env_file: [app.env, {path: missing.env, required: false}]
    environment:
      SHARED: explicit
    volumes:
      - ./src:/srv/app/src:ro
    tmpfs: ["/run:size=64m,mode=1777"]
    deploy:
      replicas: 1
      restart_policy: {condition: on-failure}
      resources:
        limits: {memory: 64g, cpus: "0.5", pids: -1}
`,
    )
    const app = result.primaryService
    assert.equal(app.name, 'app')
    assert.equal(app.internalPort, 3000)
    assert.equal('ports' in app, false)
    assert.deepEqual(app.build, {
      context: '.',
      dockerfile: 'docker/app.Dockerfile',
      args: { NODE_ENV: 'production' },
      target: 'runtime',
    })
    assert.deepEqual(app.env, { APP_MODE: 'lab', SHARED: 'explicit' })
    assert.equal(app.workingDir, '/srv/app')
    assert.equal(app.memoryLimit, `${MAX_LAB_CONTAINER_MEMORY_BYTES / 1024}k`)
    assert.equal(app.cpus, '0.5')
    assert.equal(app.pidsLimit, MAX_LAB_CONTAINER_PIDS)
    assert.deepEqual(lowerLabServiceRunArgs(app, RUN_ID), [
      '--mount',
      `type=bind,src=${join(repo, 'src')},dst=/srv/app/src,readonly`,
      '--mount',
      'type=tmpfs,dst=/run,tmpfs-size=67108864,tmpfs-mode=1777',
      '--workdir',
      '/srv/app',
    ])
    const kinds = result.telemetry.map(e => e.kind)
    assert.ok(kinds.includes('port_publish_dropped'))
    assert.deepEqual(
      result.telemetry.filter(e => e.kind === 'resource_clamped').map(e => e.field),
      ['memory_bytes', 'pids'],
    )
    assert.ok(
      result.telemetry.some(
        e => e.kind === 'directive_dropped' && e.directive === 'deploy.restart_policy',
      ),
    )
  })

  test('app + db: topological order, dependency sink is primary, named volume is run-scoped', t => {
    const repo = makeRepo(t)
    const result = plan(
      repo,
      `services:
  app:
    build: .
    expose: ["3000"]
    depends_on: {db: {condition: service_healthy}}
  db:
    image: postgres:16
    volumes: [pgdata:/var/lib/postgresql/data]
volumes:
  pgdata: {}
`,
    )
    assert.deepEqual(
      result.services.map(s => s.name),
      ['db', 'app'],
    )
    assert.equal(result.primaryService.name, 'app')
    assert.deepEqual(
      result.sidecarServices.map(s => s.name),
      ['db'],
    )
    assert.deepEqual(result.volumes, ['pgdata'])
    const [create] = lowerLabVolumeCreateArgs(result, RUN_ID)
    const volume = create?.at(-1) ?? ''
    assert.match(volume, /^kovo-lab-vol-runc58plan-pgdata-[0-9a-f]{8}$/)
    assert.equal(
      lowerLabVolumeCreateArgs(result, RUN_ID)[0]?.at(-1),
      volume,
      'deterministic per run',
    )
    assert.deepEqual(create, [
      'volume',
      'create',
      '--label',
      'dev.kovo.lab=1',
      '--label',
      `dev.kovo.run=${RUN_ID}`,
      volume,
    ])
    assert.deepEqual(lowerLabServiceRunArgs(result.services[0], RUN_ID), [
      '--mount',
      `type=volume,src=${volume},dst=/var/lib/postgresql/data`,
    ])
  })

  test('front proxy chain: the unique sink fronting the app is primary regardless of service names', t => {
    const repo = makeRepo(t)
    const result = plan(
      repo,
      `services:
  edge:
    image: nginx:1.27
    expose: ["80"]
    depends_on: [app]
  app:
    build: .
    expose: ["3000"]
    depends_on: [cache]
  cache:
    image: redis:7
`,
    )
    assert.deepEqual(
      result.services.map(s => s.name),
      ['cache', 'app', 'edge'],
    )
    assert.equal(result.primaryService.name, 'edge')

    assert.ok(
      result.telemetry.some(
        e => e.kind === 'primary_service_chosen' && e.basis === 'dependency_sink',
      ),
    )
    // Declared-later dependency sinks: a structural tie resolves to declaration order (never topological order).
    const tie = plan(
      repo,
      'services:\n  one:\n    image: redis:7\n    depends_on: [three]\n  two:\n    image: redis:7\n  three:\n    image: redis:7\n',
    )
    assert.deepEqual(
      tie.services.map(s => s.name),
      ['two', 'three', 'one'],
    )
    assert.equal(tie.primaryService.name, 'one')
    assert.ok(
      tie.telemetry.some(
        e => e.kind === 'primary_service_chosen' && e.basis === 'declaration_order',
      ),
    )
    rejectsCode(
      () =>
        plan(
          repo,
          'services:\n  a:\n    image: redis:7\n    depends_on: [b]\n  b:\n    image: redis:7\n    depends_on: [a]\n',
        ),
      'LAB_COMPOSE_DEPENDENCY_CYCLE',
    )
  })

  test('profile-gated sidecar: inactive profiles drop with telemetry; active profiles include', t => {
    const repo = makeRepo(t)
    const yaml = `services:
  app:
    build: .
    expose: ["3000"]
  mailhog:
    image: mailhog/mailhog:v1.0.1
    profiles: [debug]
`
    const off = plan(repo, yaml)
    assert.deepEqual(
      off.services.map(s => s.name),
      ['app'],
    )
    assert.deepEqual(off.telemetry, [
      { kind: 'service_profile_inactive', service: 'mailhog', profiles: ['debug'] },
      { kind: 'primary_service_chosen', service: 'app', basis: 'single_service' },
    ])
    const on = plan(repo, yaml, ['debug'])
    assert.deepEqual(
      on.services.map(s => s.name),
      ['app', 'mailhog'],
    )
    assert.equal(on.primaryService.name, 'app')
    rejectsCode(
      () =>
        plan(
          repo,
          'services:\n  app:\n    build: .\n    depends_on: [db]\n  db:\n    image: postgres:16\n    profiles: [x]\n',
        ),
      'LAB_COMPOSE_PROFILE_DEPENDENCY',
    )
  })
})

describe('fail-closed mounts', () => {
  test(':ro binds reject symlinks on any path component, traversal, and writable binds', t => {
    const repo = makeRepo(t)
    symlinkSync('/etc', join(repo, 'hostetc'))
    symlinkSync(join(repo, 'src'), join(repo, 'srclink'))
    const bind = (spec: string) => () =>
      plan(repo, `services:\n  app:\n    build: .\n    volumes:\n      - ${spec}\n`)
    assert.doesNotThrow(bind('./src/index.js:/x:ro'), 'the same path without a symlink lowers')
    assert.throws(bind('./hostetc:/x:ro'), /symlink/)
    assert.throws(bind('./srclink/index.js:/x:ro'), /symlink/, 'in-repo symlinked parent component')
    assert.throws(bind('../outside:/x:ro'), /repo-relative without/)
    assert.throws(bind('/etc:/x:ro'), /repo-relative without/)
    assert.throws(bind('./src:/x'), /read-only/)
    assert.throws(bind('./src:relative:ro'), /container path/)
    assert.throws(bind('undeclared:/data'), /not declared in top-level volumes/)
  })

  test('top-level volume driver / driver_opts / external / name are rejected', t => {
    const repo = makeRepo(t)
    for (const option of [
      'driver: nfs',
      'driver_opts: {type: nfs}',
      'external: true',
      'name: shared',
    ]) {
      assert.throws(
        () =>
          plan(
            repo,
            `services:\n  app:\n    build: .\n    volumes: [data:/data]\nvolumes:\n  data:\n    ${option}\n`,
          ),
        /Forbidden compose volume option "volumes\.data\./,
        option,
      )
    }
  })

  test('detached sanitizer still rejects plan-only directives', () => {
    assert.throws(
      () =>
        parseAndSanitizeComposeYaml(
          'services:\n  app:\n    image: node:24\n    ports: ["8080:80"]\n',
        ),
      /ports/,
    )
    assert.throws(
      () =>
        parseAndSanitizeComposeYaml(
          'services:\n  app:\n    image: node:24\n    working_dir: /a\n    env_file: .env\n',
        ),
      /env_file.*LabBootPlan/,
    )
  })
})

describe('spec intake, images, legacy rows', () => {
  test('oversize spec is rejected unparsed; valid spec yields a digest', () => {
    rejectsCode(
      () => readLabBootSpec('{'.repeat(LAB_BOOT_SPEC_MAX_BYTES + 1)),
      'LAB_BOOT_SPEC_TOO_LARGE',
    )
    rejectsCode(() => readLabBootSpec('{nope'), 'LAB_BOOT_SPEC_INVALID')
    const raw = JSON.stringify({
      schemaVersion: 'kovo.lab-boot/v1',
      mode: 'managed',
      build: { context: '.' },
      appPort: 3000,
      ready: { path: '/health' },
    })
    const { spec, specSha256 } = readLabBootSpec(raw)
    assert.equal(spec.mode, 'managed')
    assert.match(specSha256, /^[0-9a-f]{64}$/)
  })

  test('$0 --locked replay reuses the pinned image; cache builds never carry the run label', () => {
    assert.deepEqual(
      planLabImageAcquisition({
        service: 'app',
        runId: RUN_ID,
        mode: { kind: 'locked', platform: 'linux/amd64', pins: { 'linux/amd64': IMAGE_ID } },
      }),
      { kind: 'reuse', imageId: IMAGE_ID, platform: 'linux/amd64', buildCostUsd: 0 },
    )
    rejectsCode(
      () =>
        planLabImageAcquisition({
          service: 'app',
          runId: RUN_ID,
          mode: { kind: 'locked', platform: 'linux/arm64', pins: { 'linux/amd64': IMAGE_ID } },
        }),
      'LAB_LOCKED_IMAGE_UNPINNED',
    )
    const cache = planLabImageAcquisition({
      service: 'app',
      runId: RUN_ID,
      mode: { kind: 'cache' },
    })
    const ephemeral = planLabImageAcquisition({
      service: 'app',
      runId: RUN_ID,
      mode: { kind: 'ephemeral' },
    })
    assert.ok(cache.kind === 'build' && ephemeral.kind === 'build')
    assert.deepEqual(cache.labels, { 'dev.kovo.cache': '1', 'dev.kovo.service': 'app' })
    assert.deepEqual(ephemeral.labels, { 'dev.kovo.run': RUN_ID, 'dev.kovo.service': 'app' })
    const service = {
      name: 'app',
      build: { context: '.', dockerfile: 'Dockerfile', args: { A: '1' }, target: 'runtime' },
    }
    assert.deepEqual(lowerLabImageBuildArgs(service, cache, '/repo'), [
      'build',
      '--quiet',
      '--file',
      '/repo/Dockerfile',
      '--target',
      'runtime',
      '--build-arg',
      'A=1',
      '--label',
      'dev.kovo.cache=1',
      '--label',
      'dev.kovo.service=app',
      '/repo',
    ])
  })

  test('legacy persisted rows without a boot source need an explicit start command', () => {
    rejectsCode(() => resolveLabConfigBootSource({ enabled: true }), 'LAB_START_COMMAND_REQUIRED')
    assert.deepEqual(resolveLabConfigBootSource({ startCommand: ' node server.js ' }), {
      kind: 'start_command',
      command: 'node server.js',
    })
    assert.deepEqual(resolveLabConfigBootSource({ dockerComposeFile: 'compose.yaml' }), {
      kind: 'compose',
      composeFile: 'compose.yaml',
    })
  })
})
