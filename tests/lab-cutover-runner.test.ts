/**
 * c58 LabRunner launch cutover (hermetic, fake Docker, no daemon):
 * - no lab container ever gets a raw repo bind mount: a start command on a declared base image runs from an
 *   air-gapped (`--network none`, run-labelled) overlay image that bakes the sanitized repo copy at `/app`; the
 *   generated Dockerfile + its scoped ignore file are gone before the container launches;
 * - a service that runs its image's own process (no command, no entrypoint), or a pre-built application image (its
 *   own `image`, not labConfig.image, no lab `startCommand`) with its compose command / entrypoint, builds nothing;
 * - every boot container is named in the write-ahead run record BEFORE its `docker run`; a clean failed boot un-names
 *   it (no record left), while a container Docker still holds stays named in the disowned record for `recoverAll()`;
 * - a refused boot-env slot fails before any image build (nothing to strand);
 * - a start command is never inferred from repo file names: a service with no image, command, entrypoint, or
 *   Dockerfile fails closed with `LAB_START_COMMAND_REQUIRED`; a lab config with no declared boot source is refused
 *   before any engine call (`resolveLabConfigBootSource`), and a service declaring only its image runs that image.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { LabRunner, readLabRunRecord } from '../src/server/lab-runner.ts'
import type { DockerRunner, LabServiceSpec } from '../src/server/lab-proxy.ts'
import { resolveLabServiceImage } from '../src/server/runtime/lab/lab-runner-launch.ts'
import { withEnv } from './helpers/with-env.ts'

function setup(t: { after(fn: () => void): void }) {
  const workspace = mkdtempSync(join(tmpdir(), 'kovo-lab-cutover-'))
  const scratch = join(workspace, 'tmp')
  const repoDir = join(workspace, 'repo')
  mkdirSync(scratch)
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'server.js'), 'module.exports = {}\n')
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', TMPDIR: scratch })
  t.after(() => {
    env[Symbol.dispose]()
    rmSync(workspace, { recursive: true, force: true })
  })
  return { repoDir, stateDir: join(workspace, 'state') }
}

const START_COMMAND_LAB = {
  enabled: true,
  image: 'node:24-bookworm-slim',
  startCommand: 'node /app/server.js',
  internalPort: 8080,
  healthPath: '/health',
}

function argAfter(args: readonly string[], flag: string): string {
  const value = args[args.indexOf(flag) + 1]
  assert.ok(args.includes(flag) && value !== undefined, `argv carries ${flag}`)
  return value
}

const isBuild = (args: readonly string[]) => args.includes('build')

test('a start command on a base image runs from an air-gapped repo overlay image, never a repo bind mount', async t => {
  const { repoDir, stateDir } = setup(t)
  const runId = 'run-cutover-overlay'
  const builds: { args: string[]; dockerfile: string; ignore: string }[] = []
  let primaryRun: string[] | undefined
  let overlayGoneAtLaunch = false
  let namedAhead = false
  const docker: DockerRunner = async args => {
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n' // ONBUILD veto: local base, no triggers
    if (isBuild(args)) {
      const dockerfile = argAfter(args, '-f')
      builds.push({
        args,
        dockerfile: readFileSync(dockerfile, 'utf8'),
        ignore: readFileSync(`${dockerfile}.dockerignore`, 'utf8'),
      })
      return ''
    }
    if (args[0] === 'run' && primaryRun === undefined) {
      primaryRun = args
      const dockerfile = argAfter(builds[0]?.args ?? [], '-f')
      overlayGoneAtLaunch = !existsSync(dockerfile) && !existsSync(`${dockerfile}.dockerignore`)
      const name = argAfter(args, '--name')
      namedAhead = readLabRunRecord(stateDir, runId)?.containerNames.includes(name) ?? false
      throw new Error('fake stop after primary launch')
    }
    return ''
  }
  const runner = new LabRunner({ docker, stateDir })
  await assert.rejects(
    runner.startLabTarget({
      runId,
      environment: 'local-lab',
      repoDir,
      labConfig: START_COMMAND_LAB,
    }),
    /fake stop after primary launch/,
  )

  assert.equal(builds.length, 1, 'exactly one overlay build for the single primary')
  const [build] = builds
  assert.ok(build)
  assert.equal(build.dockerfile, 'FROM node:24-bookworm-slim\nCOPY . /app\nWORKDIR /app\n')
  assert.equal(build.ignore, '', 'scoped ignore file supersedes the target .dockerignore')
  assert.equal(argAfter(build.args, '--network'), 'none', 'overlay build is air-gapped')
  assert.ok(
    build.args.includes(`dev.kovo.run=${runId}`),
    'overlay image is run-labelled (reaped with the run)',
  )

  assert.ok(primaryRun, 'primary reached docker run')
  assert.ok(primaryRun.includes(argAfter(build.args, '-t')), 'primary runs the overlay image tag')
  assert.ok(
    !primaryRun.some(arg => arg.includes('type=bind') && arg.includes('target=/app')),
    'no /app bind',
  )
  assert.ok(
    !primaryRun.includes('--workdir'),
    'workdir comes from the overlay image, not a run flag',
  )
  assert.ok(overlayGoneAtLaunch, 'generated Dockerfile + ignore file removed before launch')
  assert.ok(namedAhead, 'container named in the write-ahead record before docker run')
  assert.equal(readLabRunRecord(stateDir, runId), null, 'clean failed boot leaves no record')
  assert.equal(runner.supervisor.isBooting(runId), false)
})

test('a container Docker still holds after a failed boot stays named in the disowned record', async t => {
  const { repoDir, stateDir } = setup(t)
  const runId = 'run-cutover-retained'
  let name = ''
  const docker: DockerRunner = async args => {
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n' // ONBUILD veto: local base, no triggers
    if (args[0] === 'run' && name === '') {
      name = argAfter(args, '--name')
      throw new Error('fake run failure after create')
    }
    if (args[0] === 'rm' || (args[0] === 'container' && args[1] === 'rm'))
      throw new Error('fake rm failure')
    if (args[0] === 'inspect') return 'f'.repeat(64)
    return ''
  }
  const runner = new LabRunner({ docker, stateDir })
  await assert.rejects(
    runner.startLabTarget({
      runId,
      environment: 'local-lab',
      repoDir,
      labConfig: START_COMMAND_LAB,
    }),
    /fake run failure after create/,
  )
  const record = readLabRunRecord(stateDir, runId)
  assert.ok(record, 'record kept while a container is retained')
  assert.ok(record.containerNames.includes(name), 'retained container stays named')
  assert.equal(record.pid, 0, 'disowned so recoverAll() reclaims it')
})

test('a refused boot-env slot fails before any image build', async t => {
  const { repoDir, stateDir } = setup(t)
  let builds = 0
  const docker: DockerRunner = async args => {
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n' // ONBUILD veto: local base, no triggers
    if (isBuild(args)) builds += 1
    return ''
  }
  const runner = new LabRunner({ docker, stateDir })
  await assert.rejects(
    runner.startLabTarget({
      runId: 'run-cutover-env-refused',
      environment: 'local-lab',
      repoDir,
      labConfig: { ...START_COMMAND_LAB, env: { ADMIN_PASSWORD: '$ref(mint:secret:admin)' } },
    }),
    (err: Error & { reason?: string }) => err.reason === 'REF_UNRESOLVED',
  )
  assert.equal(builds, 0)
})

function imageInput(
  t: { after(fn: () => void): void },
  service: LabServiceSpec,
  calls: string[][],
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-cutover-img-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'server.js'), 'module.exports = {}\n')
  const docker: DockerRunner = async args => {
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n' // ONBUILD veto: local base, no triggers
    calls.push(args)
    return ''
  }
  return {
    docker,
    runId: 'run-cutover-image',
    sanitizedRepoDir: dir,
    service,
    labConfig: {},
    isPrimary: false,
    imageTag: 'kovo-lab-img-svc-0123456789:local',
    buildTimeoutMs: 5_000,
    signal: undefined,
  }
}

test("a service running its image's own process builds nothing and gets no repo", async t => {
  const calls: string[][] = []
  const image = await resolveLabServiceImage(
    imageInput(t, { name: 'web', image: 'nginx:1.27' }, calls),
  )
  assert.deepEqual(calls, [])
  assert.deepEqual(image, {
    imageName: 'nginx:1.27',
    declaredImage: 'nginx:1.27',
    builtImage: false,
    cmd: [],
    entrypoint: undefined,
  })
})

test('an entrypoint-only sidecar on its own pre-built image runs that image as shipped (no overlay)', async t => {
  const calls: string[][] = []
  const service: LabServiceSpec = {
    name: 'worker',
    image: 'node:24-bookworm-slim',
    entrypoint: ['node', '/app/w.js'],
  }
  const image = await resolveLabServiceImage(imageInput(t, service, calls))
  assert.equal(calls.filter(isBuild).length, 0)
  assert.equal(image.builtImage, false)
  assert.equal(image.imageName, 'node:24-bookworm-slim')
  assert.equal(image.declaredImage, 'node:24-bookworm-slim')
  assert.equal(image.entrypoint, 'node')
  assert.deepEqual(image.cmd, ['/app/w.js'])
})

test('a service with no image, command, entrypoint, or Dockerfile fails closed instead of guessing from repo files', async t => {
  const calls: string[][] = []
  // `imageInput` stages a `server.js` the retired file-name sniffer would have turned into `node /app/server.js`.
  for (const isPrimary of [false, true]) {
    await assert.rejects(
      resolveLabServiceImage({ ...imageInput(t, { name: 'app' }, calls), isPrimary }),
      (err: Error & { code?: string }) => err.code === 'LAB_START_COMMAND_REQUIRED',
    )
  }
  assert.deepEqual(calls, [], 'nothing was built for a refused service')
})

test("a primary declaring only its image runs the image's own process: no inferred command, no build", async t => {
  const calls: string[][] = []
  const image = await resolveLabServiceImage({
    ...imageInput(t, { name: 'app', image: 'node:24-bookworm-slim' }, calls),
    isPrimary: true,
  })
  assert.deepEqual(calls, [])
  assert.deepEqual(image, {
    imageName: 'node:24-bookworm-slim',
    declaredImage: 'node:24-bookworm-slim',
    builtImage: false,
    cmd: [],
    entrypoint: undefined,
  })
})

test('a lab config with only an image (no start command, compose, services, or Dockerfile) is refused before Docker', async t => {
  const { repoDir, stateDir } = setup(t)
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n' // ONBUILD veto: local base, no triggers
    calls.push(args)
    return ''
  }
  const runner = new LabRunner({ docker, stateDir })
  const runId = 'run-cutover-no-boot-source'
  await assert.rejects(
    runner.startLabTarget({
      runId,
      environment: 'local-lab',
      repoDir,
      labConfig: { enabled: true, image: 'node:24-bookworm-slim', internalPort: 8080 },
    }),
    (err: Error & { code?: string }) => err.code === 'LAB_START_COMMAND_REQUIRED',
  )
  assert.deepEqual(calls, [], 'no engine call for a config the plan refuses')
  assert.equal(readLabRunRecord(stateDir, runId), null)
  assert.equal(runner.supervisor.isBooting(runId), false)
})
