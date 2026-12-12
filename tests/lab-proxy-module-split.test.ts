/**
 * `lab-proxy.ts` is a backward-compatible facade over cohesive `runtime/lab/lab-proxy-*.ts`
 * sub-modules. These tests pin the runtime export surface (same keys, identical re-exported
 * bindings) and walk each moved module once through the facade.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import * as facade from '../src/server/lab-proxy.ts'
import * as compose from '../src/server/runtime/lab/lab-proxy-compose.ts'
import * as containerArgs from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import * as relay from '../src/server/runtime/lab/lab-proxy-relay.ts'
import * as spec from '../src/server/runtime/lab/lab-proxy-spec.ts'

/** C58 `legacy-lab-symbol` bans: tolerated on the facade only until the cutover deletes them, never pinned as surface. */
const C58_RETIRING_LAB_SYMBOLS: ReadonlySet<string> = new Set([
  'LAB_PROXY_SCRIPT',
  'detectLabDatabaseKind',
])
/** C58 legacy lab symbols already deleted: never exported again (the lab boot never infers a start command). */
const C58_DELETED_LAB_SYMBOLS: readonly string[] = ['resolveStartCommand']
function liveExportKeys(mod: object): string[] {
  return Object.keys(mod)
    .filter(key => !C58_RETIRING_LAB_SYMBOLS.has(key))
    .sort()
}

describe('lab-proxy facade surface', () => {
  test('exports exactly the pre-split runtime symbols minus the C58-retired lab path', () => {
    assert.deepEqual(liveExportKeys(facade), [
      'DEFAULT_UNPRIVILEGED_LAB_USER',
      'LAB_CONTAINER_USER_ENV',
      'LAB_DB_VOLUMES_ENV',
      'LAB_LABELS',
      'LAB_PATHS',
      'LAB_PROXY_IMAGE_DEFAULT',
      'LAB_PROXY_IMAGE_ENV',
      'MAX_LAB_CONTAINERS',
      'SAFE_ENV_KEY',
      'SAFE_SERVICE_NAME',
      'assertSafeLabImageReference',
      'buildLabContainerRunArgs',
      'buildLabNetworkCreateArgs',
      'buildLabProxyRunArgs',
      'buildSyntheticEnvArgs',
      'buildWritableDataOverlay',
      'choosePrimaryService',
      'createLabProxyDir',
      'createLoopbackSocketForwarder',
      'defaultLabDatabasePort',
      'deriveHealthPathFromHealthcheck',
      'labDataVolumeName',
      'labProxySocketMode',
      'normalizeImageRepository',
      'parseAndSanitizeComposeYaml',
      'resolveLabContainerUser',
      'resolveLabServiceContainerUser',
      'resolveLabStackServices',
      'rewriteSqliteDatabaseUrl',
      'runDocker',
      'safeRemoveLabTempDir',
      'sanitizeParsedComposeDocument',
      'spawnDockerSync',
      'validateEnvMap',
      'validateLabRunId',
      'validateRawServiceObject',
      'waitForContainerPort',
      'waitForHealthCheck',
      'waitForLabProxySocket',
      'writeLabProxyTarget',
    ])
  })

  test('deleted C58 lab symbols are gone from the facade and every sub-module', () => {
    for (const mod of [facade, compose, containerArgs, relay, spec]) {
      for (const name of C58_DELETED_LAB_SYMBOLS)
        assert.equal(Object.hasOwn(mod, name), false, name)
    }
  })

  test('re-exported bindings are the sub-module originals', () => {
    const pairs: Array<[keyof typeof facade, Record<string, unknown>]> = [
      ['LAB_CONTAINER_USER_ENV', spec],
      ['LAB_DB_VOLUMES_ENV', spec],
      ['LAB_LABELS', spec],
      ['LAB_PATHS', spec],
      ['LAB_PROXY_IMAGE_ENV', spec],
      ['SAFE_ENV_KEY', spec],
      ['SAFE_SERVICE_NAME', spec],
      ['assertSafeLabImageReference', spec],
      ['deriveHealthPathFromHealthcheck', spec],
      ['validateEnvMap', spec],
      ['choosePrimaryService', compose],
      ['buildLabContainerRunArgs', containerArgs],
      ['buildLabNetworkCreateArgs', containerArgs],
      ['buildSyntheticEnvArgs', containerArgs],
      ['buildWritableDataOverlay', containerArgs],
      ['defaultLabDatabasePort', containerArgs],
      ['labDataVolumeName', containerArgs],
      ['normalizeImageRepository', containerArgs],
      ['rewriteSqliteDatabaseUrl', containerArgs],
      ['createLoopbackSocketForwarder', relay],
      ['labProxySocketMode', relay],
      ['safeRemoveLabTempDir', relay],
      ['validateLabRunId', relay],
      ['waitForContainerPort', relay],
      ['waitForLabProxySocket', relay],
      ['writeLabProxyTarget', relay],
    ]
    for (const [name, mod] of pairs) {
      assert.strictEqual(
        facade[name],
        mod[name],
        `lab-proxy.${name} must re-export the sub-module binding`,
      )
    }
  })
})

describe('lab-proxy moved paths', () => {
  test('compose sanitization rejects forbidden directives and picks the primary service', () => {
    const services = facade.parseAndSanitizeComposeYaml(
      [
        'services:',
        '  web:',
        '    image: node:24',
        '    expose:',
        '      - "3000"',
        '  cache:',
        '    image: redis:7',
      ].join('\n'),
    )
    assert.deepEqual(
      services.map(s => s.name),
      ['web', 'cache'],
    )
    assert.equal(facade.choosePrimaryService(services, {}).name, 'web')
    assert.throws(
      () =>
        facade.parseAndSanitizeComposeYaml(
          ['services:', '  app:', '    image: node:24', '    privileged: true'].join('\n'),
        ),
      /Forbidden unsafe compose directive/,
    )
  })

  test('container argv keeps isolation invariants and database overlays stay uid-scoped', () => {
    const overlay = facade.buildWritableDataOverlay({
      kind: 'postgres',
      serviceName: 'db',
      runId: 'run-1',
      containerUser: '1000:1000',
    })
    assert.equal(overlay.env.PGDATA, '/var/lib/postgresql/data')
    const args = facade.buildLabContainerRunArgs({
      containerName: 'kovo-lab-db',
      networkName: 'kovo-lab-net',
      runId: 'run-1',
      serviceName: 'db',
      imageName: 'postgres:16',
      cmd: [],
      internalPort: 5432,
      mountArgs: overlay.mountArgs,
      env: {},
      extraEnv: overlay.env,
      memoryLimit: '256m',
      cpus: '1',
      pidsLimit: 64,
      user: '1000:1000',
      writableTmpfs: overlay.tmpfsArgs,
    })
    for (const flag of ['--cap-drop', 'no-new-privileges', '--read-only', '--pull=never']) {
      assert.ok(args.includes(flag), `expected ${flag}`)
    }
    assert.throws(() => facade.buildLabContainerRunArgs({ ...baseArgsWithUser('0:0') }), /non-root/)
    assert.deepEqual(facade.buildLabNetworkCreateArgs('run-1', 'kovo-lab-net').slice(0, 6), [
      'network',
      'create',
      '--driver',
      'bridge',
      '--internal',
      '-o',
    ])
  })

  test('relay handshake files and scratch-dir guards behave through the facade', async () => {
    const dir = mkdtempSync(join(tmpdir(), facade.LAB_PATHS.proxyPrefix))
    try {
      facade.writeLabProxyTarget(dir, 'app', 8080)
      assert.throws(
        () => facade.writeLabProxyTarget(dir, 'bad host', 8080),
        /Unsafe lab proxy target host/,
      )
      await assert.rejects(facade.waitForLabProxySocket(dir, 20), /handshake socket/)
      assert.equal(facade.labProxySocketMode(), '600')
      assert.equal(facade.validateLabRunId('run-1'), 'run-1')
      assert.throws(() => facade.validateLabRunId('../x'), /Invalid lab run id/)
      assert.equal(facade.safeRemoveLabTempDir(join(tmpdir(), 'unrelated-dir')), false)
      assert.equal(facade.safeRemoveLabTempDir(dir), true)
      assert.equal(existsSync(dir), false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

function baseArgsWithUser(user: string): Parameters<typeof facade.buildLabContainerRunArgs>[0] {
  return {
    containerName: 'kovo-lab-app',
    networkName: 'kovo-lab-net',
    runId: 'run-1',
    serviceName: 'app',
    imageName: 'node:24',
    cmd: ['node', 'server.js'],
    internalPort: 8080,
    mountArgs: [],
    env: {},
    extraEnv: {},
    memoryLimit: '256m',
    cpus: '1',
    pidsLimit: 64,
    user,
  }
}
