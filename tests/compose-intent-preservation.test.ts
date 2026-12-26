/**
 * Compose intent preservation: real-world service keys (`env_file`, `tmpfs`, `deploy.resources.limits`, `profiles`,
 * `secrets`, `configs`) parse structurally and reach the lab sanitizer's explicit reject reasons instead of a
 * parse-time "unsupported key"; collections share the single COMPOSE_PARSE_DOS_GUARD ceiling (no 64-entry env cap);
 * `working_dir`, `build.*`, `ports`, `volumes` and `depends_on` survive normalization; errors name the field path.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  ComposeParseError,
  parseComposeDocument,
  parseComposeEnvFile,
  synthesizeComposeEnv,
} from '../src/server/compose-parse.ts'
import type { ComposeServiceSource } from '../src/server/compose-parse.ts'
import { MAX_COLLECTION_ITEMS } from '../src/server/core/compose/compose-parse-limits.ts'
import { validateComposeServiceSource } from '../src/server/runtime/lab/lab-proxy-compose.ts'

function service(yaml: string, name = 'app'): ComposeServiceSource {
  const doc = parseComposeDocument(yaml, { env: {} })
  const found = doc.services.find(entry => entry.name === name)
  assert.ok(found, `service ${name} parsed`)
  return found
}

function rejects(yaml: string, pattern: RegExp): void {
  assert.throws(
    () => parseComposeDocument(yaml, { env: {} }),
    (err: unknown) => err instanceof ComposeParseError && pattern.test(err.message),
    `expected ComposeParseError matching ${pattern}`,
  )
}

function envBlock(count: number): string {
  return Array.from({ length: count }, (_, i) => `      VAR_${i}: "v${i}"`).join('\n')
}

test('environment beyond 64 entries is preserved; the shared collection ceiling rejects with telemetry', () => {
  const app = service(`services:\n  app:\n    image: node:24\n    environment:\n${envBlock(100)}\n`)
  assert.equal(Object.keys(app.normalized.environment ?? {}).length, 100)
  assert.equal(app.normalized.environment?.VAR_99, 'v99')

  const listForm = Array.from({ length: 80 }, (_, i) => `      - K${i}=${i}`).join('\n')
  const listed = service(`services:\n  app:\n    image: node:24\n    environment:\n${listForm}\n`)
  assert.equal(Object.keys(listed.normalized.environment ?? {}).length, 80)

  const over = MAX_COLLECTION_ITEMS + 1
  rejects(
    `services:\n  app:\n    image: node:24\n    environment:\n${envBlock(over)}\n`,
    new RegExp(
      `^Compose parse error: services\\.app\\.environment has ${over} entries; exceeds the ` +
        `COMPOSE_PARSE_DOS_GUARD collection ceiling of ${MAX_COLLECTION_ITEMS} .*rejected, not truncated`,
    ),
  )
})

test('a list-form environment variable named __proto__ survives normalization as an own key', () => {
  const app = service(
    `services:\n  app:\n    image: node:24\n    environment:\n      - __proto__=x\n      - A=1\n      - A=2\n`,
  )
  assert.deepEqual(Object.entries(app.normalized.environment ?? {}), [
    ['__proto__', 'x'],
    ['A', '2'],
  ])
})

test('env_file, tmpfs, deploy, profiles, secrets and configs parse and stay on the raw config', () => {
  const app = service(`services:
  app:
    image: node:24
    env_file:
      - .env
      - path: ./override.env
        required: false
    tmpfs:
      - /run
      - /tmp:size=64m
    deploy:
      replicas: 1
      resources:
        limits:
          cpus: "0.50"
          memory: 512M
          pids: 128
        reservations:
          memory: 128m
    profiles: [debug, ci]
    secrets:
      - db_password
      - source: api_key
        target: /run/secrets/api
    configs:
      - app_config
`)
  assert.deepEqual(app.config.env_file, ['.env', { path: './override.env', required: false }])
  assert.deepEqual(app.config.tmpfs, ['/run', '/tmp:size=64m'])
  assert.deepEqual(app.config.deploy, {
    replicas: 1,
    resources: {
      limits: { cpus: '0.50', memory: '512M', pids: 128 },
      reservations: { memory: '128m' },
    },
  })
  assert.deepEqual(app.config.profiles, ['debug', 'ci'])
  assert.deepEqual(app.config.secrets, [
    'db_password',
    { source: 'api_key', target: '/run/secrets/api' },
  ])
  assert.deepEqual(app.config.configs, ['app_config'])
})

test('intent-bearing keys reach the lab sanitizer explicit reject reasons (not a parse-time unsupported key)', () => {
  const cases: Array<[string, RegExp]> = [
    ['env_file: .env', /directive "env_file" rejected.*pass environment values explicitly/],
    ['tmpfs: /run', /directive "tmpfs" rejected.*DB data dirs are provisioned automatically/],
    ['deploy:\n      replicas: 2', /directive "deploy\.replicas" rejected.*only deploy\.resources/],
    ['profiles: [debug]', /directive "profiles" rejected/],
    ['secrets: [db_password]', /directive "secrets" rejected/],
    ['configs: [app_config]', /directive "configs" rejected/],
  ]
  for (const [snippet, pattern] of cases) {
    const app = service(`services:\n  app:\n    image: node:24\n    ${snippet}\n`)
    assert.throws(() => validateComposeServiceSource(app), pattern, snippet)
  }
})

test('malformed intent-bearing keys fail closed with field-path errors', () => {
  const base = 'services:\n  app:\n    image: node:24\n'
  rejects(
    `${base}    env_file:\n      - path: ""\n`,
    /services\.app\.env_file\[0\]\.path must not be empty/,
  )
  rejects(
    `${base}    env_file:\n      - path: .env\n        bogus: 1\n`,
    /services\.app\.env_file\[0\] has unsupported env_file key "bogus"/,
  )
  rejects(`${base}    tmpfs: run\n`, /services\.app\.tmpfs must be an absolute container path/)
  rejects(
    `${base}    tmpfs:\n      - /run\n      - relative\n`,
    /services\.app\.tmpfs\[1\] must be an absolute/,
  )
  rejects(
    `${base}    deploy:\n      resources:\n        limits:\n          memory: lots\n`,
    /services\.app\.deploy\.resources\.limits\.memory must be a byte size/,
  )
  rejects(
    `${base}    deploy:\n      resources:\n        limits:\n          cpus: -1\n`,
    /services\.app\.deploy\.resources\.limits\.cpus must be a positive number/,
  )
  rejects(
    `${base}    deploy:\n      resources:\n        limits:\n          devices: []\n`,
    /services\.app\.deploy\.resources\.limits has unsupported deploy resources key "devices"/,
  )
  rejects(
    `${base}    deploy:\n      scale: 2\n`,
    /services\.app\.deploy has unsupported deploy key "scale"/,
  )
  rejects(`${base}    profiles: debug\n`, /services\.app\.profiles must be a list/)
  rejects(
    `${base}    profiles: ["bad name"]\n`,
    /services\.app\.profiles\[0\] has invalid profile name/,
  )
  rejects(
    `${base}    secrets:\n      - target: /x\n`,
    /services\.app\.secrets\[0\]\.source must be a scalar/,
  )
  rejects(
    `${base}    configs:\n      - source: c\n        owner: root\n`,
    /services\.app\.configs\[0\] has unsupported grant key "owner"/,
  )
})

test('working_dir, build.{context,dockerfile,args,target}, ports, volumes and depends_on are preserved', () => {
  const doc = parseComposeDocument(
    `services:
  app:
    build:
      context: .
      dockerfile: docker/app.Dockerfile
      target: runtime
      args:
        NODE_ENV: production
        BUILD_REV: 42
    working_dir: /srv/app
    ports:
      - "127.0.0.1:8080:3000"
      - target: 9000
        published: 9001
        host_ip: 127.0.0.1
        protocol: tcp
      - target: 9229
    volumes:
      - ./src:/srv/app/src:ro,z
      - type: tmpfs
        target: /cache
    depends_on:
      db:
        condition: service_healthy
        restart: true
      cache:
        condition: service_started
        required: false
  db:
    image: postgres:16
  cache:
    image: redis:7
`,
    { env: {} },
  )
  const app = doc.services.find(entry => entry.name === 'app')
  assert.ok(app)
  assert.deepEqual(app.normalized.build, {
    context: '.',
    dockerfile: 'docker/app.Dockerfile',
    target: 'runtime',
    args: { NODE_ENV: 'production', BUILD_REV: '42' },
  })
  assert.equal(app.normalized.workingDir, '/srv/app')
  assert.deepEqual(app.normalized.ports, ['127.0.0.1:8080:3000', '127.0.0.1:9001:9000/tcp', '9229'])
  assert.equal(app.normalized.volumes.length, 2)
  assert.deepEqual(
    { type: app.normalized.volumes[0].type, readOnly: app.normalized.volumes[0].readOnly },
    { type: 'bind', readOnly: true },
  )
  assert.equal(app.normalized.volumes[1].type, 'tmpfs')
  assert.deepEqual(app.normalized.dependsOn, ['db', 'cache'])
  assert.deepEqual(
    service(
      'services:\n  app:\n    image: node:24\n    depends_on: [db]\n  db:\n    image: postgres:16\n',
    ).normalized.dependsOn,
    ['db'],
  )
})

test('preserved fields fail closed with field-path errors', () => {
  const base = 'services:\n  app:\n    image: node:24\n'
  rejects(`${base}    working_dir: ""\n`, /services\.app\.working_dir must not be empty/)
  rejects(
    'services:\n  app:\n    build:\n      context: .\n      target: ""\n',
    /services\.app\.build\.target must not be empty/,
  )
  rejects(
    'services:\n  app:\n    build:\n      context: .\n      args:\n        "1BAD": x\n',
    /services\.app\.build\.args\.1BAD has invalid environment variable name/,
  )
  rejects(
    'services:\n  app:\n    build:\n      context: .\n      cache_from: [x]\n',
    /services\.app\.build has unsupported build key "cache_from"/,
  )
  rejects(
    `${base}    ports:\n      - published: 80\n`,
    /services\.app\.ports\[0\] mapping requires "target"/,
  )
  rejects(
    `${base}    volumes:\n      - type: npipe\n        source: x\n`,
    /services\.app\.volumes\[0\]\.type has unsupported volume type "npipe"/,
  )
  rejects(
    `${base}    depends_on: [ghost]\n`,
    /services\.app\.depends_on references undeclared service "ghost"/,
  )
  rejects(
    `${base}    depends_on:\n      db:\n        condition: eventually\n  db:\n    image: postgres:16\n`,
    /services\.app\.depends_on\.db\.condition has unsupported value "eventually"/,
  )
  rejects(
    `${base}    bogus: true\n`,
    /unsupported compose service key "bogus" on service "app" \(services\.app\.bogus\)/,
  )
})

test('env keys that collide with Object.prototype round-trip and are synthesized like any other key', () => {
  assert.deepEqual(Object.entries(parseComposeEnvFile('__proto__=a\nconstructor=b\n')), [
    ['__proto__', 'a'],
    ['constructor', 'b'],
  ])
  const composeYaml = 'services:\n  web:\n    image: ${constructor}-${__proto__}-${toString}\n'
  const result = synthesizeComposeEnv({ composeYaml, envExample: '__proto__=example\n', seed: 's' })
  assert.deepEqual(result.fromExample, ['__proto__'])
  assert.deepEqual(result.synthesized, ['constructor', 'toString'])
  const env = new Map(Object.entries(result.env))
  assert.equal(env.get('__proto__'), 'example')
  assert.match(env.get('constructor') ?? '', /^[0-9a-f]{64}$/)
})
