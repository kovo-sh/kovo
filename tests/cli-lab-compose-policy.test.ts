/**
 * `@kovo-sh/cli` lab compose policy (pure): every rule `kovo lab boot` enforces on the engine-normalized compose
 * model, the line pointer back into the agent's file, and the entry service/port choice.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const policy: any = await import(
  pathToFileURL(join(ROOT, 'packages', 'cli', 'src', 'lab-compose-policy.mjs')).href
)

const REPO = '/home/dev/app'
/** The host copy of the repo the engine sees at REPO (the engine path maps onto it, as for the WSL distro copy). */
const HOST = mkdtempSync(join(tmpdir(), 'kovo-lab-policy-'))
const OUTSIDE = mkdtempSync(join(tmpdir(), 'kovo-lab-policy-outside-'))
process.on('exit', () => {
  rmSync(HOST, { recursive: true, force: true })
  rmSync(OUTSIDE, { recursive: true, force: true })
})
mkdirSync(join(HOST, 'cfg'), { recursive: true })
writeFileSync(join(HOST, 'Dockerfile'), 'FROM scratch\n')
writeFileSync(join(HOST, 'cfg', 'app.env'), 'A=1\n')
writeFileSync(join(OUTSIDE, 'id_ed25519'), 'not a real key\n')
// Committed symlinks: a file and a directory outside the repo, and a dangling link.
symlinkSync(join(OUTSIDE, 'id_ed25519'), join(HOST, 'cfg', 'key'))
symlinkSync(OUTSIDE, join(HOST, 'cfg', 'ctx'))
symlinkSync(join(OUTSIDE, 'missing'), join(HOST, 'cfg', 'gone'))
symlinkSync('app.env', join(HOST, 'cfg', 'local.env'))
const PROJECT = 'kovo-lab-app-0123abcd'
const loopbackPort = {
  mode: 'ingress',
  host_ip: '127.0.0.1',
  target: 3000,
  published: '3000',
  protocol: 'tcp',
}

function model(web: Record<string, unknown>, top: Record<string, unknown> = {}) {
  return {
    name: PROJECT,
    services: { web: { image: 'web:dev', networks: { default: null }, ...web } },
    networks: { default: { name: `${PROJECT}_default` } },
    ...top,
  }
}
const check = (m: unknown, text = '') =>
  policy.labComposeViolations(m, { root: REPO, hostRoot: HOST, project: PROJECT, text })

test('a confined lab with repo binds, project volumes and loopback ports passes', () => {
  const m = model(
    {
      build: { context: `${REPO}/web`, dockerfile: 'Dockerfile' },
      ports: [loopbackPort],
      volumes: [
        { type: 'bind', source: `${REPO}/src`, target: '/app/src' },
        { type: 'volume', source: 'data', target: '/data' },
      ],
      env_file: [{ path: `${REPO}/.kovo/lab.env`, required: true }],
      security_opt: ['no-new-privileges:true'],
    },
    { volumes: { data: { name: `${PROJECT}_data` } } },
  )
  assert.deepEqual(check(m), [])
})

const REJECTIONS: Array<[string, Record<string, unknown>, Record<string, unknown>, string]> = [
  ['privileged', { privileged: true }, {}, 'services.web.privileged'],
  ['network_mode host', { network_mode: 'host' }, {}, 'services.web.network_mode'],
  [
    'network_mode into another container',
    { network_mode: 'container:kovo-kovo-1' },
    {},
    'services.web.network_mode',
  ],
  ['pid host', { pid: 'host' }, {}, 'services.web.pid'],
  ['ipc host', { ipc: 'host' }, {}, 'services.web.ipc'],
  ['cap_add', { cap_add: ['NET_ADMIN'] }, {}, 'services.web.cap_add'],
  ['seccomp unconfined', { security_opt: ['seccomp=unconfined'] }, {}, 'services.web.security_opt'],
  [
    'docker.sock bind',
    { volumes: [{ type: 'bind', source: '/var/run/docker.sock', target: '/var/run/docker.sock' }] },
    {},
    'services.web.volumes',
  ],
  [
    'docker.sock under the repo still counts',
    { volumes: [{ type: 'bind', source: `${REPO}/docker.sock`, target: '/x' }] },
    {},
    'services.web.volumes',
  ],
  [
    'devices',
    { devices: [{ source: '/dev/kvm', target: '/dev/kvm', permissions: 'rwm' }] },
    {},
    'services.web.devices',
  ],
  [
    'bind mount outside the repo',
    { volumes: [{ type: 'bind', source: '/etc', target: '/host-etc' }] },
    {},
    'services.web.volumes',
  ],
  [
    'bind mount to a sibling with a shared prefix',
    { volumes: [{ type: 'bind', source: `${REPO}-secrets`, target: '/s' }] },
    {},
    'services.web.volumes',
  ],
  [
    'port on every interface',
    { ports: [{ ...loopbackPort, host_ip: undefined }] },
    {},
    'services.web.ports',
  ],
  [
    'port on 0.0.0.0',
    { ports: [{ ...loopbackPort, host_ip: '0.0.0.0' }] },
    {},
    'services.web.ports',
  ],
  [
    'build context outside the repo',
    { build: { context: '/home/dev' } },
    {},
    'services.web.build.context',
  ],
  [
    'env file outside the repo',
    { env_file: [{ path: '/home/dev/.aws/credentials' }] },
    {},
    'services.web.env_file',
  ],
  [
    'volumes_from another container',
    { volumes_from: ['container:kovo-kovo-1'] },
    {},
    'services.web.volumes_from',
  ],
  [
    'external network',
    {},
    {
      networks: {
        default: { name: `${PROJECT}_default` },
        kovo: { name: 'kovo_docker_socket_net', external: true },
      },
    },
    'networks.kovo',
  ],
  ['foreign named volume', {}, { volumes: { data: { name: 'kovo_kovo_data' } } }, 'volumes.data'],
  [
    'named volume binding a host path',
    {},
    {
      volumes: {
        data: { name: `${PROJECT}_data`, driver_opts: { type: 'none', o: 'bind', device: '/etc' } },
      },
    },
    'volumes.data',
  ],
]

for (const [label, web, top, path] of REJECTIONS) {
  test(`policy rejects ${label}`, () => {
    const found = check(model(web, top))
    assert.ok(
      found.some((v: any) => v.path === path),
      `${label}: ${JSON.stringify(found)}`,
    )
    for (const v of found) assert.ok(v.fix.length > 0 && v.problem.length > 0)
  })
}

test('violations point at the line to change in the original file', () => {
  const text = [
    'services:',
    '  db:',
    '    image: postgres:16',
    '    ports:',
    '      - "5432:5432"',
    '  web:',
    '    build: ..',
    '    privileged: true',
    '    ports:',
    '      - "3000:3000"',
    '    volumes:',
    '      - /var/run/docker.sock:/var/run/docker.sock',
    'volumes:',
    '  data:',
    '    external: true',
  ].join('\n')
  const m = {
    name: PROJECT,
    services: {
      db: {
        image: 'postgres:16',
        ports: [{ ...loopbackPort, host_ip: undefined, target: 5432, published: '5432' }],
      },
      web: {
        privileged: true,
        ports: [{ ...loopbackPort, host_ip: undefined }],
        volumes: [{ type: 'bind', source: '/var/run/docker.sock', target: '/var/run/docker.sock' }],
      },
    },
    volumes: { data: { name: 'data', external: true } },
  }
  const byPath = Object.fromEntries(check(m, text).map((v: any) => [`${v.path}`, v.line]))
  assert.equal(byPath['services.db.ports'], 5)
  assert.equal(byPath['services.web.privileged'], 8)
  assert.equal(byPath['services.web.ports'], 10)
  assert.equal(byPath['services.web.volumes'], 12)
  assert.equal(byPath['volumes.data'], 14, 'top-level volumes, not the service-level volumes key')
})

test('Windows Docker Desktop paths compare case-insensitively inside the repo', () => {
  assert.equal(policy.isInsideRoot('C:\\Users\\Dev\\app', 'c:\\users\\dev\\app\\src'), true)
  assert.equal(policy.isInsideRoot('C:\\Users\\Dev\\app', 'C:\\Users\\Dev\\other'), false)
  assert.equal(policy.isInsideRoot('/var/lib/kovo/apps/app-1', 'C:\\Users\\Dev\\app'), false)
})

test('the entry is the single published or exposed port, explicit flags win, anything else is a question', () => {
  const two = {
    services: {
      web: { ports: [loopbackPort] },
      api: { expose: ['8080'] },
      db: { image: 'postgres' },
    },
  }
  assert.deepEqual(
    policy.chooseLabEntry(model({ ports: [loopbackPort] }), { service: null, port: null }),
    {
      kind: 'entry',
      service: 'web',
      port: 3000,
    },
  )
  const ambiguous = policy.chooseLabEntry(two, { service: null, port: null })
  assert.equal(ambiguous.kind, 'ambiguous')
  assert.deepEqual(ambiguous.candidates, [
    { service: 'api', port: 8080 },
    { service: 'web', port: 3000 },
  ])
  assert.deepEqual(policy.chooseLabEntry(two, { service: 'api', port: null }), {
    kind: 'entry',
    service: 'api',
    port: 8080,
  })
  assert.deepEqual(policy.chooseLabEntry(two, { service: null, port: 3000 }), {
    kind: 'entry',
    service: 'web',
    port: 3000,
  })
  assert.deepEqual(policy.chooseLabEntry(two, { service: 'db', port: 5432 }), {
    kind: 'entry',
    service: 'db',
    port: 5432,
  })
  assert.equal(policy.chooseLabEntry(two, { service: 'nope', port: null }).kind, 'ambiguous')
  assert.equal(
    policy.chooseLabEntry({ services: { db: {} } }, { service: null, port: null }).kind,
    'ambiguous',
  )
})

test('a safe build (context, relative Dockerfile, args, target) passes; normalizer no-op defaults are ignored', () => {
  const m = model({
    build: {
      context: REPO,
      dockerfile: 'Dockerfile',
      args: { NODE_ENV: 'development' },
      target: 'dev',
      privileged: false,
      extra_hosts: [],
    },
    ports: [loopbackPort],
    env_file: [{ path: `${REPO}/cfg/local.env` }],
  })
  assert.deepEqual(check(m), [])
})

const BUILD_REJECTIONS: Array<[string, Record<string, unknown>, Record<string, unknown>, string]> =
  [
    [
      'build.network host',
      { build: { context: REPO, network: 'host' } },
      {},
      'services.web.build.network',
    ],
    ['build.ssh', { build: { context: REPO, ssh: ['default'] } }, {}, 'services.web.build.ssh'],
    [
      'build.extra_hosts',
      { build: { context: REPO, extra_hosts: ['host.docker.internal=host-gateway'] } },
      {},
      'services.web.build.extra_hosts',
    ],
    [
      'build.privileged',
      { build: { context: REPO, privileged: true } },
      {},
      'services.web.build.privileged',
    ],
    [
      'build.shm_size',
      { build: { context: REPO, shm_size: '2g' } },
      {},
      'services.web.build.shm_size',
    ],
    [
      'build.ulimits',
      { build: { context: REPO, ulimits: { nofile: 1024 } } },
      {},
      'services.web.build.ulimits',
    ],
    [
      'build.cache_to a host directory',
      { build: { context: REPO, cache_to: [`type=local,dest=${OUTSIDE}`] } },
      {},
      'services.web.build.cache_to',
    ],
    [
      'an unknown build key',
      { build: { context: REPO, future_option: 'x' } },
      {},
      'services.web.build.future_option',
    ],
    [
      'absolute Dockerfile outside the repo',
      { build: { context: REPO, dockerfile: '/home/dev/.ssh/Dockerfile' } },
      {},
      'services.web.build.dockerfile',
    ],
    [
      'relative Dockerfile escaping the repo',
      { build: { context: REPO, dockerfile: '../../../etc/Dockerfile' } },
      {},
      'services.web.build.dockerfile',
    ],
    [
      'build secret read from outside the repo',
      { build: { context: REPO, secrets: [{ source: 'npmrc', target: 'npmrc' }] } },
      { secrets: { npmrc: { file: '/home/dev/.npmrc' } } },
      'secrets.npmrc',
    ],
    [
      'additional build context outside the repo',
      { build: { context: REPO, additional_contexts: { home: '/home/dev' } } },
      {},
      'services.web.build.additional_contexts.home',
    ],
  ]

const SYMLINK_REJECTIONS: Array<
  [string, Record<string, unknown>, Record<string, unknown>, string]
> = [
  [
    'secret file through a committed symlink',
    {},
    { secrets: { key: { file: `${REPO}/cfg/key` } } },
    'secrets.key',
  ],
  [
    'env_file through a committed symlink',
    { env_file: [{ path: `${REPO}/cfg/key` }] },
    {},
    'services.web.env_file',
  ],
  [
    'bind mount through a committed symlink',
    { volumes: [{ type: 'bind', source: `${REPO}/cfg/ctx`, target: '/ssh' }] },
    {},
    'services.web.volumes',
  ],
  [
    'bind mount below a symlinked directory',
    { volumes: [{ type: 'bind', source: `${REPO}/cfg/ctx/nested`, target: '/ssh' }] },
    {},
    'services.web.volumes',
  ],
  [
    'build context through a committed symlink',
    { build: { context: `${REPO}/cfg/ctx` } },
    {},
    'services.web.build.context',
  ],
  [
    'Dockerfile through a committed symlink',
    { build: { context: REPO, dockerfile: 'cfg/key' } },
    {},
    'services.web.build.dockerfile',
  ],
  ['a dangling symlink', { env_file: [{ path: `${REPO}/cfg/gone` }] }, {}, 'services.web.env_file'],
]

for (const [label, web, top, path] of [...BUILD_REJECTIONS, ...SYMLINK_REJECTIONS]) {
  test(`policy rejects ${label}`, () => {
    const found = check(model({ ports: [loopbackPort], ...web }, top))
    assert.ok(
      found.some((v: any) => v.path === path),
      `${label}: ${JSON.stringify(found)}`,
    )
  })
}

test('a symlink escape names where the link leads', () => {
  const [found] = check(
    model({ ports: [loopbackPort] }, { secrets: { key: { file: `${REPO}/cfg/key` } } }),
  )
  assert.match(found.problem, /follows a symlink to .*id_ed25519, outside the repo/)
})
