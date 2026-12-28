/**
 * A lab file cannot step around the lab's network rules: Kovo sets up every lab network itself, and the wall that keeps
 * labs off the engine's machine knows them by the bridge name Docker makes. Settings that change that are refused by name
 * at the validate stage; plain networks and aliases stay allowed. Models have the shape of `docker compose config`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { load } from 'js-yaml'

const ROOT = resolve(import.meta.dirname, '..')
const { validateLabCompose } = await import(
  pathToFileURL(join(ROOT, 'packages/cli/src/lab-compose-validate.mjs')).href
)
const { labComposeViolations } = await import(
  pathToFileURL(join(ROOT, 'packages/cli/src/lab-compose-policy.mjs')).href
)
const PROJECT = 'kovo-lab-app-a-0123abcd'

function validate(t, { network = {}, endpoint = null, service = {}, text = '' }) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-lab-network-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const model = {
    name: PROJECT,
    services: {
      web: { image: 'app-a', expose: ['3000'], networks: { front: endpoint, back: null } },
      worker: {
        image: 'app-a',
        networks: { back: { aliases: ['jobs', 'jobs.internal'] } },
        ...service,
      },
    },
    networks: {
      front: { name: `${PROJECT}_front`, ipam: {}, ...network },
      back: { name: `${PROJECT}_back`, ipam: {} },
    },
  }
  const shown = '.kovo/lab.compose.yml'
  return validateLabCompose(model, { root: repo, hostRoot: repo, project: PROJECT, text, shown })
}

const opts = driver_opts => ({ network: { driver_opts } })
const BRIDGE_NAME = 'com.docker.network.bridge.name'
/** What the lab file sets, and the path the refusal must name. */
const REFUSED = [
  [opts({ [BRIDGE_NAME]: 'mybridge' }), `networks.front.driver_opts.${BRIDGE_NAME}`],
  [
    opts({ 'com.docker.network.bridge.enable_icc': 'false' }),
    'networks.front.driver_opts.com.docker.network.bridge.enable_icc',
  ],
  [
    opts({ 'com.docker.network.bridge.gateway_mode_ipv4': 'routed' }),
    'networks.front.driver_opts.com.docker.network.bridge.gateway_mode_ipv4',
  ],
  [{ network: { driver: 'macvlan' } }, 'networks.front.driver'],
  [{ network: { driver: 'host' } }, 'networks.front.driver'],
  [{ network: { enable_ipv6: true } }, 'networks.front.enable_ipv6'],
  [{ network: { enable_ipv4: false } }, 'networks.front.enable_ipv4'],
  [{ network: { ipam: { driver: 'dhcp' } } }, 'networks.front.ipam.driver'],
  [{ network: { ipam: { options: { a: 'b' } } } }, 'networks.front.ipam.options'],
  [{ network: { a_newer_compose_key: true } }, 'networks.front.a_newer_compose_key'],
  [{ endpoint: { ipv4_address: '10.1.2.254' } }, 'services.web.networks.front.ipv4_address'],
  [
    { endpoint: { driver_opts: { 'com.docker.network.endpoint.sysctls': 'x=1' } } },
    'services.web.networks.front.driver_opts.com.docker.network.endpoint.sysctls',
  ],
]

for (const [edit, path] of REFUSED) {
  test(`refused by name: ${path} = ${JSON.stringify(edit)}`, t => {
    const verdict = validate(t, edit)
    assert.equal(verdict.kind, 'refused')
    assert.ok(verdict.hint.includes(`(${path})`), verdict.hint)
    assert.match(verdict.hint, /Kovo sets up the lab networks itself/)
    assert.equal(verdict.services.flatMap(s => s.logTail).length, 1, 'one problem, reported once')
  })
}

test('refused by name: network_mode host and an external network', t => {
  const host = validate(t, { service: { network_mode: 'host', networks: undefined } })
  assert.equal(host.kind, 'refused')
  assert.match(host.hint, /\(services\.worker\.network_mode\) uses network_mode: host/)
  const external = validate(t, { network: { name: 'other_default', external: true } })
  assert.equal(external.kind, 'refused')
  assert.match(external.hint, /\(networks\.front\) joins network other_default .*Remove `external`/)
})

test('a refusal points at the line of the lab file', t => {
  const text = `services: {}\nnetworks:\n  front:\n    driver_opts:\n      ${BRIDGE_NAME}: mybridge\n`
  assert.match(
    validate(t, { ...opts({ [BRIDGE_NAME]: 'mybridge' }), text }).hint,
    /lab\.compose\.yml line 5 /,
  )
})

test('two plain networks with aliases, and settings equal to what Kovo uses, are allowed', t => {
  const plain = validate(t, {})
  assert.equal(plain.kind, 'allowed', plain.hint)
  const spelledOut = validate(t, {
    network: {
      driver: 'bridge',
      driver_opts: {},
      internal: true,
      attachable: true,
      enable_ipv4: true,
      enable_ipv6: false,
      ipam: { driver: 'default' },
      labels: { team: 'a' },
    },
    endpoint: { aliases: ['app'], priority: 1, gw_priority: 1, interface_name: 'eth0' },
  })
  assert.equal(spelledOut.kind, 'allowed', spelledOut.hint)
})

test('the lab files in the install guide pass', () => {
  const dir = join(ROOT, 'docs/llms-install')
  const samples = readdirSync(dir)
    .filter(file => file.endsWith('.md'))
    .flatMap(file =>
      [...readFileSync(join(dir, file), 'utf8').matchAll(/^```yaml\n([\s\S]*?)^```/gm)].map(m => ({
        file,
        text: m[1],
      })),
    )
    .filter(({ text }) => load(text)?.services)
  assert.ok(samples.length > 0, 'the guide shows lab files')
  // `docker compose config` makes the guide's relative paths absolute, from the lab file's folder.
  const absolute = path => resolve(ROOT, '.kovo', path)
  for (const { file, text } of samples) {
    const model = load(text)
    model.networks ??= { default: { name: `${PROJECT}_default`, ipam: {} } }
    for (const svc of Object.values(model.services)) {
      svc.networks ??= { default: null }
      const build = typeof svc.build === 'string' ? { context: svc.build } : svc.build
      if (build) svc.build = { ...build, context: absolute(build.context) }
      svc.volumes = (svc.volumes ?? []).map(volume => {
        const [source, target] = volume.split(':')
        return source.startsWith('.')
          ? { type: 'bind', source: absolute(source), target }
          : { type: 'volume', source, target }
      })
    }
    const found = labComposeViolations(model, {
      root: ROOT,
      hostRoot: ROOT,
      project: PROJECT,
      text,
    })
    assert.deepEqual(found, [], `${file}:\n${text}`)
  }
})
