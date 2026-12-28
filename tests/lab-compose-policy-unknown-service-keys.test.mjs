// The lab policy fails closed: a service key it does not know is refused. The values are `docker compose config` output.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { validateLabCompose } from '../packages/cli/src/lab-compose-validate.mjs'

const verdict = (t, extra) => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-policy-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const model = {
    name: 'shop',
    networks: { default: { name: 'shop_default', ipam: {} } },
    services: {
      web: {
        command: null,
        entrypoint: null,
        image: 'alpine',
        networks: { default: null },
        ...extra,
      },
    },
  }
  return validateLabCompose(model, {
    root,
    hostRoot: root,
    project: 'shop',
    text: 'services:\n  web:\n    image: alpine\n',
    shown: 'lab.yml',
  })
}
const isAllowed = v =>
  v.kind === 'allowed' ||
  v.ok === true ||
  (Array.isArray(v.violations) && v.violations.length === 0)
test('reference: a plain service is allowed, and a privileged one is refused', t => {
  assert.equal(isAllowed(verdict(t, {})), true, JSON.stringify(verdict(t, {})))
  assert.equal(isAllowed(verdict(t, { privileged: true })), false)
})
for (const [name, extra] of Object.entries({
  'the engine socket through use_api_socket': { use_api_socket: true },
  'a privileged post_start hook': { post_start: [{ command: ['true'], privileged: true }] },
  'a privileged pre_stop hook': { pre_stop: [{ command: ['true'], privileged: true }] },
  'a provider program on the host': { provider: { type: 'some-plugin' } },
  'another container runtime': { runtime: 'runc-custom' },
  'a cgroup outside the lab': { cgroup_parent: '/system.slice' },
  'host GPUs': { gpus: [{ count: -1 }] },
  'a key nobody knows yet': { not_a_key_yet: true },
}))
  test(`refuses ${name}`, t => assert.equal(isAllowed(verdict(t, extra)), false))
test('an ordinary hook stays allowed', t =>
  assert.equal(isAllowed(verdict(t, { post_start: [{ command: ['true'] }] })), true))

/** A refusal must name the path of the setting, so the agent knows what to remove. */
const refusedAt = (v, path) => {
  assert.equal(v.kind, 'refused', path)
  assert.ok(v.hint.includes(`(${path})`), v.hint)
  assert.equal(v.services.flatMap(s => s.logTail).length, 1, 'one problem, reported once')
}
const hooked = hook => ({ post_start: [{ command: ['true'] }, hook] })
for (const [path, extra] of [
  ['use_api_socket', { use_api_socket: true }],
  ['provider', { provider: { type: 'some-plugin' } }],
  ['runtime', { runtime: 'runc-custom' }],
  ['cgroup_parent', { cgroup_parent: '/system.slice' }],
  ['gpus', { gpus: [{ count: -1 }] }],
  ['models', { models: { llm: { endpoint_var: 'URL' } } }],
  ['logging', { logging: { driver: 'syslog' } }],
  ['not_a_key_yet', { not_a_key_yet: true }],
  ['not_a_key_yet', { not_a_key_yet: false }],
  ['privileged', { privileged: true }],
  [
    'deploy.resources.reservations.devices',
    { deploy: { resources: { reservations: { devices: [{ count: -1 }] } } } },
  ],
  ['deploy.replicas', { deploy: { replicas: 2 } }],
  ['deploy', { deploy: 'text' }],
  ['post_start[1].privileged', hooked({ command: ['true'], privileged: true })],
  ['post_start[1].not_a_key_yet', hooked({ command: ['true'], not_a_key_yet: true })],
  ['post_start[1]', hooked('true')],
  ['post_start[1]', hooked(null)],
  ['post_start[1]', hooked(['true'])],
  ['post_start', { post_start: { command: ['true'] } }],
  ['pre_stop', { pre_stop: 'true' }],
  ['pre_stop[0].not_a_key_yet', { pre_stop: [{ command: ['true'], not_a_key_yet: 1 }] }],
])
  test(`refused by name: ${path} = ${JSON.stringify(extra)}`, t =>
    refusedAt(verdict(t, extra), `services.web.${path}`))

for (const [what, extra] of Object.entries({
  'hooks with every ordinary key': {
    post_start: [
      {
        command: ['true'],
        user: 'root',
        working_dir: '/',
        environment: { A: '1' },
        privileged: false,
      },
    ],
    pre_stop: [{ command: ['true'] }],
  },
  'keys with no value': { gpus: [], provider: null, runtime: undefined, deploy: { placement: {} } },
  'an extension key, which Compose ignores': { 'x-note': { a: 1 } },
  'CPU and memory limits, in both forms': {
    cpus: 0.5,
    mem_limit: '1073741824',
    deploy: { resources: { limits: { cpus: '0.5', memory: '1073741824' } }, placement: {} },
  },
}))
  test(`allowed: ${what}`, t => {
    const v = verdict(t, extra)
    assert.equal(v.kind, 'allowed', v.hint)
  })

const topLevel = (extra, text = '') =>
  validateLabCompose(
    { name: 'shop', services: { web: { image: 'alpine' } }, ...extra },
    { root: '/r', hostRoot: '/r', project: 'shop', text, shown: 'lab.yml' },
  )
test('a top-level key Kovo does not know is refused by name, at its line', () => {
  refusedAt(topLevel({ models: { llm: { model: 'some/model' } } }), 'models')
  refusedAt(topLevel({ not_a_key_yet: true }), 'not_a_key_yet')
  const text = 'services:\n  web:\n    image: alpine\nmodels:\n  llm:\n    model: some/model\n'
  assert.match(
    topLevel({ models: { llm: { model: 'some/model' } } }, text).hint,
    /lab\.yml line 4 \(models\)/,
  )
})
test('the standard top-level keys and extension keys are allowed', () => {
  const v = topLevel({
    version: '3',
    networks: {},
    volumes: { data: {} },
    configs: { a: { content: 'x' } },
    secrets: {},
    'x-env': { A: '1' },
  })
  assert.equal(v.kind, 'allowed', v.hint)
})
