/**
 * `lab-egress.mjs` writes the override that seals a lab, and three siblings hold its parts: what the gate is and may let out, the
 * gate of the image builds, and what the gates blocked. Each part runs here over fakes (no Docker, no network), and no part
 * imports the entry point back.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import test from 'node:test'

const egress: any = await import('../packages/cli/src/lab-egress.mjs' as string)
const gate: any = await import('../packages/cli/src/lab-egress-gate.mjs' as string)
const buildGate: any = await import('../packages/cli/src/lab-egress-build-gate.mjs' as string)
const report: any = await import('../packages/cli/src/lab-egress-report.mjs' as string)
const SRC = resolve(import.meta.dirname, '../packages/cli/src')
const PROJECT = 'kovo-lab-app-a-000000000000'
const NET = { subnet: '10.9.8.0/24', gate: '10.9.8.254' }

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const bad = (stderr: string) => ({ code: 1, stdout: '', stderr })
const events = (...lines: object[]) => lines.map(l => `${JSON.stringify(l)}\n`).join('')
const LISTENING = { kovoEgress: 'listening', phase: 'build' }

test('the entry point hands out the very exports of its parts, and no part imports it back', () => {
  for (const name of ['EGRESS_SERVICE', 'GATE_PORT']) assert.equal(egress[name], gate[name], name)
  assert.equal(egress.composeLiteral, gate.literal)
  for (const name of Object.keys(buildGate)) assert.equal(egress[name], buildGate[name], name)
  // `egressReport` is only for the build gate.
  for (const name of Object.keys(report).filter(n => n !== 'egressReport'))
    assert.equal(egress[name], report[name], name)
  for (const part of ['gate', 'build-gate', 'report'])
    assert.doesNotMatch(
      readFileSync(resolve(SRC, `lab-egress-${part}.mjs`), 'utf8'),
      /'\.\/lab-egress\.mjs'/,
      part,
    )
})

test('a gate lets out what its phase allows, and never a faked host', () => {
  const listed = [{ host: 'api.example' }, { host: 'faked.example' }]
  const fakes = [{ name: 'faked.example', host: 'emulate', port: 9443 }]
  const runtime = gate.gateConfig({ kind: 'runtime' }, listed, ['web'], [NET.gate], [], fakes)
  assert.deepEqual(runtime.allow, ['api.example', 'web'])
  assert.deepEqual(runtime.resolve, ['api.example', 'faked.example'])
  assert.deepEqual(runtime.beyond, { kind: 'refuse' })
  assert.deepEqual(runtime.dns, [{ address: NET.gate, port: 53 }])

  const build = (reach: object) =>
    gate.gateConfig({ kind: 'build', reach, fakedHosts: ['faked.example'] }, [], [], [], [], [])
  const locked = build({ kind: 'locked', hosts: ['dl.example'] })
  assert.ok(locked.allow.includes('dl.example') && locked.allow.includes('registry.npmjs.org'))
  assert.deepEqual(locked.beyond, { kind: 'follow', except: ['faked.example'] })
  const learn = build({ kind: 'learn', hosts: [], hostAddresses: ['192.0.2.1'] })
  assert.deepEqual(learn.beyond, {
    ...{ kind: 'learn', except: ['faked.example'], hostAddresses: ['192.0.2.1'] },
  })
  assert.throws(() => build({ kind: 'other', hosts: [] }), /unexpected build reach/)
})

test('a gate container has no rights of its own, and Compose reads its config back unchanged', () => {
  const service = gate.gateContainer({ allow: ['a$b'] })
  assert.deepEqual(
    [service.user, service.read_only, service.cap_drop, service.security_opt, service.init],
    ['node', true, ['ALL'], ['no-new-privileges:true'], true],
  )
  assert.equal(service.environment.KOVO_EGRESS_GATE, '{"allow":["a$$b"]}')
})

/** A build gate started on an engine whose gate container logs `log` and is `running` or not, with every engine call. */
async function start(log: string, running = true) {
  const calls: string[] = []
  const engine = {
    docker: async (args: string[]) => {
      calls.push(args.join(' '))
      if (args[0] === 'logs') return ok(log)
      return ok(args[0] === 'inspect' ? `${running}\n` : '')
    },
    compose: async (args: string[]) => {
      calls.push(`compose ${args.includes('up') ? 'up' : args.join(' ')}`)
      return ok()
    },
  }
  const started = await buildGate.startBuildGate({ now: () => 0, sleep: async () => {} }, engine, {
    ...{ project: PROJECT, externalServices: [{ host: 'faked.example' }], network: 'n', net: NET },
    ...{ reach: { kind: 'locked', hosts: [] }, fakedHosts: ['faked.example'], deadline: 0 },
  })
  return { started, calls }
}

test('the build gate gets its route out after it started, and is removed when it does not listen', async () => {
  const name = `${PROJECT}-kovo-egress-build`
  const up = await start(events(LISTENING))
  assert.equal(up.started.kind, 'started')
  assert.equal(up.started.proxy, `http://${NET.gate}:3128`)
  assert.ok(!up.started.allow.includes('faked.example'))
  assert.deepEqual(up.calls, [
    ...[`rm -f ${name}`, 'compose up', `network connect bridge ${name}`, `logs ${name}`],
  ])
  const down = await start('boom\n', false)
  assert.deepEqual(down.started, {
    kind: 'failed',
    reason: "Kovo's build egress gate did not start: boom",
  })
  assert.equal(down.calls.at(-1), `rm -f ${name}`)
})

test('a stopped build gate tells what it blocked and reached, or that its log could not be read', async () => {
  const blocked = { kovoEgress: 'blocked', phase: 'build', host: 'b.example', via: 'dns' }
  const reached = { kovoEgress: 'reached', host: 'a.example' }
  const stop = (logs: object) =>
    buildGate.stopBuildGate(
      { docker: async ([verb]: string[]) => (verb === 'logs' ? logs : ok()) },
      { name: 'g' },
    )
  assert.deepEqual(await stop(ok(events(LISTENING, blocked, reached))), {
    ...{ attempts: [{ host: 'b.example', phase: 'build', via: 'dns' }], askers: [], warnings: [] },
    reached: { kind: 'read', hosts: ['a.example'] },
  })
  const unread = await stop(bad('gone'))
  assert.deepEqual(unread.reached, { kind: 'unread' })
  assert.equal(unread.warnings[0].code, 'egress_log_unread')
})

test('the runtime report reads the gate through the override that defines it', async () => {
  const line = { kovoEgress: 'blocked', phase: 'runtime', host: 'c.example', via: 'tls' }
  const other = { ...line, phase: 'build' }
  let asked: unknown
  const lab = async (args: string[], options: { input: Buffer }) => {
    asked = [args, options.input.toString()]
    return ok(`{"kovoEgress":"blo\n${events(line, other, { ...line, via: 'other' })}`)
  }
  const read = await report.runtimeEgressReport(lab, 'OVERRIDE')
  assert.deepEqual(asked, [
    ['-f', '-', 'logs', '--no-color', '--no-log-prefix', 'kovo-egress'],
    'OVERRIDE',
  ])
  assert.deepEqual(read.attempts, [{ host: 'c.example', phase: 'runtime', via: 'tls' }])
})
