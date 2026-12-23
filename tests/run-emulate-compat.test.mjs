/**
 * Emulate compatibility probe runner: the full-run path of `scripts/emulate-compat/run.mts` spawned as a real process
 * against a fake `docker` shim on PATH (no Docker, no network). Covers the Docker-missing exit, last-line JSON parsing
 * of the probe stdout, a failing probe container, and container/network cleanup in `finally` and on SIGTERM.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { parseRun, renderMarkdown } from '../scripts/emulate-compat/table.mts'

const ROOT = resolve(import.meta.dirname, '..')
const RUNNER = join(ROOT, 'scripts', 'emulate-compat', 'run.mts')
const FIXTURE = join(ROOT, 'tests', 'fixtures', 'emulate-compat', 'recorded-results.json')

/** Fake `docker`: logs every argv as one JSON line, then acts per FAKE_DOCKER_PROBE for the attached probe run. */
const SHIM = `#!${process.execPath}
const { appendFileSync, existsSync, readFileSync, writeFileSync } = require('node:fs')
const argv = process.argv.slice(2)
appendFileSync(process.env.FAKE_DOCKER_LOG, JSON.stringify(argv) + '\\n')
if (argv[0] === 'version') console.log('27.0.0')
else if (argv[0] === 'network' && argv[1] === 'create') console.log('net-id')
else if (argv[0] === 'run' && argv[1] === '-d') console.log('container-id')
else if (argv[0] === 'logs') console.log('emulate log line')
else if (argv[0] === 'rm' && existsSync(process.env.FAKE_DOCKER_PID)) {
  // Like real Docker: removing the probe container ends its attached \`docker run\`.
  try {
    process.kill(Number(readFileSync(process.env.FAKE_DOCKER_PID, 'utf8')), 'SIGKILL')
  } catch (err) {
    if (err.code !== 'ESRCH') throw err
  }
}
else if (argv[0] === 'run') {
  const mode = process.env.FAKE_DOCKER_PROBE
  if (mode === 'fail') { console.error('probe boom'); process.exit(3) }
  if (mode === 'sigterm') {
    writeFileSync(process.env.FAKE_DOCKER_PID, String(process.pid))
    process.kill(process.ppid, 'SIGTERM')
    setInterval(() => {}, 1000)
  } else {
    console.log('npm notice: some noise before the document')
    console.log(JSON.stringify(JSON.parse(readFileSync(process.env.FAKE_DOCKER_DOC, 'utf8'))))
  }
}
`

function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-emulate-run-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'docker'), SHIM)
  chmodSync(join(bin, 'docker'), 0o755)
  const log = join(dir, 'docker.log')
  writeFileSync(log, '')
  const results = join(dir, 'results.json')
  const layerResults = join(dir, 'results-layer.json')
  const out = join(dir, 'table.md')
  const env = probe => ({
    ...process.env,
    PATH: bin,
    FAKE_DOCKER_LOG: log,
    FAKE_DOCKER_DOC: FIXTURE,
    FAKE_DOCKER_PID: join(dir, 'probe.pid'),
    FAKE_DOCKER_PROBE: probe,
  })
  const calls = () =>
    readFileSync(log, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(line => JSON.parse(line))
  const args = ['--results', results, '--layer-results', layerResults, '--out', out]
  return { dir, bin, results, layerResults, out, env, calls, args }
}

/** The container names and network the run created, read back from its own docker calls. */
function created(calls) {
  const network = calls.find(c => c[0] === 'network' && c[1] === 'create').at(-1)
  const names = calls.filter(c => c[0] === 'run').map(c => c[c.indexOf('--name') + 1])
  return { network, names }
}

function assertCleanedUp(calls) {
  const { network, names } = created(calls)
  assert.equal(names.length, 2)
  for (const name of names)
    assert.ok(
      calls.some(c => c[0] === 'rm' && c[1] === '-f' && c[2] === name),
      `container ${name} removed`,
    )
  assert.ok(calls.some(c => c[0] === 'network' && c[1] === 'rm' && c[2] === network))
}

test('full run exits 4 when no docker binary is on PATH', t => {
  const { dir, results, out, env, args } = setup(t)
  const empty = join(dir, 'empty')
  mkdirSync(empty)
  const r = spawnSync(process.execPath, [RUNNER, ...args], {
    encoding: 'utf8',
    env: { ...env('ok'), PATH: empty },
  })
  assert.equal(r.status, 4, r.stderr)
  assert.match(r.stderr, /Docker is not available/)
  assert.equal(existsSync(results) || existsSync(out), false)
})

test('full run parses the last stdout line of the probe, writes results + table, and cleans up', t => {
  const { results, out, env, calls, args } = setup(t)
  const r = spawnSync(process.execPath, [RUNNER, ...args], { encoding: 'utf8', env: env('ok') })
  assert.equal(r.status, 0, r.stderr)
  const run = parseRun(JSON.parse(readFileSync(FIXTURE, 'utf8')))
  assert.deepEqual(JSON.parse(readFileSync(results, 'utf8')), run)
  assert.equal(readFileSync(out, 'utf8'), renderMarkdown(run, null))
  const log = calls()
  assert.ok(log.some(c => c[0] === 'build'))
  for (const c of log.filter(c => c[0] === 'run')) {
    assert.ok(c.includes('--cap-drop=ALL') && c.includes('--read-only'))
    assert.ok(!c.includes('--network=host') && !c.join(' ').includes('docker.sock'))
  }
  assert.deepEqual(log.find(c => c[0] === 'network' && c[1] === 'create').slice(2, 3), [
    '--internal',
  ])
  assertCleanedUp(log)
})

test('a failing probe container exits 1, prints the emulate log tail, and still cleans up', t => {
  const { results, out, env, calls, args } = setup(t)
  const r = spawnSync(process.execPath, [RUNNER, ...args], { encoding: 'utf8', env: env('fail') })
  assert.equal(r.status, 1)
  assert.match(r.stderr, /probe container exited 3/)
  assert.match(r.stderr, /Emulate log tail:\nemulate log line/)
  assert.equal(existsSync(results) || existsSync(out), false)
  assertCleanedUp(calls())
})

test('SIGTERM during the probe exits 143 and removes the containers and the network', t => {
  const { dir, results, env, calls, args } = setup(t)
  const pidFile = join(dir, 'probe.pid')
  t.after(() => {
    if (!existsSync(pidFile)) return
    try {
      process.kill(Number(readFileSync(pidFile, 'utf8')), 'SIGKILL')
    } catch (err) {
      if (err.code !== 'ESRCH') throw err
    }
  })
  // The fake probe container signals the runner (its parent) once it is attached, then hangs until `docker rm -f`.
  const r = spawnSync(process.execPath, [RUNNER, ...args], {
    encoding: 'utf8',
    env: env('sigterm'),
  })
  assert.equal(r.status, 143, r.stderr)
  assert.ok(existsSync(pidFile), 'probe container started before the runner exited')
  assert.equal(existsSync(results), false)
  assertCleanedUp(calls())
})

test('run mode rejects duplicate or mode-mismatched flags with exit 8', () => {
  for (const argv of [
    ['--out', 'a.md', '--out', 'b.md'],
    ['--render', FIXTURE, '--results', 'x.json'],
    ['--results'],
  ]) {
    const r = spawnSync(process.execPath, [RUNNER, ...argv], { encoding: 'utf8' })
    assert.equal(r.status, 8, argv.join(' '))
    assert.match(r.stderr, /^usage: /)
  }
})

/** The fixture's records for the services the layer serves, as the probe container prints them through the layer. */
function layerDocument(dir) {
  const plain = JSON.parse(readFileSync(FIXTURE, 'utf8'))
  const doc = {
    ...plain,
    records: plain.records.map(r => ({ ...r, result: { kind: 'works' } })),
  }
  const path = join(dir, 'layer-doc.json')
  writeFileSync(path, JSON.stringify(doc))
  return path
}

test('--through-layer runs the layer from the repo (read-only) in front of Emulate and joins the plain run', t => {
  const { dir, results, layerResults, out, env, calls, args } = setup(t)
  writeFileSync(results, readFileSync(FIXTURE, 'utf8'))
  const r = spawnSync(process.execPath, [RUNNER, '--through-layer', ...args], {
    encoding: 'utf8',
    env: { ...env('ok'), FAKE_DOCKER_DOC: layerDocument(dir) },
  })
  assert.equal(r.status, 0, r.stderr)
  const plain = parseRun(JSON.parse(readFileSync(FIXTURE, 'utf8')))
  const layer = parseRun(JSON.parse(readFileSync(layerResults, 'utf8')))
  assert.ok(layer.records.every(rec => rec.result.kind === 'works'))
  assert.equal(
    readFileSync(results, 'utf8'),
    readFileSync(FIXTURE, 'utf8'),
    'the plain results are left as they were',
  )
  assert.equal(readFileSync(out, 'utf8'), renderMarkdown(plain, layer))
  assert.match(r.stdout, /^clerk +works 3 {2}differs 0 {2}missing 0 {2}unsafe 0$/m)

  const log = calls()
  const [server, probe] = log.filter(c => c[0] === 'run')
  const services = readdirSync(
    join(ROOT, 'packages', 'cli', 'assets', 'emulate-compat', 'services'),
  )
    .map(f => f.replace(/\.mjs$/, ''))
    .sort()
    .join(',')
  const mount = server[server.indexOf('--volume') + 1]
  assert.equal(
    mount,
    `${join(ROOT, 'packages', 'cli', 'assets', 'emulate-compat')}:/opt/kovo-compat:ro`,
  )
  assert.deepEqual(server.slice(server.indexOf('/opt/kovo-compat/layer.mjs')), [
    '/opt/kovo-compat/layer.mjs',
    'start',
    '--host',
    '0.0.0.0',
    '--seed',
    '/opt/probe/seed.json',
    '--service',
    services,
  ])
  assert.ok(probe.includes(`PROBE_SERVICES=${services}`))
  for (const c of [server, probe])
    assert.ok(c.includes('--cap-drop=ALL') && c.includes('--read-only'))
  // Transparent mode, as in a lab: the faked vendor hosts name the layer's container, which serves them over HTTPS
  // with a leaf from a throwaway CA the probe trusts; the folder holding them is gone once the run ends.
  const aliases = server.flatMap((arg, i) => (server[i - 1] === '--network-alias' ? [arg] : []))
  assert.ok(
    aliases.includes('emulate') && aliases.includes('checkout.stripe.com'),
    aliases.join(' '),
  )
  assert.ok(aliases.includes('billing.stripe.com') && aliases.includes('api.stripe.com'))
  assert.ok(server.includes('KOVO_COMPAT_TLS=/opt/kovo-tls/fake-tls.json'))
  assert.ok(probe.includes('NODE_EXTRA_CA_CERTS=/opt/kovo-tls/lab-ca.pem'))
  const tlsMount = server[server.lastIndexOf('--volume') + 1]
  assert.match(tlsMount, /:\/opt\/kovo-tls:ro$/)
  assert.ok(probe.includes(tlsMount), 'the probe mounts the same folder (for the CA certificate)')
  assert.equal(existsSync(tlsMount.slice(0, -':/opt/kovo-tls:ro'.length)), false)
  assertCleanedUp(log)
})

test('--through-layer without a plain run, or with a run that does not join, fails and writes nothing', t => {
  const missing = setup(t)
  const r = spawnSync(process.execPath, [RUNNER, '--through-layer', ...missing.args], {
    encoding: 'utf8',
    env: missing.env('ok'),
  })
  assert.equal(r.status, 1)
  assert.match(r.stderr, /ENOENT.*results\.json/)
  assert.equal(missing.calls().length, 0, 'no Docker call without the plain run to join')
  assert.equal(existsSync(missing.layerResults) || existsSync(missing.out), false)

  const odd = setup(t)
  writeFileSync(odd.results, readFileSync(FIXTURE, 'utf8'))
  const doc = JSON.parse(readFileSync(layerDocument(odd.dir), 'utf8'))
  doc.records.push({
    service: 'clerk',
    call: 'a call the plain run lacks',
    result: { kind: 'works' },
  })
  writeFileSync(join(odd.dir, 'odd.json'), JSON.stringify(doc))
  const joined = spawnSync(process.execPath, [RUNNER, '--through-layer', ...odd.args], {
    encoding: 'utf8',
    env: { ...odd.env('ok'), FAKE_DOCKER_DOC: join(odd.dir, 'odd.json') },
  })
  assert.equal(joined.status, 1)
  assert.match(joined.stderr, /a call the plain run lacks, which the plain run does not/)
  assert.equal(existsSync(odd.layerResults) || existsSync(odd.out), false)
  assertCleanedUp(odd.calls())
})

test('--through-layer is a run-mode flag: with --render it is a usage error', () => {
  const r = spawnSync(process.execPath, [RUNNER, '--render', FIXTURE, '--through-layer'], {
    encoding: 'utf8',
  })
  assert.equal(r.status, 8)
  assert.match(r.stderr, /^usage: .*--through-layer/)
})
