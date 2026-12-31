// @linux-only: the last two cases need Docker
/**
 * What an app stores at a lab's stand-ins (Stripe, S3, Resend, GitHub, Slack, Clerk) is there after a restart, as its
 * database is, and gone after `kovo lab down`. A forged credential is refused on the kept data too, and a service that
 * started without its data is named, with the pages of the app that may fail. The layer runs here with a small stand-in for
 * Emulate, the CLI with a fake engine. The last tests run the real Emulate with the vendors' own libraries, and Kovo's own
 * image under `docker compose`, with `KOVO_REQUIRE_DOCKER_TESTS=1`.
 *
 * @landing-docker-images node:24-alpine
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { openKeeper } from '../packages/cli/assets/emulate-compat/keep/keeper.mjs'
import { startLayer } from '../packages/cli/assets/emulate-compat/layer.mjs'
import { labDown } from '../packages/cli/src/lab-boot.mjs'
import { writeEmulateBuildContext } from '../packages/cli/src/lab-emulate-layer.mjs'
import { claimPort } from './helpers/claimed-port.ts'
import { idleSandbox } from './helpers/idle-sandbox.ts'
import { docker, needsDocker, probeImageWith, runScript } from './helpers/real-emulate.mjs'
import { standInLab } from './helpers/stand-in-lab.mjs'
import { strangerOwned, strangerOwner } from './helpers/owner-labels.ts'

const SMALL_EMULATE = resolve(
  import.meta.dirname,
  'fixtures/emulate-compat/small-emulate/dist/index.js',
)
const SEEDED = 'ghp_seeded_for_keep'

function folder(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-keep-data-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The layer for GitHub over the small Emulate; `start(seedMore)` starts it on the same folder and port. */
async function smallLab(t) {
  const dir = folder(t)
  const port = await claimPort(t)
  const stateDir = join(dir, 'state')
  const logs = []
  const start = async (seedMore = {}) => {
    const seed = {
      tokens: { [SEEDED]: { login: 'ada' } },
      github: { port, baseUrl: `http://127.0.0.1:${port}`, ...seedMore },
    }
    const seedPath = join(dir, 'seed.json')
    writeFileSync(seedPath, JSON.stringify(seed))
    const layer = await startLayer({
      argv: ['start', '--host', '127.0.0.1', '--seed', seedPath, '--service', 'github'],
      emulateCommand: [process.execPath, SMALL_EMULATE],
      tlsFile: null,
      log: line => logs.push(line),
      stateDir,
    })
    t.after(() => layer.stop())
    return layer
  }
  const call = async (method, path, { token = SEEDED, body } = {}) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method,
      headers: {
        ...(token === null ? {} : { authorization: `Bearer ${token}` }),
        'content-type': 'application/json',
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    return { status: res.status, json: await res.json() }
  }
  const report = () => JSON.parse(readFileSync(join(stateDir, 'report.json'), 'utf8'))
  return { stateDir, logs, start, call, report }
}

/** Every file and folder under `dir`, with its mode. */
const modesUnder = dir =>
  readdirSync(dir, { recursive: true, encoding: 'utf8' }).map(name => {
    const stat = statSync(join(dir, name))
    return [stat.isDirectory() ? 'folder' : 'file', stat.mode & 0o777]
  })

test('notes and issued tokens stay over a stop, the files are private, and a forged token is still refused', async t => {
  const lab = await smallLab(t)
  const first = await lab.start({ notes: ['seeded'] })
  assert.deepEqual(lab.report(), [{ service: 'github', data: 'new' }])
  await lab.call('POST', '/notes', { body: { text: 'from the app' } })
  const issued = (
    await lab.call('POST', '/login/oauth/access_token', { token: null, body: { code: 'x' } })
  ).json.access_token
  await first.stop()

  await lab.start({ notes: ['seeded'] })
  assert.deepEqual(lab.report(), [{ service: 'github', data: 'restored' }])
  for (const token of [SEEDED, issued])
    assert.deepEqual((await lab.call('GET', '/notes', { token })).json.notes, [
      'default',
      'seeded',
      'from the app',
    ])
  assert.equal((await lab.call('GET', '/notes', { token: 'gho_forged' })).status, 401)

  assert.equal(statSync(lab.stateDir).mode & 0o777, 0o700)
  for (const [kind, mode] of modesUnder(lab.stateDir))
    assert.equal(mode, kind === 'folder' ? 0o700 : 0o600)
  for (const secret of [SEEDED, issued])
    assert.ok(!lab.logs.join('\n').includes(secret), 'no token in the log')
})

test('an answered write is on the disk before its answer', async t => {
  const lab = await smallLab(t)
  await lab.start()
  const file = join(lab.stateDir, 'github.state')
  for (const text of ['one-marker', 'two-marker']) {
    await lab.call('POST', '/notes', { body: { text } })
    assert.ok(readFileSync(file).includes(text), text)
  }
})

/** The keeper of GitHub's data over an Emulate that answers every snapshot, until `stop`. */
async function openKept(dir) {
  const logs = []
  const keeper = await openKeeper({
    ...{ dir, services: ['github'], seed: {}, renew: async () => [] },
    log: line => logs.push(line),
  })
  const channel = keeper.channel()
  const emulate = message => {
    if (message.type !== 'kovo:snapshot') return
    const { type, id } = message
    channel.answer({ type, id, kind: 'taken', state: Buffer.from('all notes') }, emulate)
  }
  channel.answer({ type: 'kovo:hello', kind: 'ready' }, emulate)
  const [answered] = (await keeper.begin()).get('github')
  const stop = async () => {
    await keeper.finish()
    channel.closed()
  }
  return { logs, stop, answers: method => answered.onResponse({}, { method }) }
}

test('what was saved at the stop stays: neither a read just before it nor a write still under way saves again without Emulate', async t => {
  const dir = folder(t)
  t.mock.timers.enable({ apis: ['setTimeout'] })
  for (const late of [
    async () => t.mock.timers.runAll(),
    async kept => {
      await kept.answers('GET')
      t.mock.timers.runAll()
    },
    kept => kept.answers('POST'),
  ]) {
    const kept = await openKept(dir)
    await kept.answers('GET')
    await kept.stop()
    await late(kept)
    await new Promise(resolve => setImmediate(resolve))
    assert.deepEqual(
      kept.logs.filter(line => line.includes('not saved')),
      [],
    )
    await (await openKept(dir)).stop()
    const report = JSON.parse(readFileSync(join(dir, 'report.json'), 'utf8'))
    assert.deepEqual(report, [{ service: 'github', data: 'restored' }], String(late))
  }
})

test('another seed and a damaged file each start the service anew and are reported; a failed save leaves what was saved before', async t => {
  const lab = await smallLab(t)
  const store = async (...seed) => {
    const layer = await lab.start(...seed)
    await lab.call('POST', '/notes', { body: { text: 'old' } })
    await layer.stop()
  }
  const lost = async (why, ...seed) => {
    const layer = await lab.start(...seed)
    assert.deepEqual(lab.report(), [{ service: 'github', data: 'lost', why }])
    assert.ok(!(await lab.call('GET', '/notes')).json.notes.includes('old'), why)
    await layer.stop()
  }
  await store()
  await lost('seed_changed', { notes: ['another'] })
  await store({ notes: ['another'] })
  writeFileSync(join(lab.stateDir, 'github.state'), 'cut sho')
  await lost('unreadable', { notes: ['another'] })

  await store({ notes: ['another'] })
  process.env.SMALL_EMULATE_NO_SNAPSHOT = '1'
  try {
    const layer = await lab.start({ notes: ['another'] })
    assert.equal(
      (await lab.call('POST', '/notes', { body: { text: 'unsaved' } })).status,
      200,
      'the lab runs on',
    )
    await layer.stop()
  } finally {
    delete process.env.SMALL_EMULATE_NO_SNAPSHOT
  }
  assert.match(
    lab.logs.join('\n'),
    /service=github last changes not saved, so a restart will not have them: .*no snapshot today/,
  )
  const layer = await lab.start({ notes: ['another'] })
  assert.deepEqual(lab.report(), [{ service: 'github', data: 'older' }])
  const { notes } = (await lab.call('GET', '/notes')).json
  assert.deepEqual([notes.includes('old'), notes.includes('unsaved')], [true, false])
  await layer.stop()
  await (await lab.start({ notes: ['another'] })).stop()
  assert.deepEqual(lab.report(), [{ service: 'github', data: 'restored' }], 'saves work again')
})

test('a folder the layer cannot write to: the lab runs without keeping data, and says so', async t => {
  if (process.getuid?.() === 0) return t.skip('root writes everywhere')
  const lab = await smallLab(t)
  mkdirSync(join(lab.stateDir, '..', 'locked'), { mode: 0o500 })
  const locked = join(lab.stateDir, '..', 'locked')
  const seedPath = join(lab.stateDir, '..', 'locked-seed.json')
  const port = await claimPort(t)
  writeFileSync(seedPath, JSON.stringify({ github: { port, baseUrl: `http://127.0.0.1:${port}` } }))
  const logs = []
  const layer = await startLayer({
    argv: ['start', '--host', '127.0.0.1', '--seed', seedPath, '--service', 'github'],
    emulateCommand: [process.execPath, SMALL_EMULATE],
    tlsFile: null,
    log: line => logs.push(line),
    stateDir: join(locked, 'state'),
  })
  await layer.stop()
  assert.match(logs.join('\n'), /kovo-compat data=not-kept: EACCES/)
})

// The CLI, on a fake engine.

const VOLUME = 'kovo-stand-in-data-emulate'
const rows = (github, stripe) =>
  JSON.stringify([
    { service: 'github', ...github },
    { service: 'stripe', ...stripe },
  ])
const RESTORED = { data: 'restored' }
const NEW = { data: 'new' }
const lostWarnings = result =>
  result.warnings.filter(w => w.code === 'lab_stand_in_data_lost').map(w => w.message)

test("the sidecar Kovo builds gets a volume of the lab's project for its data; one the lab file builds does not", async t => {
  const own = await standInLab(t, { report: rows(NEW, NEW) })
  const ready = await own.boot()
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  assert.deepEqual(lostWarnings(ready), [], 'a first boot lost nothing')
  const override = own.state.overrides.at(-1)
  const { services, volumes } = JSON.parse(override.replaceAll(/!(?:reset|override) /g, ''))
  assert.deepEqual(
    volumes[VOLUME],
    {},
    "no `name` or `external`: compose labels it as the lab's, so `lab down` removes it",
  )
  assert.equal(services.emulate.environment.KOVO_COMPAT_STATE, '/var/lib/kovo-compat')
  assert.deepEqual(
    services.emulate.volumes.filter(v => v.source === VOLUME),
    [{ type: 'volume', source: VOLUME, target: '/var/lib/kovo-compat' }],
  )
  const other = await standInLab(t, {
    edit: model => (model.services.emulate.build.dockerfile = 'Own'),
  })
  assert.equal((await other.boot()).kind, 'ready')
  assert.ok(!other.state.overrides.at(-1).includes(VOLUME))
})

test('a lab file may not use the name of that volume', async t => {
  const lab = await standInLab(t, { edit: model => (model.volumes = { [VOLUME]: {} }) })
  const refused = await lab.boot()
  assert.deepEqual([refused.kind, refused.stage], ['failed', 'validate'])
  assert.match(refused.hint, new RegExp(`${VOLUME}.*Rename the volume`))
})

test('a restart proves again that each stand-in refuses a forged credential, and stops a lab where one does not', async t => {
  const lab = await standInLab(t, { report: rows(RESTORED, RESTORED) })
  const ready = await lab.boot()
  const again = await lab.restore()
  assert.equal(again.kind, 'ready', JSON.stringify(again))
  assert.deepEqual(again.credentialChecks, ready.credentialChecks)
  assert.deepEqual(
    [...new Set(again.credentialChecks.map(c => [c.service, c.result].join(' ')))],
    ['github refused', 'stripe refused'],
  )
  lab.state.status = 200
  const failed = await lab.restore()
  assert.deepEqual([failed.kind, failed.stage], ['failed', 'health'])
  assert.match(failed.hint, /treats anyone as a real user.*`kovo lab boot --json`/)
  assert.equal(failed.credentialChecks.at(-1).result, 'accepted')
  assert.deepEqual(lab.state.verbs, ['up', 'down'])
})

test('after a restart each stand-in without its data is named, with why and the pages that may fail', async t => {
  const lab = await standInLab(t, { report: rows(NEW, NEW) })
  assert.equal((await lab.boot()).kind, 'ready')
  assert.deepEqual(
    lostWarnings(await lab.restore()),
    [],
    'its container never stopped, so it still has everything',
  )

  lab.state.stoppedAt = '2026-01-02T00:00:00Z'
  const told = async report => {
    lab.state.report = report
    return lostWarnings(await lab.restore())
  }
  assert.deepEqual(await told(rows(RESTORED, RESTORED)), [])
  const [stripe, ...more] = await told(rows(RESTORED, { data: 'lost', why: 'seed_changed' }))
  assert.deepEqual(more, [])
  assert.match(
    stripe,
    /Kovo's Stripe stand-in started empty \(\.kovo\/emulate\.config\.json changed/,
  )
  assert.match(stripe, /Pages that may fail: checkout, billing and subscription pages/)
  // An older Kovo booted it, or the lab file builds its own image: no report at all.
  for (const report of [null, 'not json', rows(NEW, NEW)]) {
    const all = await told(report)
    assert.deepEqual(
      all.map(m => /Kovo's (\S+) stand-in/.exec(m)?.[1]),
      ['GitHub', 'Stripe'],
      String(report),
    )
  }
})

test('a boot and a restart both name a stand-in that could not save the last changes', async t => {
  const lab = await standInLab(t, { report: rows(RESTORED, { data: 'older' }) })
  const booted = await lab.boot()
  assert.equal(booted.kind, 'ready', JSON.stringify(booted))
  lab.state.stoppedAt = '2026-01-02T00:00:00Z'
  for (const result of [booted, await lab.restore()]) {
    const [stripe, ...more] = lostWarnings(result)
    assert.deepEqual(more, [])
    assert.match(stripe, /Kovo's Stripe stand-in could not save the last changes before it stopped/)
    assert.match(stripe, /stored there last may be gone.*Pages that may fail: checkout, billing/)
    assert.doesNotMatch(stripe, /started empty/)
  }
})

// The real Emulate.

const STATE_DIR = '/var/lib/kovo-compat'
const volumeOf = async t => {
  const name = `kovo-keep-data-${randomBytes(6).toString('hex')}`
  t.after(() => docker('volume', 'rm', '-f', name))
  await docker('volume', 'create', ...strangerOwned, name)
  return name
}

test(
  "the real Emulate and the vendors' own libraries: everything stored is there after a stop and after a kill",
  needsDocker,
  async t => {
    const image = await probeImageWith(t, [
      'USER root',
      `RUN mkdir -m 0700 ${STATE_DIR} && chown node:node ${STATE_DIR}`,
      'USER node',
    ])
    const run = async end => {
      const options = [
        ...[
          '--volume',
          `${await volumeOf(t)}:${STATE_DIR}`,
          '--env',
          `KOVO_COMPAT_STATE=${STATE_DIR}`,
        ],
        ...['--add-host', 'mock-smtp:127.0.0.1'],
      ]
      const phase = (...args) => runScript(image, 'keep-data.mjs', args, options)
      const filled = await phase('fill', end)
      const read = await phase('read', JSON.stringify(filled.ids))
      return { filled, read, reseeded: end === 'stop' ? await phase('reseed') : null }
    }
    const runs = [run('stop'), run('kill')]
    // Both end before the test does, so no container still holds a volume that the clean-up removes.
    await Promise.allSettled(runs)
    const [stopped, killed] = await Promise.all(runs)
    const refused = {
      stripe: 401,
      github: 401,
      slack: 'invalid_auth',
      clerk: 401,
      aws: 403,
      resend: 401,
    }
    for (const { filled, read } of [stopped, killed]) {
      const { ids } = filled
      assert.equal(filled.rows.length, 6)
      assert.ok(
        filled.rows.every(row => row.endsWith('data=new')),
        filled.rows.join('\n'),
      )
      assert.equal(read.rows.length, 6)
      assert.ok(
        read.rows.every(row => row.endsWith('data=restored')),
        read.rows.join('\n'),
      )
      assert.deepEqual([filled.forged, read.forged], [refused, refused])
      const { newCustomer, nextTs, ...seen } = read.seen
      assert.deepEqual(seen, {
        customer: '7',
        session: 'paid',
        subscription: 'active',
        hook: true,
        object: [300_000, true],
        issue: 'Kept issue',
        messages: [[ids.ts, 'kept message']],
        user: 'New',
        mail: ids.mail,
        mails: 0,
      })
      assert.notEqual(newCustomer, ids.customer)
      assert.ok(Number(nextTs) > Number(ids.ts), 'a new message sorts after the kept one')
      for (const log of [filled.log, read.log])
        assert.doesNotMatch(log, /sk_test_|whsec_|ghp_|xoxb-|re_kovo|kovofakekeep/)
    }
    const { reseeded } = stopped
    assert.ok(
      reseeded.rows.includes('kovo-compat data service=stripe data=lost why=seed_changed'),
      reseeded.rows.join('\n'),
    )
    assert.equal(
      reseeded.rows.filter(row => row.endsWith('data=restored')).length,
      5,
      'only the changed service starts anew',
    )
    assert.ok(reseeded.customers.includes('third@example.com'), 'the new seed is in place')
    assert.ok(!reseeded.customers.includes('buyer@example.com'), 'and none of the old data')
    assert.equal(reseeded.object, 1, 'the file at S3 stays')
  },
)

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code, as the CLI's engine does. */
function engineRun(args, options = {}) {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.end(options.input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    ({ stdout, stderr }) => ({ code: 1, stdout, stderr }),
  )
}

test(
  "Kovo's own image under compose: a customer survives a stop and a new container, and `lab down` removes it",
  needsDocker,
  async t => {
    const { withStandInData } = await import('../packages/cli/src/lab-stand-in-data.mjs')
    const repo = folder(t)
    const context = join(repo, '.kovo', 'emulate')
    mkdirSync(context, { recursive: true })
    assert.deepEqual(writeEmulateBuildContext(context), { kind: 'written' })
    const key = `sk_test_${randomBytes(9).toString('hex')}`
    const seed = {
      stripe: { port: 4009, baseUrl: 'http://emulate:4009', strict_scopes: true, api_keys: [key] },
    }
    const seedFile = join(repo, '.kovo', 'emulate.config.json')
    writeFileSync(seedFile, JSON.stringify(seed), { mode: 0o644 })
    const emulate = {
      build: { context },
      command: ['start', '--host', '0.0.0.0', '--seed', '/cfg/seed.json', '--service', 'stripe'],
      volumes: [{ type: 'bind', source: seedFile, target: '/cfg/seed.json', read_only: true }],
      cap_drop: ['ALL'],
      security_opt: ['no-new-privileges'],
      networks: { inner: null },
      labels: strangerOwner,
    }
    const inner = { internal: true, labels: strangerOwner }
    const model = { services: { emulate }, networks: { inner } }
    const project = `kovo-lab-keep-${randomBytes(4).toString('hex')}`
    const file = join(repo, 'lab.json')
    writeFileSync(file, JSON.stringify(model))
    const input = Buffer.from(withStandInData('{"services":{}}', model, ['emulate']))
    const engine = {
      kovoProject: 'none',
      sandbox: idleSandbox(join(repo, 'home')),
      docker: engineRun,
      compose: (args, options) => engineRun(['compose', ...args], options),
    }
    const compose = async (...args) => {
      const res = await engine.compose(['-p', project, '-f', file, '-f', '-', ...args], { input })
      assert.equal(res.code, 0, `${args[0]}: ${res.stderr.slice(-2000)}`)
      return res.stdout
    }
    const down = () => labDown(engine, join(repo, 'home'), project, 'remove')
    t.after(async () => {
      await down()
      await engineRun(['image', 'rm', '-f', `${project}-emulate`])
    })
    /** One call from inside the sidecar, once it listens; the key goes in by standard input. */
    const stripe = async (method, path, token = key) => {
      const script =
        "let t='';process.stdin.on('data',d=>t+=d).on('end',async()=>{const[m,p]=process.argv.slice(1);" +
        "const r=await fetch('http://127.0.0.1:4009'+p,{method:m,headers:{authorization:'Bearer '+t}});" +
        'console.log(JSON.stringify([r.status,await r.json()]))})'
      for (;;) {
        const id = (await compose('ps', '-aq', 'emulate')).trim()
        const res = await engineRun(['exec', '-i', id, 'node', '-e', script, method, path], {
          input: token,
        })
        if (res.code === 0) return JSON.parse(res.stdout)
        assert.equal(
          await docker('inspect', '--format', '{{.State.Running}}', id),
          'true',
          await compose('logs', 'emulate'),
        )
        await delay(200)
      }
    }
    const volumes = () =>
      docker('volume', 'ls', '-q', '--filter', `label=com.docker.compose.project=${project}`)

    await compose('up', '-d', '--build')
    const [status, made] = await stripe('POST', '/v1/customers')
    assert.equal(status, 200, JSON.stringify(made))
    assert.equal(await volumes(), `${project}_${VOLUME}`)
    const readBack = async when => {
      const [found, customer] = await stripe('GET', `/v1/customers/${made.id}`)
      assert.deepEqual([found, customer.id], [200, made.id], when)
      assert.equal((await stripe('GET', '/v1/customers', 'sk_test_forged'))[0], 401, when)
    }
    await compose('stop')
    await compose('up', '-d')
    await readBack('the same container again')
    await compose('down')
    await compose('up', '-d')
    await readBack('a new container on the same volume')
    const gone = await down()
    assert.equal(gone.kind, 'down', JSON.stringify(gone))
    assert.equal(await volumes(), '')
  },
)
