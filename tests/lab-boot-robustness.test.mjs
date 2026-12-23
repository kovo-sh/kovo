/**
 * Lab boot robustness (hermetic: temp dirs, fake process ports, no Docker or network):
 *   - `kovo lab down` during a boot stops the boot's background job first, says so, and the boot's next poll reports
 *     it was stopped by `kovo lab down` (never a misleading engine failure)
 *   - Emulate installs from a shipped lockfile (exact version + SHA-512 integrity for every package) via `npm ci`
 *     that logs each registry fetch, and a running build step republishes its elapsed time
 *   - an edited Emulate seed changes the sidecar's seed-hash label, so the next `up` recreates it on the new seed
 *   - a seeded Stripe price naming its product by `product` id is attached to that product, or fails the seed clearly
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const ROOT = resolve(import.meta.dirname, '..')
const CLI = join(ROOT, 'packages', 'cli')
const load = rel => import(pathToFileURL(join(CLI, rel)).href)
const jobs = await load('src/background-job.mjs')
const setupJobs = await load('src/setup-jobs.mjs')
const lock = await load('src/lab-lock.mjs')
const progress = await load('src/lab-build-progress.mjs')
const emulate = await load('src/lab-emulate.mjs')
const layer = await load('src/lab-emulate-layer.mjs')
const stripe = await load('assets/emulate-compat/services/stripe.mjs')

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-robust-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A running lab-boot job record for `repo` owned by this (live) process, as the detached job publishes it. */
function runningBoot(home, repo, label = 'building web') {
  const record = {
    schema: jobs.JOB_SCHEMA,
    kind: 'running',
    pid: process.pid,
    task: { kind: 'lab_boot', repo },
    startedAt: Date.now(),
    progress: { label, step: 3, total: 8 },
  }
  jobs.publishJob(home, setupJobs.labJobName(repo), record)
}

/** A fake process port: the job dies on the signal unless `stubborn`; the clock advances on every sleep. */
function fakePort({ stubborn = false } = {}) {
  let now = 1_000_000
  let dead = false
  const signalled = []
  return {
    signalled,
    port: {
      now: () => now,
      sleep: async ms => {
        now += ms
      },
      kill: pid => {
        signalled.push(pid)
        if (!stubborn) dead = true
      },
      isAlive: () => !dead,
    },
  }
}

test('stopLabJob: a running boot is signalled, and its record says it was stopped by kovo lab down', async t => {
  const home = tempDir(t)
  const repo = join(home, 'shop')
  runningBoot(home, repo)
  const { port, signalled } = fakePort()
  const stop = await lock.stopLabJob(home, repo, port)
  assert.deepEqual(stop, { kind: 'stopped', task: 'lab_boot', was: 'building web' })
  assert.ok(signalled.length >= 1 && Math.abs(signalled[0]) === process.pid)
  const poll = jobs.peekJob(home, setupJobs.labJobName(repo), Date.now())
  assert.equal(poll?.kind, 'finished')
  assert.equal(poll.result.kind, 'error')
  assert.match(poll.result.reason, /stopped by `kovo lab down` while it was building web/)
  assert.match(poll.result.reason, /kovo lab boot --json/)
})

test('stopLabJob: no job is idle, and a job that outlives the wait fails without a finished record', async t => {
  const home = tempDir(t)
  const repo = join(home, 'shop')
  assert.deepEqual(await lock.stopLabJob(home, repo, fakePort().port), { kind: 'idle' })
  runningBoot(home, repo)
  const stop = await lock.stopLabJob(home, repo, fakePort({ stubborn: true }).port)
  assert.equal(stop.kind, 'failed')
  assert.match(stop.reason, /still running/)
  assert.equal(jobs.readJob(home, setupJobs.labJobName(repo))?.kind, 'running')
})

test('kovo lab down during a boot stops it first, says so, and the boot reports it was stopped', async t => {
  const h = harness(t)
  mkdirSync(join(h.repo, '.git'), { recursive: true })
  mkdirSync(join(h.repo, '.kovo'), { recursive: true })
  runningBoot(h.home, h.repo, 'building emulate')
  const order = []
  const { port } = fakePort()
  const out = await h.cli(['lab', 'down', '--json'], {
    setup: {
      stopLabJob: async (home, repo) => {
        order.push('stop')
        return lock.stopLabJob(home, repo, port)
      },
      labDown: async (_engine, _home, project) => {
        order.push('down')
        return { kind: 'down', project, removed: ['kovo-builder'] }
      },
    },
  })
  assert.deepEqual(order, ['stop', 'down'])
  assert.equal(out.envelope?.status, 'ok')
  assert.match(
    out.data.message,
    /^Stopped the lab boot that was under way \(it was building emulate\)\. Removed the lab/,
  )
  assert.doesNotMatch(out.data.message, /No lab was running/)
  const poll = jobs.peekJob(h.home, setupJobs.labJobName(h.repo), Date.now())
  assert.match(poll.result.reason, /stopped by `kovo lab down`/)
})

test('the Emulate build context pins emulate@0.15.0 by lockfile integrity and installs it with npm ci', t => {
  const dir = tempDir(t)
  assert.deepEqual(layer.writeEmulateBuildContext(dir), { kind: 'written' })
  const pkg = JSON.parse(readFileSync(join(dir, 'emulate-install', 'package.json'), 'utf8'))
  assert.deepEqual(pkg.dependencies, { emulate: '0.15.0' })
  const lockfile = JSON.parse(
    readFileSync(join(dir, 'emulate-install', 'package-lock.json'), 'utf8'),
  )
  const packages = Object.entries(lockfile.packages).filter(([path]) => path !== '')
  assert.ok(packages.length > 0)
  for (const [path, entry] of packages) {
    assert.match(entry.integrity, /^sha512-[A-Za-z0-9+/]+=*$/, `${path} has an integrity hash`)
    assert.match(
      entry.resolved,
      /^https:\/\/registry\.npmjs\.org\//,
      `${path} resolves from the npm registry`,
    )
  }
  assert.equal(lockfile.packages['node_modules/emulate'].version, '0.15.0')
  const dockerfile = readFileSync(join(dir, 'Dockerfile'), 'utf8')
  assert.match(dockerfile, /npm ci --omit=dev --ignore-scripts .*--loglevel=http/)
  assert.doesNotMatch(dockerfile, /npm install/)
})

test('a running build step republishes its elapsed time, and an Emulate build says what it waits on', async () => {
  const reports = []
  let now = 0
  let tick = null
  let stopped = false
  const every = (_ms, fn) => {
    tick = fn
    return () => {
      stopped = true
    }
  }
  const base = { label: 'building emulate', step: 3, total: 8 }
  const subject = { image: null, dockerfile: null, services: ['emulate'] }
  const result = await progress.withBuildHeartbeat(
    {
      report: p => reports.push(p),
      base,
      emulate: true,
      now: () => now,
      subject,
      mask: line => line,
      every,
    },
    async () => {
      now = 4 * 60_000
      tick()
      return { code: 0 }
    },
  )
  assert.deepEqual(result, { code: 0 })
  assert.equal(stopped, true)
  assert.equal(reports.length, 1)
  assert.equal(reports[0].step, 3)
  assert.match(
    reports[0].label,
    /^building emulate \(4 min so far; it installs emulate@0\.15\.0 from the npm registry/,
  )
  assert.equal(
    progress.buildProgress({ label: 'building web', step: 2, total: 5 }, 10_000, false, subject, {
      step: null,
      output: null,
    }).label,
    'building web (under a minute so far)',
  )
})

test('an edited Emulate seed changes the sidecar seed label; an unchanged seed keeps it', t => {
  const repo = tempDir(t)
  mkdirSync(join(repo, '.kovo'))
  const seedFile = join(repo, '.kovo', 'emulate.config.json')
  const aliases = JSON.stringify({
    services: { web: { networks: { default: { aliases: ['web'] } } } },
  })
  const label = () =>
    JSON.parse(emulate.withSeedHash(aliases, repo, ['emulate'])).services.emulate.labels[
      emulate.SEED_HASH_LABEL
    ]
  writeFileSync(seedFile, JSON.stringify({ stripe: { port: 4009, prices: [] } }))
  const first = label()
  assert.match(first, /^sha256:[0-9a-f]{64}$/)
  assert.equal(label(), first)
  writeFileSync(seedFile, JSON.stringify({ stripe: { port: 4009, prices: [{ id: 'price_new' }] } }))
  assert.notEqual(label(), first)
  const merged = JSON.parse(emulate.withSeedHash(aliases, repo, ['emulate']))
  assert.deepEqual(merged.services.web, { networks: { default: { aliases: ['web'] } } })
  assert.equal(emulate.withSeedHash(aliases, repo, []), aliases)
})

test("a Stripe price seeded with `product` gets that product's product_name; an unknown product fails the seed", () => {
  const seed = {
    products: [{ id: 'prod_lab', name: 'Lab Widget' }],
    prices: [
      { id: 'price_lab', product: 'prod_lab', currency: 'usd', unit_amount: 1500 },
      { product_name: 'Lab Widget', currency: 'usd', unit_amount: 100 },
    ],
  }
  const own = stripe.emulateSeed(seed)
  assert.deepEqual(own.prices[0], {
    id: 'price_lab',
    product_name: 'Lab Widget',
    currency: 'usd',
    unit_amount: 1500,
  })
  assert.deepEqual(own.prices[1], {
    id: 'price_seed1',
    product_name: 'Lab Widget',
    currency: 'usd',
    unit_amount: 100,
  })
  assert.throws(
    () =>
      stripe.emulateSeed({
        ...seed,
        prices: [{ id: 'price_x', product: 'prod_missing', currency: 'usd', unit_amount: 1 }],
      }),
    /stripe\.prices\[0\] \(price_x\) names product "prod_missing", which is not the id of a seeded product .*prod_lab/,
  )
})
