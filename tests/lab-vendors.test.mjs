// Vendor choice for a lab (`packages/cli/src/lab-vendors.mjs`): a vendor whose used features all work through Kovo's
// fake is faked without asking; otherwise the user gets one question per vendor and answers with
// `kovo lab vendor <name> --use fake|test|off`. Temp dirs only: no Docker, network or real home dir.
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SRC = join(ROOT, 'packages', 'cli', 'src')
const vendors = await import(pathToFileURL(join(SRC, 'lab-vendors.mjs')).href)
const lab = await import(pathToFileURL(join(SRC, 'lab-boot.mjs')).href)

/** A made-up key body: never a real credential. */
const BODY = 'A1b2C3d4E5f6G7h8J9k0LmNoPq'

function repoWith(t, manifest) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-lab-vendors-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  if (manifest !== undefined)
    writeFileSync(join(repo, '.kovo', 'lab.json'), `${JSON.stringify(manifest)}\n`)
  return repo
}
const readManifest = repo => JSON.parse(readFileSync(join(repo, '.kovo', 'lab.json'), 'utf8'))
const typed = text => async () => ({ kind: 'line', text })

test('a vendor whose used features all work through the fake is faked silently and the decision is recorded', async t => {
  const repo = repoWith(t, { vendors: { stripe: { uses: ['checkout_sessions', 'customers'] } } })
  const settled = await vendors.settleLabVendors(repo)
  assert.equal(settled.kind, 'settled')
  assert.deepEqual(settled.vendors, [
    {
      vendor: 'stripe',
      use: 'fake',
      decidedBy: 'kovo',
      untested: [],
      note: 'Stripe: using Kovo fake; ask to use your test account instead',
    },
  ])
  assert.deepEqual(readManifest(repo).vendors.stripe, {
    uses: ['checkout_sessions', 'customers'],
    use: 'fake',
    decidedBy: 'kovo',
  })
  // The next boot reads the recorded decision and asks nothing.
  assert.deepEqual(await vendors.settleLabVendors(repo), settled)
})

test('a used feature the fake lacks becomes one question per vendor, with a command per option', async t => {
  const manifest = {
    vendors: {
      stripe: { uses: ['checkout_sessions', 'subscriptions'] },
      slack: { uses: ['chat', 'events_api'] },
    },
  }
  const repo = repoWith(t, manifest)
  const asked = await vendors.settleLabVendors(repo)
  assert.equal(asked.kind, 'ask')
  assert.match(asked.reason, /never pick test mode for them/)
  const [stripe, slack] = asked.questions
  assert.equal(stripe.vendor, 'stripe')
  assert.deepEqual(stripe.lacks, ['subscriptions'])
  assert.equal(stripe.recommended, 'fake')
  assert.match(stripe.question, /lacks subscriptions \(no \/v1\/subscriptions\)/)
  assert.deepEqual(
    stripe.options.map(o => o.command),
    [
      'kovo lab vendor stripe --use fake',
      'kovo lab vendor stripe --use test',
      'kovo lab vendor stripe --use off',
    ],
  )
  // Slack has no test-mode keys, so its question offers only the fake or off.
  assert.deepEqual(
    slack.options.map(o => o.use),
    ['fake', 'off'],
  )
  // Nothing is recorded until the user answers.
  assert.deepEqual(readManifest(repo), manifest)
})

test('the user decision is reused on the next boot and the ready report names the untested features', async t => {
  const repo = repoWith(t, { vendors: { stripe: { uses: ['subscriptions', 'customers'] } } })
  const chosen = await vendors.chooseVendor(repo, 'stripe', 'fake', () =>
    assert.fail('no key prompt for fake'),
  )
  assert.equal(chosen.kind, 'recorded')
  const settled = await vendors.settleLabVendors(repo)
  assert.equal(settled.kind, 'settled')
  assert.equal(settled.vendors[0].note, 'Stripe faked; subscriptions not tested')
  assert.deepEqual(settled.vendors[0].untested, ['subscriptions'])
  assert.equal(readManifest(repo).vendors.stripe.decidedBy, 'user')
})

test('--use test refuses a live key and records nothing; a test key is saved to .kovo/.env and its host allowed', async t => {
  const repo = repoWith(t, { vendors: { stripe: { uses: ['subscriptions'] } } })
  const before = readManifest(repo)
  const live = await vendors.chooseVendor(repo, 'stripe', 'test', typed(`sk_live_${BODY}`))
  assert.equal(live.kind, 'needs_human')
  assert.match(live.reason, /live Stripe/)
  assert.ok(!live.reason.includes(BODY), 'the key never appears in the message')
  assert.deepEqual(readManifest(repo), before)
  assert.equal(existsSync(join(repo, '.kovo', '.env')), false)

  const garbage = await vendors.chooseVendor(repo, 'stripe', 'test', typed('not-a-key'))
  assert.match(garbage.reason, /not a Stripe test key/)

  const noTty = await vendors.chooseVendor(repo, 'stripe', 'test', async () => ({ kind: 'no_tty' }))
  assert.equal(noTty.kind, 'needs_human')
  assert.match(noTty.reason, /own terminal/)

  writeFileSync(join(repo, '.kovo', '.env'), 'OTHER=1\nSTRIPE_SECRET_KEY=old\n')
  const ok = await vendors.chooseVendor(repo, 'stripe', 'test', typed(`sk_test_${BODY}`))
  assert.equal(ok.kind, 'recorded')
  assert.ok(!ok.message.includes(BODY))
  const env = join(repo, '.kovo', '.env')
  assert.equal(readFileSync(env, 'utf8'), `OTHER=1\nSTRIPE_SECRET_KEY=sk_test_${BODY}\n`)
  if (process.platform !== 'win32') assert.equal(statSync(env).mode & 0o777, 0o600)
  assert.match(readFileSync(join(repo, '.kovo', '.gitignore'), 'utf8'), /^\.env$/m)
  const manifest = readManifest(repo)
  assert.deepEqual(manifest.vendors.stripe, {
    uses: ['subscriptions'],
    use: 'test',
    decidedBy: 'user',
  })
  assert.deepEqual(manifest.externalServices, [
    { name: 'Stripe', host: 'api.stripe.com', mode: 'test' },
  ])

  // Switching back to the fake closes the host again.
  await vendors.chooseVendor(repo, 'stripe', 'fake', () => assert.fail('no key prompt for fake'))
  assert.deepEqual(readManifest(repo).externalServices, [])
  // A vendor without test-mode keys has no test option.
  const gh = repoWith(t, { vendors: { github: { uses: ['repos'] } } })
  assert.equal((await vendors.chooseVendor(gh, 'github', 'test', typed('x'))).kind, 'refused')
})

test('lab.json vendors that Kovo cannot fake, or unknown feature ids, are refused with the known ids', async t => {
  const unknownVendor = await vendors.settleLabVendors(
    repoWith(t, { vendors: { maps: { uses: ['geocode'] } } }),
  )
  assert.equal(unknownVendor.kind, 'invalid')
  assert.match(unknownVendor.reason, /no fake for "maps" \(it fakes clerk, github, slack, stripe\)/)
  const typo = await vendors.settleLabVendors(
    repoWith(t, { vendors: { stripe: { uses: ['subscription'] } } }),
  )
  assert.equal(typo.kind, 'invalid')
  assert.match(typo.reason, /"subscription"; Stripe feature ids are customers, .*subscriptions/)
  const half = await vendors.settleLabVendors(
    repoWith(t, { vendors: { stripe: { uses: ['customers'], use: 'fake' } } }),
  )
  assert.match(half.reason, /needs both `use`/)
  assert.deepEqual(await vendors.settleLabVendors(repoWith(t)), { kind: 'settled', vendors: [] })
})

test('every layer service file exports feature coverage with a gap for each missing feature', async () => {
  const catalog = await vendors.vendorCatalog()
  assert.deepEqual([...catalog.keys()], ['clerk', 'github', 'slack', 'stripe'])
  for (const [name, spec] of catalog) {
    const ids = spec.features.map(f => f.id)
    assert.equal(new Set(ids).size, ids.length, `${name} feature ids are unique`)
    assert.ok(ids.includes('other'), `${name} lists other`)
    for (const f of spec.features)
      assert.ok(f.fake === 'works' || (f.fake === 'lacks' && f.gap.length > 0))
  }
})

test('kovo lab boot stops for the vendor question before touching the engine', async t => {
  const repo = repoWith(t, { vendors: { stripe: { uses: ['subscriptions'] } } })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services: {}\n')
  const engine = {
    kovoProject: 'kovo',
    docker: async () => assert.fail('no docker call before the vendor choice'),
    compose: async () => assert.fail('no compose call before the vendor choice'),
  }
  const ctx = {
    cwd: repo,
    now: () => 0,
    sleep: async () => {},
    runner: async () => ({ code: 128, stdout: '', stderr: 'fatal: not a git repository' }),
  }
  const result = await lab.labBoot(ctx, {
    repo,
    labRoot: repo,
    composeFile: join('.kovo', 'lab.compose.yml'),
    service: null,
    port: null,
    engine,
    rpc: async () => assert.fail('no rpc'),
    home: join(repo, 'home'),
    enableLocalLab: async () => assert.fail('no consent'),
    onProgress: () => {},
    knownProjectId: null,
  })
  assert.equal(result.kind, 'vendor_choice')
  assert.equal(result.questions[0].vendor, 'stripe')
})

test('kovo lab vendor and kovo lab boot --json speak kovo.agent/v1', async t => {
  const h = harness(t)
  mkdirSync(join(h.repo, '.kovo'), { recursive: true })
  writeFileSync(
    join(h.repo, '.kovo', 'lab.json'),
    JSON.stringify({ vendors: { stripe: { uses: ['subscriptions'] } } }),
  )
  const args = ['lab', 'vendor', 'stripe', '--use', 'test', '--json', '--repo', h.repo]

  const live = await h.cli(args, { setup: { promptVendorKey: typed(`sk_live_${BODY}`) } })
  assert.equal(live.envelope?.status, 'needs_human')
  assert.equal(live.code, 3)
  assert.ok(!live.stdout.includes(BODY))

  const usage = await h.cli([
    'lab',
    'vendor',
    'stripe',
    '--use',
    'maybe',
    '--json',
    '--repo',
    h.repo,
  ])
  assert.equal(usage.envelope?.status, 'usage')

  const off = await h.cli(['lab', 'vendor', 'stripe', '--use', 'off', '--json', '--repo', h.repo])
  assert.equal(off.envelope?.status, 'ok')
  assert.equal(readManifest(h.repo).vendors.stripe.use, 'off')

  const questions = [
    {
      vendor: 'stripe',
      question: 'Use the fake, your Stripe test account, or turn Stripe off?',
      lacks: ['subscriptions'],
      recommended: 'fake',
      options: [{ use: 'fake', text: 'fake', command: 'kovo lab vendor stripe --use fake' }],
    },
  ]
  const asks = {
    kind: 'vendor_choice',
    reason: 'Kovo needs the user choice for stripe.',
    questions,
  }
  const human = await h.cli(['lab', 'boot', '--json', '--repo', h.repo], {
    setup: { labBoot: async () => asks },
  })
  assert.equal(human.envelope?.status, 'needs_human')
  assert.deepEqual(human.data.vendorQuestions, questions)
  assert.match(
    human.envelope.remediation[0].command,
    /^kovo lab vendor .*stripe --use fake .*--json$/,
  )

  const report = {
    vendor: 'stripe',
    use: 'fake',
    decidedBy: 'user',
    untested: ['subscriptions'],
    note: 'Stripe faked; subscriptions not tested',
  }
  const ready = {
    kind: 'ready',
    origin: 'http://web:3000',
    projectId: 'project-1',
    services: [{ name: 'web', healthy: true }],
    externalServices: [],
    warnings: [],
    blockedHosts: [],
    vendors: [report],
  }
  const booted = await h.cli(['lab', 'boot', '--json', '--repo', h.repo], {
    setup: { labBoot: async () => ready },
  })
  assert.equal(booted.envelope?.status, 'ok')
  assert.match(booted.data.message, /Stripe faked; subscriptions not tested\.$/)
  assert.deepEqual(booted.data.vendors, [report])
})

test('install guide: the agent fills vendors uses, relays vendor questions and never picks test mode', () => {
  const guide = readFileSync(join(ROOT, 'docs', 'llms-install.md'), 'utf8')
  for (const pin of [
    '"vendors"',
    'data.vendorQuestions',
    'kovo lab vendor <name> --use fake|test|off',
    'Never pick test mode',
  ])
    assert.ok(guide.includes(pin), pin)
})
