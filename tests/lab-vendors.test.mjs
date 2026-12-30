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
const config = await import(pathToFileURL(join(SRC, 'lab-repo-config.mjs')).href)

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
      routes: [
        'api.stripe.com -> Kovo fake Stripe',
        'checkout.stripe.com -> Kovo fake Stripe',
        'billing.stripe.com -> Kovo fake Stripe',
      ],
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
      stripe: { uses: ['checkout_sessions', 'other'] },
      slack: { uses: ['chat', 'events_api'] },
    },
  }
  const repo = repoWith(t, manifest)
  const asked = await vendors.settleLabVendors(repo)
  assert.equal(asked.kind, 'ask')
  assert.match(asked.reason, /never pick test mode for them/)
  const [stripe, slack] = asked.questions
  assert.equal(stripe.vendor, 'stripe')
  assert.deepEqual(stripe.lacks, ['other'])
  assert.equal(stripe.recommended, 'fake')
  assert.match(
    stripe.question,
    /does not cover calls Kovo has no feature id for, which the fake may not answer correctly/,
  )
  assert.deepEqual(
    stripe.options.map(o => o.command),
    [
      'kovo lab vendor stripe --use fake --json',
      'kovo lab vendor stripe --use test --json',
      'kovo lab vendor stripe --use off --json',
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
  const repo = repoWith(t, { vendors: { stripe: { uses: ['other', 'customers'] } } })
  const chosen = await vendors.chooseVendor(repo, 'stripe', 'fake', () =>
    assert.fail('no key prompt for fake'),
  )
  assert.equal(chosen.kind, 'recorded')
  const settled = await vendors.settleLabVendors(repo)
  assert.equal(settled.kind, 'settled')
  assert.equal(
    settled.vendors[0].note,
    'Stripe faked; calls Kovo has no feature id for may get wrong answers',
  )
  assert.deepEqual(settled.vendors[0].untested, ['other'])
  assert.equal(readManifest(repo).vendors.stripe.decidedBy, 'user')
})

test('--use test refuses a live key and records nothing; a test key is saved to .kovo/.env and its host allowed', async t => {
  const repo = repoWith(t, { vendors: { stripe: { uses: ['other'] } } })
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
    uses: ['other'],
    use: 'test',
    decidedBy: 'user',
  })
  assert.deepEqual(manifest.externalServices, [
    { name: 'Stripe', host: 'api.stripe.com', mode: 'test' },
    { name: 'Stripe', host: 'checkout.stripe.com', mode: 'test' },
    { name: 'Stripe', host: 'billing.stripe.com', mode: 'test' },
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
  assert.match(
    unknownVendor.reason,
    /no fake for "maps" \(it fakes aws, clerk, github, resend, slack, stripe\)/,
  )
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
  assert.deepEqual([...catalog.keys()], ['aws', 'clerk', 'github', 'resend', 'slack', 'stripe'])
  for (const [name, spec] of catalog) {
    const ids = spec.features.map(f => f.id)
    assert.equal(new Set(ids).size, ids.length, `${name} feature ids are unique`)
    assert.ok(ids.includes('other'), `${name} lists other`)
    for (const f of spec.features)
      assert.ok(f.fake === 'works' || (f.fake === 'lacks' && f.gap.length > 0))
  }
})

test('kovo lab boot stops for the vendor question before touching the engine', async t => {
  const repo = repoWith(t, { vendors: { stripe: { uses: ['other'] } } })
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
    labSource: async () => ({ kind: 'host', path: repo }),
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
    JSON.stringify({ vendors: { stripe: { uses: ['other'] } } }),
  )
  const args = ['lab', 'vendor', 'stripe', '--use', 'test', '--json', '--repo', h.repo]

  const live = await h.cli(args, { setup: { promptVendorKey: typed(`sk_live_${BODY}`) } })
  assert.equal(live.envelope?.status, 'needs_human')
  assert.equal(live.code, 0)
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
      lacks: ['other'],
      recommended: 'fake',
      options: [{ use: 'fake', text: 'fake', command: 'kovo lab vendor stripe --use fake --json' }],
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
  // The lab is not the setup-selected app: option commands keep `--repo`, like the remediation commands.
  const [option] = human.data.vendorQuestions[0].options
  assert.equal(option.command, `kovo lab vendor --repo ${h.repo} stripe --use fake --json`)
  assert.deepEqual(human.data.vendorQuestions, [
    { ...questions[0], options: [{ ...questions[0].options[0], command: option.command }] },
  ])
  // Each option's command is said once, in data.vendorQuestions; the remediation is the boot after the choice.
  assert.deepEqual(
    human.envelope.remediation.map(fix => fix.command),
    [`kovo lab boot --repo ${h.repo} --json`],
  )

  const report = {
    vendor: 'stripe',
    use: 'fake',
    decidedBy: 'user',
    untested: ['other'],
    note: 'Stripe faked; calls Kovo has no feature id for may get wrong answers',
    routes: ['api.stripe.com -> Kovo fake Stripe'],
  }
  const ready = {
    kind: 'ready',
    origin: 'http://web:3000',
    projectId: 'project-1',
    services: [{ name: 'web', healthy: true }],
    externalServices: [],
    warnings: [],
    blockedHosts: [],
    buildHosts: { kind: 'not_built' },
    baseImageRegistries: [],
    vendors: [report],
  }
  const booted = await h.cli(['lab', 'boot', '--json', '--repo', h.repo], {
    setup: { labBoot: async () => ready },
  })
  assert.equal(booted.envelope?.status, 'ok')
  assert.match(
    booted.data.message,
    /Stripe faked; calls Kovo has no feature id for may get wrong answers\. Routed inside the lab: api\.stripe\.com -> Kovo fake Stripe\. Lab folder: /,
  )
  assert.deepEqual(booted.data.vendors, [report])
})

const setUses = (repo, name, uses) => {
  const manifest = readManifest(repo)
  manifest.vendors[name].uses = uses
  writeFileSync(join(repo, '.kovo', 'lab.json'), `${JSON.stringify(manifest)}\n`)
}

test('a fake Kovo picked is re-evaluated when the agent later adds a feature the fake lacks', async t => {
  const repo = repoWith(t, { vendors: { stripe: { uses: ['checkout_sessions'] } } })
  assert.equal((await vendors.settleLabVendors(repo)).kind, 'settled')
  assert.equal(readManifest(repo).vendors.stripe.decidedBy, 'kovo')

  setUses(repo, 'stripe', ['checkout_sessions', 'other'])
  const asked = await vendors.settleLabVendors(repo)
  assert.equal(asked.kind, 'ask')
  assert.deepEqual(asked.questions[0].lacks, ['other'])
  assert.match(
    asked.questions[0].question,
    /^Kovo had picked "fake" for Stripe before the app's uses changed/,
  )

  // Back to features the fake covers: Kovo's fake holds again without asking.
  setUses(repo, 'stripe', ['customers'])
  const settled = await vendors.settleLabVendors(repo)
  assert.equal(settled.kind, 'settled')
  assert.deepEqual(
    settled.vendors.map(v => [v.use, v.decidedBy]),
    [['fake', 'kovo']],
  )
})

test('a user-picked fake is kept for the gaps the user accepted and asked again for a new gap, never overridden', async t => {
  const repo = repoWith(t, { vendors: { clerk: { uses: ['session_tokens'] } } })
  await vendors.chooseVendor(repo, 'clerk', 'fake', () => assert.fail('no key prompt for fake'))
  assert.deepEqual(readManifest(repo).vendors.clerk, {
    uses: ['session_tokens'],
    use: 'fake',
    decidedBy: 'user',
    accepted: ['session_tokens'],
  })
  // A feature the fake covers changes nothing the user accepted.
  setUses(repo, 'clerk', ['session_tokens', 'users'])
  assert.equal((await vendors.settleLabVendors(repo)).kind, 'settled')

  const catalog = await vendors.vendorCatalog()
  const otherGap = catalog
    .get('clerk')
    .features.find(f => f.fake === 'lacks' && f.id !== 'session_tokens').id
  setUses(repo, 'clerk', ['session_tokens', otherGap])
  const before = readManifest(repo)
  const asked = await vendors.settleLabVendors(repo)
  assert.equal(asked.kind, 'ask')
  assert.match(
    asked.questions[0].question,
    new RegExp(`^The user picked Kovo's Clerk fake, but the app now also uses ${otherGap}\\.`),
  )
  assert.deepEqual(readManifest(repo), before, 'the user decision is left as the user made it')

  // A user decision for test mode or off covers any uses.
  await vendors.chooseVendor(repo, 'clerk', 'off', () => assert.fail('no key prompt for off'))
  assert.equal(readManifest(repo).vendors.clerk.accepted, undefined)
  assert.equal((await vendors.settleLabVendors(repo)).kind, 'settled')
})

/** A lab boot on a fake engine whose normalized compose model is `services` (no Docker). */
async function bootWith(t, repo, services) {
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services: {}\n')
  const project = lab.labProjectName(repo)
  const model = { name: project, services, networks: { default: { name: `${project}_default` } } }
  const engine = {
    kovoProject: 'kovo',
    docker: async args => assert.fail(`no docker call before the vendor check: ${args.join(' ')}`),
    compose: async args => {
      let rest = args.includes('-f') ? args.slice(args.lastIndexOf('-f') + 2) : args
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (rest[0] === 'config') return { code: 0, stdout: JSON.stringify(model), stderr: '' }
      if (rest[0] === 'version') return { code: 0, stdout: '5.8.1\n', stderr: '' }
      return assert.fail(`no compose ${rest.join(' ')} before the vendor check`)
    },
  }
  const ctx = {
    cwd: repo,
    now: () => 0,
    sleep: async () => {},
    runner: async () => ({ code: 128, stdout: '', stderr: 'fatal: not a git repository' }),
  }
  return lab.labBoot(ctx, {
    repo,
    labSource: async () => ({ kind: 'host', path: repo }),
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
}

test('a faked vendor the lab runs no Emulate service for asks with the lab-file fix instead of reporting the fake', async t => {
  const repo = repoWith(t, { vendors: { stripe: { uses: ['checkout_sessions'] } } })
  const web = { build: { context: repo }, expose: ['3000'], networks: { default: null } }
  const result = await bootWith(t, repo, { web })
  assert.equal(result.kind, 'vendor_choice')
  const [q] = result.questions
  assert.equal(q.vendor, 'stripe')
  assert.match(
    q.question,
    /^The lab runs no Emulate stripe service, so Kovo's Stripe fake is not there/,
  )
  assert.match(
    q.options[0].text,
    /add stripe to the `--service` list of the lab's `emulate` service/,
  )
  assert.deepEqual(
    q.options.map(o => o.command),
    [
      'kovo lab vendor stripe --use fake --json',
      'kovo lab vendor stripe --use test --json',
      'kovo lab vendor stripe --use off --json',
    ],
  )

  const settled = await vendors.settleLabVendors(repo)
  assert.deepEqual(await vendors.checkVendorFakes(repo, settled.vendors, ['github', 'stripe']), {
    kind: 'emulated',
  })
  // A vendor not faked needs no Emulate service.
  await vendors.chooseVendor(repo, 'stripe', 'off', () => assert.fail('no key prompt for off'))
  const off = await vendors.settleLabVendors(repo)
  assert.deepEqual(await vendors.checkVendorFakes(repo, off.vendors, []), { kind: 'emulated' })
})

test('a vendor host both faked and listed in externalServices is refused; a test-mode listing is not', async t => {
  const listing = { name: 'Stripe', host: 'API.stripe.com', mode: 'test' }
  for (const stripe of [
    { uses: ['checkout_sessions'] },
    { uses: ['checkout_sessions'], use: 'fake', decidedBy: 'kovo' },
    { uses: ['other'], use: 'fake', decidedBy: 'user', accepted: ['other'] },
  ]) {
    const manifest = { vendors: { stripe }, externalServices: [listing] }
    const repo = repoWith(t, manifest)
    const settled = await vendors.settleLabVendors(repo)
    assert.equal(settled.kind, 'invalid', JSON.stringify(stripe))
    assert.match(
      settled.reason,
      /^\.kovo\/lab\.json lists api\.stripe\.com under externalServices, but the lab fakes Stripe/,
    )
    assert.match(settled.reason, /kovo lab vendor stripe --use test/)
    assert.deepEqual(readManifest(repo), manifest, 'nothing is recorded')
  }
  const test = repoWith(t, {
    vendors: {
      stripe: { uses: ['checkout_sessions'], use: 'test', decidedBy: 'user', accepted: [] },
    },
    externalServices: [listing],
  })
  assert.equal((await vendors.settleLabVendors(test)).kind, 'settled')
})

test('fakedVendorHosts lists every host of each faked vendor, and none of a test or off vendor', async () => {
  const report = (vendor, use) => ({
    vendor,
    use,
    decidedBy: 'user',
    untested: [],
    note: '',
    routes: [],
  })
  const catalog = await vendors.vendorCatalog()
  assert.deepEqual(
    await vendors.fakedVendorHosts(ROOT, [
      report('stripe', 'fake'),
      report('github', 'test'),
      report('slack', 'off'),
    ]),
    catalog.get('stripe').hosts.map(host => ({ host, vendor: 'stripe', label: 'Stripe' })),
  )
})

test('github.com is faked while the lab runs, and an image build still downloads from it', async t => {
  const reports = [{ vendor: 'github', use: 'fake' }]
  const sidecars = [{ service: 'github', composeService: 'emulate' }]
  const hosts = rows => rows.map(r => r.host).sort()
  assert.deepEqual(hosts(await vendors.fakeVendorRoutes(ROOT, reports, sidecars)), [
    'api.github.com',
    'github.com',
  ])
  assert.deepEqual(
    hosts(await vendors.fakedVendorHosts(ROOT, reports)),
    ['api.github.com'],
    'what a build is blocked from',
  )

  // Listed for the running lab it contradicts the fake; the way out for a build is `buildHosts`.
  const listed = repoWith(t, {
    vendors: { github: { uses: ['oauth'] } },
    externalServices: [{ name: 'GitHub', host: 'github.com', mode: 'test' }],
  })
  const refused = await vendors.settleLabVendors(listed)
  assert.equal(refused.kind, 'invalid')
  assert.match(refused.reason, /downloads from github\.com, list it in buildHosts instead/)
})

test('committed_vendor_key stops firing once the variable is overridden in .kovo/.env or a lab service', async t => {
  const repo = repoWith(t)
  const live = `sk_${'live'}_${BODY}`
  writeFileSync(join(repo, '.env'), `STRIPE_SECRET_KEY=${live}\nSTRIPE_OTHER=${live}\n`)
  const git = async () => assert.fail('a plain folder needs no git')
  const scan = async () =>
    (await config.committedVendorKeyWarnings(repo, git)).warnings.map(w => w.variable)
  assert.deepEqual(await scan(), ['STRIPE_SECRET_KEY', 'STRIPE_OTHER'])

  writeFileSync(join(repo, '.kovo', '.env'), 'STRIPE_SECRET_KEY=\n')
  assert.deepEqual(await scan(), ['STRIPE_OTHER'])

  const warnings = (await config.committedVendorKeyWarnings(repo, git)).warnings
  assert.deepEqual(
    config.withoutOverriddenVendorKeys(warnings, { services: { web: {} } }),
    warnings,
  )
  const environment = { services: { web: { environment: { STRIPE_OTHER: 'sk_test_fake' } } } }
  assert.deepEqual(config.withoutOverriddenVendorKeys(warnings, environment), [])
  const buildArgs = { services: { web: { build: { context: repo, args: { STRIPE_OTHER: 'x' } } } } }
  assert.deepEqual(config.withoutOverriddenVendorKeys(warnings, buildArgs), [])
})

test('install guide: the agent fills vendors uses, relays vendor questions and never picks test mode', () => {
  const core = readFileSync(join(ROOT, 'docs', 'llms-install', 'guide.md'), 'utf8').replace(
    /\s+/g,
    ' ',
  )
  for (const pin of ['data.vendorQuestions', 'Never pick test mode for the user'])
    assert.ok(core.includes(pin), pin)
  const page = readFileSync(join(ROOT, 'docs', 'llms-install', 'external-services.md'), 'utf8')
  const guide = page.replace(/[ \t]*\n(?!\n|#)[ \t]*/g, ' ')
  for (const pin of [
    '"vendors"',
    'data.vendorQuestions',
    'kovo lab vendor <name> --use fake|test|off',
    'Never pick test mode',
    'Build-time vendor calls',
    'Pass such a build option through a build arg',
  ])
    assert.ok(guide.includes(pin), pin)
  // The build-time vendor advice stays framework-blind: no framework-specific build commands.
  assert.doesNotMatch(
    guide.slice(guide.indexOf('## Build-time vendor calls')).split('\n## ')[0],
    /next build/,
  )
})

test('a vendor question recommends test mode when the app signs in through a feature the fake lacks, from the catalog data alone', async t => {
  const catalog = await vendors.vendorCatalog()
  const signInGap = catalog.get('clerk').features.find(f => f.fake === 'lacks' && f.signIn).id
  const apiGap = catalog.get('clerk').features.find(f => f.fake === 'lacks' && !f.signIn).id

  const signIn = await vendors.settleLabVendors(
    repoWith(t, { vendors: { clerk: { uses: ['users', signInGap] } } }),
  )
  assert.equal(signIn.kind, 'ask')
  assert.equal(signIn.questions[0].recommended, 'test')
  assert.match(
    signIn.questions[0].question,
    /Recommended: Clerk test mode \(no Clerk account or user setup needed now/,
  )
  assert.ok(
    signIn.questions[0].options.some(
      o => o.use === 'test' && o.command === 'kovo lab vendor clerk --use test --json',
    ),
  )

  // A gap outside the sign-in keeps the fake recommended.
  const api = await vendors.settleLabVendors(
    repoWith(t, { vendors: { clerk: { uses: ['users', apiGap] } } }),
  )
  assert.equal(api.kind, 'ask')
  assert.equal(api.questions[0].recommended, 'fake')
  assert.match(
    api.questions[0].question,
    /Recommended: the fake, which makes no real Clerk calls\.$/,
  )
})

test('Clerk test mode: the question offers the app own keys or an app Kovo creates, and the report names what test mode cannot reach', async t => {
  const repo = repoWith(t, { vendors: { clerk: { uses: ['users', 'frontend_api', 'webhooks'] } } })
  const asked = await vendors.settleLabVendors(repo)
  assert.equal(asked.kind, 'ask')
  const { question } = asked.questions[0]
  assert.doesNotMatch(question, /your Clerk test account/)
  assert.match(
    question,
    /Clerk test mode \(the app's own Clerk development keys, else a development app Kovo creates\),/,
  )

  await vendors.chooseVendor(repo, 'clerk', 'test', async () => ({ kind: 'no_tty' }))
  const settled = await vendors.settleLabVendors(repo)
  assert.equal(settled.kind, 'settled')
  const [clerk] = settled.vendors
  assert.deepEqual(clerk.untested, ['webhooks'])
  assert.equal(
    clerk.note,
    'Clerk: using Clerk test mode (a development app, no Clerk account needed); webhooks not tested (Clerk cannot ' +
      'deliver webhooks into the lab)',
  )

  // An app that uses no Clerk webhooks has nothing untested in test mode.
  const plain = repoWith(t, { vendors: { clerk: { uses: ['users', 'frontend_api'] } } })
  await vendors.chooseVendor(plain, 'clerk', 'test', async () => ({ kind: 'no_tty' }))
  const quiet = await vendors.settleLabVendors(plain)
  assert.deepEqual(quiet.vendors[0].untested, [])
})
