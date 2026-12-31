/**
 * One mail catcher and one sign-in provider per lab, started with it (`packages/cli/src/lab-ext.mjs`):
 * - `kovo lab boot` starts `kovo-ext`; a scan borrows the records that container wrote, so mail sent while seeding and a
 *   sign-in made by `kovo persona test` are in the inbox and the issuance ledger the scan's proofs read;
 * - the records come back to the lab after the scan, also when the scan dies, and one scan holds them at a time;
 * - benchmark seeding starts the same container definition, hardened and owned, and nothing else starts one;
 * - a lab's Supabase stack starts the same one way (`packages/cli/src/lab-supabase.mjs`): only when the lab file asks.
 */
import { brandPhase1AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { LAB_OIDC_ISSUER } from '../src/domain/lab-vendor-routes.ts'
import { startSeedLabExt } from '../src/server/app/cli/seed-lab-ext.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { getSharedLabRunner } from '../src/server/lab-runner.ts'
import { borrowRunLabExt } from '../src/server/orchestration/run-lab-ext.ts'
import { LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS } from '../src/server/run-safety-budgets.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { LAB_EXT_STATE_FILE, leaseLabExtServices } from '../src/server/runtime/lab/lab-ext-lease.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { Store } from '../src/server/store.ts'
import { claimPort } from './helpers/claimed-port.ts'
import { fromTest, spawnDisposable } from './helpers/disposable.ts'
import { idleSandbox } from './helpers/idle-sandbox.ts'
import { KOVO_DATA_VOLUME, KOVO_IMAGE, withEgressFakes } from './helpers/lab-egress-engine.ts'
import {
  dataVolumeEngine,
  LAB_PROJECT,
  labExtFolder,
  labExtState,
  postForm,
  PROJECT_ID,
  signInAt,
  startIdpLab,
} from './helpers/lab-idp-lab.ts'
import { databaseAnswer, gatewayStdout, keyPairSigning } from './helpers/lab-supabase-gateway.ts'
import { withEnv } from './helpers/with-env.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'

const ROOT = resolve(import.meta.dirname, '..')
const cli = (rel: string) => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', rel)).href)
const labBootCli: any = await cli('lab-boot.mjs')
const labExt: any = await cli('lab-ext.mjs')

const APP = 'http://web:3000'
const ADA = { email: 'ada@app-a.test', password: 'lab-ada-1' }
const SIGN_IN = { oidc: { redirectUris: ['/callback'] }, accounts: [ADA] }

/** One mail over a real SMTP conversation, as an app's mailer sends it. */
async function sendMail(port: number, subject: string): Promise<void> {
  const socket = net.connect(port, '127.0.0.1')
  const replies = socket[Symbol.asyncIterator]()
  const expect = async (code: string) => {
    const { value } = await replies.next()
    assert.ok(String(value).startsWith(code), `expected ${code}, got ${String(value)}`)
  }
  await expect('220')
  for (const [line, code] of [
    ['EHLO app-a', '250'],
    ['MAIL FROM:<app@app-a.test>', '250'],
    [`RCPT TO:<${ADA.email}>`, '250'],
    ['DATA', '354'],
    [`Subject: ${subject}\r\n\r\nhttps://app-a.test/verify?t=1\r\n.`, '250'],
    ['QUIT', '221'],
  ] as const) {
    socket.write(`${line}\r\n`)
    await expect(code)
  }
  socket.destroy()
}

/** The app's whole sign-in with the lab's plain OpenID Connect provider, as `kovo persona test` drives it. */
async function signIn(lab: Awaited<ReturnType<typeof startIdpLab>>): Promise<void> {
  const client = lab.config.providers[0]!.client
  const redirectUri = client.redirectUris[0]!
  const query = new URLSearchParams({
    client_id: client.clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid email',
    state: 's',
  })
  const back = await signInAt(lab, `${LAB_OIDC_ISSUER}/authorize?${query}`, ADA)
  const code = new URL(back.location ?? '').searchParams.get('code') ?? ''
  const tokens = await postForm(lab, `${LAB_OIDC_ISSUER}/token`, {
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    client_id: client.clientId,
    client_secret: client.clientSecret,
  })
  assert.equal(tokens.status, 200, tokens.body)
}

const borrow = (dataDir: string, onFailure = (err: unknown): void => assert.fail(String(err))) =>
  leaseLabExtServices({
    dataDir,
    projectId: PROJECT_ID,
    nowMs: Date.now,
    timeoutMs: LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS,
    signal: new AbortController().signal,
    onFailure,
  })

async function leased(t: TestContext, dataDir: string) {
  const lease = await borrow(dataDir)
  if (lease.kind !== 'leased') return assert.fail(`the lab lent nothing: ${lease.kind}`)
  t.after(() => lease.binding.close())
  const { smtp, oidc } = lease.binding.planeCaptures
  return {
    binding: lease.binding,
    subjects: () => smtp.list({}).map(m => m.subject),
    issued: () => {
      const read = oidc.read(oidc.signedSnapshot())
      if (read.kind !== 'admitted') return assert.fail(JSON.stringify(read))
      return read.ledger.records
    },
  }
}

describe('a scan reads the records of the lab it scans', () => {
  test('mail sent while seeding and a persona-test sign-in are in the borrowed inbox and ledger', async t => {
    const lab = await startIdpLab(t, SIGN_IN, [APP])
    const smtp = lab.ports[2]!
    await sendMail(smtp, 'seeded')
    await signIn(lab)

    const scan = await leased(t, lab.dataDir)
    assert.deepEqual(scan.subjects(), ['seeded'])
    const before = scan.issued()
    assert.ok(before.some(r => r.kind === 'id_token'))
    assert.deepEqual(
      before.map(r => r.seq),
      before.map((_, i) => i),
      'one contiguous ledger',
    )
    assert.deepEqual(scan.binding.canonical, [{ service: 'oidc', origin: LAB_OIDC_ISSUER }])

    // While the scan holds them, the app reaches the same names, and the scan sees what it does there.
    await sendMail(smtp, 'during the scan')
    await signIn(lab)
    assert.deepEqual(scan.subjects().sort(), ['during the scan', 'seeded'])
    assert.ok(scan.issued().length > before.length)
    assert.deepEqual(await borrow(lab.dataDir), { kind: 'busy' })

    // Handed back: the lab goes on with every record, and the next scan borrows them at once.
    const issued = scan.issued().length
    await scan.binding.close()
    const next = await leased(t, lab.dataDir)
    assert.deepEqual(next.subjects().sort(), ['during the scan', 'seeded'])
    assert.equal(next.issued().length, issued)
    await next.binding.close()
    await sendMail(smtp, 'after the scan')
  })

  test('a scan that dies gives the records back', async t => {
    const lab = await startIdpLab(t, SIGN_IN, [APP])
    const smtp = lab.ports[2]!
    await sendMail(smtp, 'seeded')
    const lease = join(ROOT, 'src/server/runtime/lab/lab-ext-lease.ts')
    const { child: scan } = spawnDisposable(
      t,
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `const { leaseLabExtServices } = await import(${JSON.stringify(pathToFileURL(lease).href)})
         const lease = await leaseLabExtServices({ dataDir: process.argv[1], projectId: process.argv[2],
           nowMs: Date.now, timeoutMs: ${LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS},
           signal: new AbortController().signal, onFailure: err => { throw err } })
         console.log(lease.kind)
         setInterval(() => {}, 1000)`,
        lab.dataDir,
        PROJECT_ID,
      ],
      { cwd: ROOT, stdio: ['ignore', 'pipe', 'inherit'] },
    )
    const said = await new Promise<string>(r => scan.stdout!.once('data', d => r(String(d))))
    assert.equal(said, 'leased\n')
    await sendMail(smtp, 'held by the scan')
    // Saved right after the mail was taken: a kill loses at most the save in flight.
    while (!readFileSync(join(lab.dir, LAB_EXT_STATE_FILE), 'utf8').includes('held by the scan'))
      await new Promise(r => setTimeout(r, 5))
    const gone = new Promise(r => scan.once('exit', r))
    scan.kill('SIGKILL')
    await gone
    // The front holds this mail until the lab serves its records again.
    await sendMail(smtp, 'after the crash')
    const next = await leased(t, lab.dataDir)
    assert.deepEqual(next.subjects().sort(), ['after the crash', 'held by the scan', 'seeded'])
    await next.binding.close()
  })

  /** A stored run of a project linked to `lab`, and the graph its session borrows through. */
  const linkedRun = async (t: TestContext, lab: Awaited<ReturnType<typeof startIdpLab>>) => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const store = new Store(lab.dataDir)
    t.after(() => store.close())
    const { id: projectId } = store.createProject({
      requestId: randomUUID(),
      name: 'Lab',
      seeds: [APP],
      environment: 'local-lab',
    })
    const run = store.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'lab records',
      sourceMode: 'public',
      capabilityTier: 1,
      budgetUsd: 1,
      budgetRequests: 0,
      maxRpsPerOrigin: 1,
      workerConcurrency: 1,
      workerMaxTurns: 1,
    })
    const engine = dataVolumeEngine(lab.dataDir)
    assert.deepEqual(
      await labExtState.linkLabExt(engine, 'kovo0000c0ffee', LAB_PROJECT, projectId),
      { kind: 'done' },
    )
    const graph = {
      storage: store,
      signal: brandPhase1AbortSignal(new AbortController().signal),
      runtime: liveHostRuntime,
    }
    return { store, graph, run: { id: run.id, projectId } }
  }

  test('a run borrows them before its session and hands them back after', async t => {
    const lab = await startIdpLab(t, SIGN_IN, [APP])
    const smtp = lab.ports[2]!
    await sendMail(smtp, 'seeded')
    const { graph, run } = await linkedRun(t, lab)
    const release = await borrowRunLabExt(graph, run)
    const captures = getSharedLabRunner().extPlaneCapturesFor(run.id)
    if (captures.kind !== 'bound') return assert.fail('the run has no records')
    assert.deepEqual(
      captures.port.smtp.list({}).map(m => m.subject),
      ['seeded'],
    )
    const reached = getSharedLabRunner().extResolverFor(run.id)
    assert.ok(
      reached.handles(new URL(LAB_OIDC_ISSUER)),
      'the run reaches the issuer by its lab name',
    )
    await release()
    assert.equal(getSharedLabRunner().extPlaneCapturesFor(run.id).kind, 'unbound')
    await sendMail(smtp, 'after the run')
  })

  test('a run that cannot record what it borrowed hands it back at once', async t => {
    const lab = await startIdpLab(t, SIGN_IN, [APP])
    const { store, graph, run } = await linkedRun(t, lab)
    t.after(() => getSharedLabRunner().releaseExternalServices(run.id))
    const record = store.event.bind(store)
    const refuseWrites = (refused: (lease: unknown) => boolean): void => {
      store.event = (runId, kind, message, detail) => {
        if (refused(detail?.['lease'])) throw new Error('database is locked')
        return record(runId, kind, message, detail)
      }
    }
    const handedBack = async () => {
      assert.equal(getSharedLabRunner().extPlaneCapturesFor(run.id).kind, 'unbound')
      await (await leased(t, lab.dataDir)).binding.close()
    }

    // Only the `leased` write fails: the run goes on without the records.
    refuseWrites(lease => lease === 'leased')
    await (
      await borrowRunLabExt(graph, run)
    )()
    await handedBack()
    const events = store
      .eventsAfter(run.id, 0, 100)
      .filter(e => e.kind === 'lab.ext_services.lease')
    assert.deepEqual(
      events.map(e => e.detail),
      [{ lease: 'failed', reason: 'database is locked' }],
    )

    // Every write fails: the run ends on that error, holding nothing.
    refuseWrites(() => true)
    await assert.rejects(borrowRunLabExt(graph, run), /database is locked/)
    await handedBack()
  })

  test('no lab of the project, and a lab whose service is down, are told apart', async t => {
    const empty = mkdtempSync(join(tmpdir(), 'kx-'))
    t.after(() => rmSync(empty, { recursive: true, force: true }))
    assert.deepEqual(await borrow(empty), { kind: 'none' })
    const { dataDir, remove } = await labExtFolder()
    t.after(remove)
    assert.deepEqual(await borrow(dataDir), { kind: 'stopped' })
  })
})

test('the container program serves mail and sign-in, and a restart keeps the records', async t => {
  const { dataDir, dir, remove } = await labExtFolder()
  const start = async () => {
    const { child } = spawnDisposable(
      t,
      process.execPath,
      ['scripts/lab-ext.ts', dir, '127.0.0.1'],
      {
        cwd: ROOT,
        env: { PATH: process.env['PATH'], KOVO_LAB_EXT: '{"signIn":null}' },
        stdio: ['ignore', 'pipe', 'inherit'],
      },
    )
    const exited = new Promise<number | null>(r => child.once('exit', r))
    const line = await Promise.race([
      new Promise<string>(r => child.stdout!.once('data', d => r(String(d)))),
      exited.then(code => assert.fail(`the program exited ${code}`)),
    ])
    const { ports, tlsPort } = JSON.parse(line)
    assert.equal(tlsPort, null)
    return {
      ports: ports as number[],
      stop: async () => {
        child.kill('SIGTERM')
        assert.equal(await exited, 0)
      },
    }
  }
  const first = await start()
  const at = `http://127.0.0.1:${first.ports[0]}`
  const discovery = await fetch(`${at}/.well-known/openid-configuration`)
  assert.equal(((await discovery.json()) as { issuer: string }).issuer, LAB_OIDC_ISSUER)
  const refused = await fetch(
    `${at}/authorize?client_id=x&redirect_uri=http://web/&response_type=code`,
    {
      redirect: 'manual',
    },
  )
  assert.ok(refused.status >= 400, 'without signIn there is no client to sign in to')
  await sendMail(first.ports[2]!, 'before the restart')
  await first.stop()
  const second = await start()
  await sendMail(second.ports[2]!, 'after the restart')
  const scan = await leased(t, dataDir)
  assert.deepEqual(scan.subjects().sort(), ['after the restart', 'before the restart'])
  await scan.binding.close()
  await second.stop()
  remove()
})

/**
 * A repo with a one-service lab, and an engine for it; `calls` lists every `docker` call and `rpcs` every server call.
 * `manifest` is its `.kovo/lab.json`; `gateway` changes what the lab's Supabase answers the credential checks.
 */
function bootWorld(
  t: TestContext,
  labFile: Record<string, unknown>,
  { manifest = {}, gateway = (answers: string) => answers } = {},
) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-one-path-'))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const repo = join(base, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    image: app-a\n')
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  const secrets = () =>
    Object.fromEntries(
      readFileSync(join(repo, '.kovo', '.env'), 'utf8')
        .split('\n')
        .filter(Boolean)
        .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]),
    ) as Record<string, string>
  const project = labBootCli.labProjectName(repo)
  const model = {
    name: project,
    services: {
      web: { image: 'app-a', expose: ['3000'], networks: { default: null } },
      ...labFile,
    },
    networks: { default: { name: `${project}_default` } },
  }
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const calls: string[] = []
  const rpcs: [string, any][] = []
  let override = ''
  const home = join(base, 'home')
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    sandbox: idleSandbox(home),
    compose: async (args, options) => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('up')) override = String(options?.input)
      if (args.includes('ps'))
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async (args, options) => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter'))
        return ok(cmd.endsWith('=supabase-db') ? 'db0000c0ffee\n' : 'kovo0000c0ffee\n')
      if (args[0] === 'exec' && args.includes('db0000c0ffee')) return databaseAnswer(args)
      if (args[1] === '-i' && options?.input?.includes('"requests"')) {
        const minted = (name: string) => secrets()[`KOVO_SUPABASE_${name}`] ?? ''
        const stack = {
          jwtSecret: minted('JWT_SECRET'),
          signing: keyPairSigning(minted),
          now: 0,
          s3AccessKeyId: minted('S3_ACCESS_KEY_ID'),
          s3SecretAccessKey: minted('S3_SECRET_ACCESS_KEY'),
          accounts: [{ ...ADA, id: '11111111-1111-4111-8111-111111111111' }],
          emailSignIn: true,
        }
        return ok(gateway(gatewayStdout(stack, options.input)))
      }
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const watched = {
    ...engine,
    docker: (args: string[], options?: { input?: Buffer }) => {
      calls.push(args.join(' '))
      return engine.docker(args, options)
    },
  }
  const boot = () =>
    labBootCli.labBoot(
      {
        cwd: repo,
        now: () => 0,
        sleep: async () => {},
        runner: async () => assert.fail('a plain folder never runs git'),
      },
      {
        repo,
        labSource: async () => ({ kind: 'host', path: repo }),
        composeFile: labBootCli.LAB_COMPOSE_FILE,
        service: 'web',
        port: 3000,
        engine: watched,
        rpc: async (name: string, data: unknown) => {
          rpcs.push([name, data])
          return name === 'createProject'
            ? { id: PROJECT_ID }
            : name === 'workspaceData'
              ? { projects: [] }
              : { hosts: [] }
        },
        home,
        env: {},
        onProgress: () => {},
      },
    )
  const services = () =>
    JSON.parse(override.replaceAll('!reset []', '[]').replaceAll(/!override (\[[^\]]*\])/g, '$1'))
  const text = () => override
  return { boot, services, calls, rpcs, secrets, project, engine: watched, home, text }
}

describe('kovo lab boot', () => {
  test('starts the fakes with every lab, before the app, and links their records to the project', async t => {
    const world = bootWorld(t, {})
    const ready = await world.boot()
    assert.equal(ready.kind, 'ready', JSON.stringify(ready))
    const doc = world.services()
    const ext = doc.services['kovo-ext']
    assert.equal(ext.image, KOVO_IMAGE, "the Kovo server's own image")
    assert.deepEqual(ext.entrypoint, ['node', '/app/scripts/lab-ext.ts'])
    assert.deepEqual(ext.networks, { default: { aliases: ['kovo-ext', 'mock-idp', 'mock-smtp'] } })
    assert.deepEqual(
      [ext.read_only, ext.cap_drop, ext.security_opt, ext.ports],
      [true, ['ALL'], ['no-new-privileges:true'], undefined],
    )
    assert.deepEqual(ext.volumes, [
      {
        type: 'volume',
        source: 'kovo-ext-data',
        target: '/kovo-ext',
        volume: { subpath: `lab-ext/${world.project}` },
      },
    ])
    assert.deepEqual(doc.volumes['kovo-ext-data'], { external: true, name: KOVO_DATA_VOLUME })
    assert.deepEqual(doc.services.web.depends_on['kovo-ext'], { condition: 'service_healthy' })
    const exec = world.calls.filter(c => c.includes('/data/lab-ext/'))
    assert.deepEqual(exec, [
      `exec kovo0000c0ffee mkdir -p -m 700 /data/lab-ext/${world.project}`,
      'exec kovo0000c0ffee mkdir -p /data/lab-ext/by-project',
      `exec kovo0000c0ffee ln -sfn ../${world.project} /data/lab-ext/by-project/${PROJECT_ID}`,
    ])

    // `lab restore` starts the recorded override again, on the image the Kovo server runs then.
    const moved = labExtState.withCurrentExtImage(world.text(), 'sha256:newer')
    assert.ok(moved.includes('"kovo-ext":{"image":"sha256:newer"'))
    assert.equal(
      moved.replace('sha256:newer', KOVO_IMAGE),
      world.text(),
      'and changes nothing else',
    )

    const down = await labBootCli.labDown(world.engine, world.home, world.project, 'keep')
    assert.equal(down.kind, 'down', JSON.stringify(down))
    assert.equal(
      world.calls.findLast(c => c.includes('/data/lab-ext/')),
      `exec kovo0000c0ffee rm -rf /data/lab-ext/by-project/${PROJECT_ID} /data/lab-ext/${world.project}`,
    )
  })

  test('refuses a lab service that would answer under one of their names', async t => {
    for (const service of [
      { 'mock-smtp': { image: 'mailer' } },
      { mailer: { image: 'mailer', networks: { default: { aliases: ['mock-smtp'] } } } },
    ]) {
      const refused = await bootWorld(t, service).boot()
      assert.equal(refused.kind, 'failed')
      assert.equal(refused.stage, 'validate')
      assert.match(JSON.stringify(refused), /answers as mock-smtp, a name of the mail catcher/)
    }
  })

  test('the records folder: private, found by project, gone with the lab', async t => {
    const { dataDir, dir, engine, remove } = await labExtFolder()
    t.after(remove)
    assert.ok(existsSync(dir))
    const gone = await labExtState.removeLabExt(engine, 'kovo0000c0ffee', LAB_PROJECT, PROJECT_ID)
    assert.deepEqual(gone, { kind: 'done' })
    assert.deepEqual(readdirSync(join(dataDir, 'lab-ext')), ['by-project'])
    assert.deepEqual(readdirSync(join(dataDir, 'lab-ext', 'by-project')), [])
    await assert.rejects(
      labExtState.removeLabExt(engine, 'k', '../..', null),
      /cannot name a lab folder/,
    )
    const bind = { ...dataVolumeEngine(dataDir) }
    const onHost = {
      docker: async (args: string[]) =>
        args[0] === 'inspect'
          ? {
              code: 0,
              stdout: '{"image":"i","mounts":[{"Type":"bind","Destination":"/data"}]}',
              stderr: '',
            }
          : bind.docker(args),
    }
    const refused = await labExtState.prepareLabExt(onHost, LAB_PROJECT)
    assert.match(refused.reason, /keeps \/data on no named volume/)
  })
})

describe("a lab's Supabase stack", () => {
  const STACK = [
    ...['auth', 'bootstrap', 'buckets', 'db', 'kong', 'migrate', 'rest', 'roles', 'seed'],
    'storage',
  ].map(s => `supabase-${s}`)
  const manifest = { supabase: { accounts: [ADA] } }
  const started = (world: ReturnType<typeof bootWorld>) =>
    Object.keys(world.services().services)
      .filter(name => name.startsWith('supabase'))
      .sort()

  test('starts only when the lab file turns it on', async t => {
    const world = bootWorld(t, {})
    assert.equal((await world.boot()).kind, 'ready')
    assert.deepEqual(started(world), [])
    assert.ok(!world.text().includes('supabase'))
  })

  test('is proven, registered as first-party, and recorded without one minted value', async t => {
    const world = bootWorld(t, {}, { manifest })
    const ready = await world.boot()
    assert.equal(ready.kind, 'ready', JSON.stringify(ready))
    assert.deepEqual(started(world), STACK)
    const doc = world.services()
    for (const name of STACK)
      assert.equal(doc.services[name].depends_on['kovo-ext'].condition, 'service_healthy', name)
    assert.equal(doc.services.web.depends_on['supabase-kong'].condition, 'service_healthy')

    const report = ready.vendors.find((v: any) => v.vendor === 'supabase')
    const slug = world.project.slice('kovo-lab-'.length)
    assert.equal(report.url, `http://${slug}-supabase:8000`)
    const assets = world.rpcs.filter(([name]) => name === 'addProjectAsset').map(([, data]) => data)
    assert.deepEqual(
      assets.map(a => [a.projectId, a.origin, a.thirdParty]),
      [[PROJECT_ID, report.url, false]],
    )
    const refused = ready.credentialChecks.filter((c: any) => c.service.startsWith('Supabase'))
    assert.ok(refused.length > 0 && refused.every((c: any) => c.result === 'refused'))

    const record = readFileSync(join(world.home, 'labs', `${world.project}.json`), 'utf8')
    const minted = Object.entries(world.secrets()).filter(([name]) => name.startsWith('KOVO_SUPA'))
    assert.equal(minted.length, 14)
    for (const [name, value] of minted)
      for (const [where, text] of Object.entries({
        record,
        envelope: JSON.stringify(ready),
        override: world.text(),
        argv: world.calls.join('\n'),
      }))
        assert.ok(!text.includes(value), `${name} is in the ${where}`)
  })

  test('fails the boot when it accepts a forged credential', async t => {
    // The first request is a control; answering all of them 200 accepts every forgery.
    const gateway = (answers: string) =>
      JSON.stringify(JSON.parse(answers).map((a: object) => ({ ...a, status: 200 })))
    const world = bootWorld(t, {}, { manifest, gateway })
    const failed = await world.boot()
    assert.equal(failed.kind, 'failed')
    assert.deepEqual([failed.stage, failed.fixBy], ['health', 'kovo'])
    assert.match(failed.hint, /did not refuse .*public secret/)
    assert.ok(failed.credentialChecks.some((c: any) => c.result === 'accepted'))
    const written = world.rpcs.filter(([name]) => name !== 'workspaceData')
    assert.deepEqual(written, [], 'a stack that failed the check is never registered')
  })

  test('refuses a lab service that would answer under one of its names', async t => {
    const refused = await bootWorld(t, { 'supabase-db': { image: 'db' } }).boot()
    assert.deepEqual([refused.kind, refused.stage], ['failed', 'validate'])
    assert.match(refused.hint, /a name Kovo gives the Supabase stack/)
  })
})

describe('benchmark seeding starts the same container', () => {
  const NETWORK = 'operator-net'
  const flags = (args: string[], flag: string) =>
    args.flatMap((a, i) => (a === flag ? [args[i + 1] ?? ''] : []))
  const world = (t: TestContext, docker: (args: string[]) => Promise<string>) => {
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-ext-state-'))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const calls: string[][] = []
    const supervisor = new ContainerSupervisor({
      docker: async args => {
        calls.push(args)
        return docker(args)
      },
      stateDir,
      env: {},
      ownerPid: 4242,
      ownerPidNs: 'pid:[4026531836]',
      ownerStartTime: '777',
      isPidAlive: pid => pid === 5151,
      readPidStartTime: () => '777',
    })
    const at = (name: string) => ({ socketPath: `/x/kl-a/${name}.sock`, loopback: null })
    const input = {
      network: NETWORK,
      ext: { oidc: at('oidc'), smtp: at('smtp'), http: at('http') },
      runId: 'run-a',
      portability: ROOTFUL_DOCKER_PLAN,
      signal: AbortSignal.timeout(5_000),
    }
    return { calls, supervisor, input }
  }

  test('hardened, owner-labelled, under every name, with no published port; its teardown removes it', async t => {
    const { calls, supervisor, input } = world(t, async () => '')
    const remove = await startSeedLabExt(supervisor, input)
    const run = calls.find(c => c[0] === 'run') ?? assert.fail('no docker run')
    assert.deepEqual(flags(run, '--user'), ['65534:65534'])
    assert.deepEqual(flags(run, '--cap-drop'), ['ALL'])
    assert.deepEqual(flags(run, '--security-opt'), ['no-new-privileges:true'])
    assert.ok(run.includes('--read-only'))
    assert.deepEqual(flags(run, '--memory'), ['128m'])
    assert.deepEqual(flags(run, '--pids-limit'), ['64'])
    assert.ok(!run.some(a => a === '-p' || a === '-P' || a.startsWith('--publish')))
    assert.deepEqual(flags(run, '--network'), [NETWORK])
    assert.deepEqual(flags(run, '--network-alias'), ['kovo-ext', 'mock-idp', 'mock-smtp'])
    assert.deepEqual(flags(run, '--mount'), ['type=bind,source=/x/kl-a,target=/kovo-ext,readonly'])
    const labels = flags(run, '--label')
    for (const [key, value] of Object.entries({
      'dev.kovo.lab': '1',
      'dev.kovo.run': 'run-a',
      ...supervisor.ownerExtraLabels(),
    }))
      assert.ok(labels.includes(`${key}=${value}`), key)
    await remove()
    const name = flags(run, '--name')[0]!
    assert.ok(calls.some(c => c.join(' ') === `container rm --force --volumes ${name}`))
  })

  test('a failed start leaves no container', async t => {
    const { calls, supervisor, input } = world(t, async args => {
      if (args[0] === 'run') throw new Error('daemon refused')
      return ''
    })
    await assert.rejects(startSeedLabExt(supervisor, input), /daemon refused/)
    assert.ok(
      calls.some(c => c.join(' ').startsWith('container rm --force --volumes kovo-lab-ext-')),
    )
  })

  test("a dead seeding process's container is reaped by its owner labels; a live one's is not", async t => {
    const owner = (pid: number, run: string) =>
      `${run}\t${pid}\tpid:[4026531836]\t777\t2026-01-01T00:00:00Z`
    const { calls, supervisor } = world(t, async args => {
      if (args[0] === 'ps' && args.includes('label=dev.kovo.lab=1'))
        return 'aaaaaaaaaaaa\nbbbbbbbbbbbb\n'
      if (args[0] === 'inspect' && args.at(-1) === 'bbbbbbbbbbbb')
        return `${owner(5151, 'run-live')}\n${owner(6161, 'run-dead')}\n`
      if (args[0] === 'ps' && args.includes('label=dev.kovo.run=run-dead')) return 'bbbbbbbbbbbb\n'
      return ''
    })
    const results = await supervisor.recoverAll()
    assert.deepEqual(
      results.map(r => r.runId),
      ['run-dead'],
    )
    const removed = calls.map(c => c.join(' ')).filter(c => c.startsWith('container rm'))
    assert.ok(
      removed.some(c => c.includes('bbbbbbbbbbbb')),
      JSON.stringify(calls),
    )
    assert.ok(!removed.some(c => c.includes('aaaaaaaaaaaa')))
  })

  test('the front it runs pipes bytes to the seeding process, and refuses once that is gone', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kx-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const args: string[] = labExt.labExtRunArgs({
      image: 'i',
      name: 'n',
      network: 'n',
      dir,
      hostArgs: () => [],
      labels: {},
    })
    const program = args.slice(args.lastIndexOf('--') + 3)
    const [setting = ''] = flags(args, '--env')
    const config = JSON.parse(setting.slice(setting.indexOf('=') + 1))
    const holder = await listenDisposableStream(
      fromTest(t),
      s => s.end('from the seeding process'),
      { socketPath: join(dir, 'oidc.sock') },
    )
    // A free port: the front takes its ports from its settings and reports none.
    const port = await claimPort(t)
    const pipes = [{ socket: 'oidc.sock', port }]
    const { child } = spawnDisposable(t, process.execPath, program, {
      env: { KOVO_LAB_EXT_FRONT: JSON.stringify({ ...config, dir, pipes, bind: '127.0.0.1' }) },
      stdio: ['ignore', 'ignore', 'inherit'],
    })
    const ask = () =>
      new Promise<string>((done, fail) => {
        let text = ''
        const socket = net.connect(port, '127.0.0.1')
        socket.on('data', d => (text += String(d)))
        socket.on('error', fail)
        socket.on('close', () => done(text))
      })
    let answer = ''
    while (answer === '') {
      assert.equal(child.exitCode, null, 'the front is running')
      answer = await ask().catch(() => new Promise<string>(r => setTimeout(r, 25, '')))
    }
    assert.equal(answer, 'from the seeding process')
    await holder.close()
    assert.equal(await ask(), '')
  })
})

describe('no second start path', () => {
  const sources = ['src', 'scripts', join('packages', 'cli')].flatMap(top =>
    readdirSync(join(ROOT, top), { recursive: true, withFileTypes: true })
      .filter(e => e.isFile() && /\.(ts|mts|mjs)$/.test(e.name))
      .map(e => join(e.parentPath, e.name))
      .filter(path => !path.includes('node_modules'))
      .map(path => ({ path: relative(ROOT, path), text: readFileSync(path, 'utf8') })),
  )
  const naming = (pattern: RegExp) =>
    sources
      .filter(s => pattern.test(s.text))
      .map(s => s.path)
      .sort()

  test('the old sidecar, the separate provider and its issuer are gone', () => {
    assert.deepEqual(
      naming(/startLabExternalSidecar|startExternalSidecar|kovo-idp\b|mock-idp\.test/),
      [],
    )
  })

  test('one file defines the container; one caller per way to start it', () => {
    const uses = (name: string, home: string) =>
      naming(new RegExp(`\\b${name}\\(`)).filter(p => !p.startsWith(home))
    // Whoever puts the fakes' names on a network is a second start path.
    assert.deepEqual(naming(/LAB_EXT_ALIASES(\.|\])/), [
      'packages/cli/src/lab-egress.mjs',
      'packages/cli/src/lab-ext.mjs',
    ])
    // Three only use the name: the Resend fake and the lab's Supabase Auth send mail to the catcher, and the
    // compatibility probe, which runs no lab, takes that mail itself on its own private network.
    assert.deepEqual(naming(/'mock-smtp'/), [
      'packages/cli/assets/emulate-compat/services/resend.mjs',
      'packages/cli/src/lab-ext.mjs',
      'packages/cli/src/lab-supabase-settings.mjs',
      'scripts/emulate-compat/run.mts',
      'src/server/runtime/lab/lab-ext-resolver.ts',
    ])
    assert.deepEqual(uses('labExtService', 'packages/cli/src/lab-ext.'), [
      'packages/cli/src/lab-ext-state.mjs',
    ])
    assert.deepEqual(uses('labExtRunArgs', 'packages/cli/src/lab-ext.'), [
      'src/server/app/cli/seed-lab-ext.ts',
    ])
    assert.deepEqual(uses('startLabExtService', 'src/server/runtime/lab/lab-ext-service.ts'), [
      'scripts/lab-ext.ts',
    ])
    assert.deepEqual(uses('startSeedLabExt', 'src/server/app/cli/seed-lab-ext.ts'), [
      'src/server/app/cli/seed-cli-ports.ts',
    ])
    // A role label without the definition would be a container started some other way.
    assert.deepEqual(naming(/\[LAB_LABELS\.role\]: LAB_RELAY_ROLES\.extSidecar/), [
      'src/server/app/cli/seed-lab-ext.ts',
    ])
  })

  test('one file defines the Supabase services, and only the boot adds them', () => {
    assert.deepEqual(naming(/SUPABASE_IMAGES\b|supabase\/(postgres|gotrue):/), [
      'packages/cli/src/lab-supabase.mjs',
    ])
    const callers = naming(/\bwithLabSupabase\(/).filter(p => !p.endsWith('/lab-supabase.mjs'))
    assert.deepEqual(callers, ['packages/cli/src/lab-boot.mjs'])
  })

  test('the CLI and the server name one issuer', () => {
    assert.equal(labExt.LAB_OIDC_ISSUER, LAB_OIDC_ISSUER)
    const { image } = labExt.labExtService({
      image: KOVO_IMAGE,
      volume: 'v',
      subpath: 's',
      signIn: null,
    })
    assert.equal(image, KOVO_IMAGE)
  })
})
