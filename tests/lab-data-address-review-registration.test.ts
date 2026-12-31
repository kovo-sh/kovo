/**
 * Which addresses the project of a lab has after boots that end well, break off or follow each other in every order, who may register
 * one, and what a scan and a report say of it. The CLI's own registration on the real store. A test marked `expectFailure` shows a point
 * that does not hold today; it fails by itself once the point holds.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { LabGateway } from '../src/domain.ts'
import {
  addByHand,
  addressesOf,
  AUDIENCE,
  dataAddressLab,
  gatewayAt,
  idToken,
  jwt,
  NONE,
  registerLabProject,
  rpc,
  store,
  supabaseAt,
  todayFails,
} from './helpers/lab-data-address-review.ts'
import { projectLabGateway } from '../src/server/boundary/custody/lab-gateway.ts'
import { resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { loadRequests } from '../src/server/app/export/reproduction/recorded-requests.ts'
import { requestStepsOf } from '../src/server/app/export/reproduction/request-steps.ts'
import { redactorOf } from '../src/server/app/export/reproduction/shown-text.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { buildWorkerSystemPrompt } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'

type Rpc = typeof rpc
const GOOGLE = 'https://firestore.googleapis.com'
const KINDS = ['none', 'firestore', 'supabase'] as const
type Kind = (typeof KINDS)[number]
let labs = 0

/** A lab whose boots register it, each over a line that may break. */
function lab() {
  const name = `review-${(labs += 1)}`
  const app = `http://${name}-web:3000`
  const gateways: Record<Kind, LabGateway> = {
    none: NONE,
    firestore: gatewayAt(`http://${name}-firestore:8080`),
    supabase: supabaseAt(`http://${name}-supabase:8000`),
  }
  const at = (kind: Kind) => {
    const gateway = gateways[kind]
    return gateway.kind === 'none' ? [] : [gateway.origin]
  }
  let projectId: string | null = null
  // Without the project's id, as after `kovo lab down`: the boot looks for the project by the address of the app.
  const boot = async (kind: Kind, over: Rpc = rpc) => {
    const ended = await registerLabProject(over, null, app, name, gateways[kind])
    projectId = ended.projectId ?? projectId
    return ended
  }
  const id = (): string => projectId ?? assert.fail('no boot that ended well')
  return { app, gateways, boot, id, expected: (kind: Kind) => [app, ...at(kind)].sort(), at }
}

/** `rpc` whose `n`th change (from 1) breaks: `refused` before it does anything, `lost` once it is done. */
function breaking(n: number, how: 'refused' | 'lost') {
  let changes = 0
  const line: Rpc = async (name, data) => {
    if (name === 'workspaceData' || name === 'projectData' || (changes += 1) !== n)
      return rpc(name, data)
    if (how === 'lost') await rpc(name, data)
    throw new Error('the line broke')
  }
  return { line, broke: () => changes >= n }
}

/** Every boot of `to`, the first of its lab or after one of `from`, that breaks at some call, and the boot of `then` that comes next. */
async function brokenBoots(check: (then: Kind, to: Kind) => boolean) {
  const wrong: string[] = []
  let tried = 0
  for (const from of ['nothing', ...KINDS] as const)
    for (const to of KINDS)
      for (const then of KINDS.filter(kind => check(kind, to)))
        for (const how of ['refused', 'lost'] as const)
          for (let n = 1; ; n++) {
            const one = lab()
            if (from !== 'nothing') await one.boot(from)
            const { line, broke } = breaking(n, how)
            const ended = await one.boot(to, line)
            if (!broke()) break
            assert.equal(ended.kind, 'failed')
            tried += 1
            assert.equal((await one.boot(then)).kind, 'registered')
            const [has, wants] = [addressesOf(one.id()), one.expected(then)]
            assert.deepEqual(projectLabGateway(store(), one.id()), one.gateways[then])
            if (has.join() !== wants.join())
              wrong.push(`${from}, ${to} broke at change ${n} (${how}), ${then}`)
          }
  return { wrong, tried }
}

describe('the addresses of the project', () => {
  test('a boot that broke off anywhere is made good by the same boot again', async () => {
    const { wrong, tried } = await brokenBoots((then, to) => then === to)
    assert.ok(tried >= 20, String(tried))
    assert.deepEqual(wrong, [])
  })

  test(
    'a boot that broke off anywhere is made good by whichever boot comes next',
    todayFails(
      'the address is added before it is registered as the gateway (`registerLabProject`, lab-register.mjs), and only what is ' +
        'registered is ever taken out: after a break between the two, a boot without it leaves it in the project',
      'an address that nothing answers stays',
    ),
    async () => {
      const { wrong } = await brokenBoots((then, to) => then !== to)
      assert.deepEqual(wrong, [], 'an address that nothing answers stays')
    },
  )

  test('after `kovo lab down`, which forgets the lab but not the project, the next boot finds and cleans it', async () => {
    const one = lab()
    const { projectId } = await one.boot('firestore')
    const next = await one.boot('none')
    assert.deepEqual([next.projectId, next.oldGateway.kind], [projectId, 'removed'])
    assert.deepEqual(addressesOf(projectId), one.expected('none'))
  })

  test('an address that a person added, before or after the boot that also has it, is never taken out', async () => {
    for (const first of ['person', 'boot'] as const) {
      const one = lab()
      await one.boot(first === 'person' ? 'none' : 'firestore')
      await addByHand(one.id(), one.at('firestore')[0]!)
      for (const kind of ['firestore', 'none', 'supabase', 'firestore', 'none'] as const) {
        await one.boot(kind)
        assert.ok(addressesOf(one.id()).includes(one.at('firestore')[0]!), `${first}, ${kind}`)
      }
      assert.deepEqual(addressesOf(one.id()), [one.app, ...one.at('firestore')].sort())
    }
  })
})

describe('who may register one', () => {
  const register = (projectId: string, gateway: LabGateway) =>
    rpc('registerLabGateway', { requestId: randomUUID(), projectId, gateway })

  test('a project that is no lab gets none, from a boot or from anybody, and one in its row is not read', async () => {
    const { id } = store().createProject({
      ...{ requestId: randomUUID(), name: 'No lab', seeds: ['https://app-a.example.com'] },
      environment: 'public',
    })
    const own = gatewayAt('https://app-a.example.com')
    await assert.rejects(register(id, own), /Only a local-lab project/)
    const before = addressesOf(id)
    const boot = await registerLabProject(
      ...[rpc, id, 'http://no-lab-web:3000', 'no-lab', gatewayAt('http://no-lab-firestore:8080')],
    )
    assert.equal(boot.kind, 'failed')
    assert.deepEqual(addressesOf(id), before, 'and no address of a lab')
    store().boundaryRows.setProjectLabGateway(id, own)
    assert.deepEqual(projectLabGateway(store(), id), NONE)
    assert.equal(resolveRunPersonas(store(), id, []).size, 0)
  })

  test("a lab registers no address but its own: not another lab's, and not its own with another port, scheme or name", async () => {
    const [one, two] = [lab(), lab()]
    await one.boot('firestore')
    await two.boot('firestore')
    const own = one.at('firestore')[0]!
    const { hostname } = new URL(own)
    for (const origin of [
      two.at('firestore')[0]!,
      `http://${hostname}:8081`,
      `http://${hostname}`,
      `https://${hostname}:8080`,
      `http://x${hostname}:8080`,
      GOOGLE,
    ])
      await assert.rejects(
        register(one.id(), gatewayAt(origin)),
        /not one of the project's own/,
        origin,
      )
    assert.deepEqual(projectLabGateway(store(), one.id()), one.gateways.firestore)
    // Another spelling is the same address, and is kept as the one that requests are compared with.
    for (const origin of [own.toUpperCase().replace('HTTP', 'http'), `${own}/`]) {
      await register(one.id(), gatewayAt(origin)).catch(() => null)
      assert.deepEqual(projectLabGateway(store(), one.id()), one.gateways.firestore, origin)
    }
  })
})

describe('an older Kovo on one side', () => {
  /** What the server before the branch made of a registration: its schema dropped the two fields it did not know. */
  const olderServer: Rpc = (name, data) => {
    if (name !== 'registerLabGateway') return rpc(name, data)
    const { gateway, ...rest } = data as { gateway: Record<string, unknown> }
    const { tokens: _tokens, calledAs: _calledAs, ...known } = gateway
    return rpc(name, { ...rest, gateway: known })
  }
  const heardBy = (listener: Rpc) => {
    const heard: string[] = []
    const line: Rpc = (name, data) => {
      heard.push(name)
      return listener(name, data)
    }
    return { heard, line }
  }

  test('a lab with Supabase or with neither is registered with an older server as with this one', async () => {
    for (const kind of ['supabase', 'none'] as const) {
      const [old, today] = [lab(), lab()]
      const [atOld, atToday] = [heardBy(olderServer), heardBy(rpc)]
      for (const _boot of [1, 2]) {
        await old.boot(kind, atOld.line)
        await today.boot(kind, atToday.line)
      }
      assert.deepEqual(atOld.heard, atToday.heard)
      assert.deepEqual(projectLabGateway(store(), old.id()), old.gateways[kind])
      assert.deepEqual(addressesOf(old.id()), old.expected(kind))
      const names = ['workspaceData', 'projectData', 'addProjectAsset', 'createProject']
      const allowed = [...names, 'registerLabGateway']
      assert.ok(atToday.heard.every(name => allowed.includes(name)))
    }
  })

  test(
    'with an older server the data address of a lab is not registered without its rule about tokens',
    todayFails(
      'the CLI does not notice that the server dropped `tokens` (lab-register.mjs reads nothing back), so the boot says that a scan ' +
        'tests Firestore as each account',
      'registered without its rule',
    ),
    async () => {
      const one = lab()
      const { kind } = await one.boot('firestore', olderServer)
      const has = projectLabGateway(store(), one.id())
      const isBare = has.kind === 'gateway' && has.tokens.kind === 'as_sent'
      assert.ok(kind === 'failed' || !isBare, 'registered without its rule')
    },
  )

  test('what an older server then lets out: a token that says nothing of its audience, and no ID token', async t => {
    const bare = await dataAddressLab(t, data => {
      const full = gatewayAt(data)
      return { ...full, tokens: { kind: 'as_sent' }, calledAs: { kind: 'itself' } } as LabGateway
    })
    const silent = jwt({ sub: 'ada' })
    await bare.byPage('ada', { stored: { auth: silent } })
    await bare.byPage('bob', { stored: { auth: idToken('bob') } })
    await bare.ask('ada', bare.data.origin)
    await assert.rejects(bare.ask('bob', bare.data.origin), { name: 'BrokerDenied' })
    assert.deepEqual(
      bare.data.got.map(({ authorization }) => authorization),
      [`Bearer ${silent}`],
    )
  })
})

describe('what is said of it', () => {
  test('the sentence of a scan holds no header value and no token, and stands only where there is something to say', () => {
    const origin = 'http://app-a-firestore:8080'
    const promptWith = (labGateway: LabGateway, more: readonly string[] = [origin]) =>
      buildWorkerSystemPrompt(
        {
          ...{ allowedOrigins: ['http://app-a-web:3000', ...more], personas: [], repo: null },
          kernel: { listOracles: () => ORACLE_SPEC_REGISTRY.map(s => s.canonicalName) },
          telemetry: { recordCounter: () => {} },
          labGateway,
        } as unknown as Parameters<typeof buildWorkerSystemPrompt>[0],
        ...(['http://app-a-web:3000', 'root'] as const),
      )
    const secret = 'lab-anon-key-Tk7qVx7Lm2Rz9Wb4Yc'
    const publicHeaders = [{ name: 'apikey', value: secret }]
    const told = promptWith({ ...gatewayAt(origin), publicHeaders } as LabGateway)
    const plain = promptWith(NONE)
    const added = told.split('\n').filter(line => !plain.split('\n').includes(line))
    assert.equal(added.length, 1)
    assert.ok(added[0]!.includes(origin) && added[0]!.includes(GOOGLE))
    assert.ok(!/eyJ|bearer|token|password/i.test(added[0]!) && !told.includes(secret), added[0])
    assert.equal(promptWith({ ...supabaseAt(origin), publicHeaders } as LabGateway), plain)
    assert.equal(promptWith(gatewayAt(origin), []), promptWith(NONE, []), 'not in the scope')
  })

  test('the command that repeats a request asks the lab and holds no token', async t => {
    const lab = await dataAddressLab(t)
    const token = idToken('ada')
    await lab.byPage('ada', { stored: { auth: token } })
    const { id: runId } = store().createRun({
      ...{ requestId: randomUUID(), projectId: lab.projectId, goal: 'read', sourceMode: 'public' },
      ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 5, budgetRequests: 0 },
      ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
    })
    const run = store().run(runId)
    const worker = store().makeWorker(run, 'investigation', run.candidates[0]!, 'read', 'test')
    const origin = lab.data.origin
    const path = `/v1/projects/${AUDIENCE}/databases/(default)/documents/users/bob`
    // The worst case: the record holds the header as it was sent.
    const records: Record<string, string>[] = [{ authorization: `Bearer ${token}` }, {}]
    for (const reqHeaders of records) {
      const { id } = store().recordExchange({
        ...{ runId, assignmentId: worker.id, scopeRevision: 1, origin, finalOrigin: origin },
        ...{ redirectOrigins: [], method: 'GET', pathAndQuery: path, status: 200 },
        ...{ personaHandle: 'ada', mediaType: 'application/json', body: '{}', durationMs: 1 },
        ...{ reqHeaders, respHeaders: {}, secrets: [] },
      })
      const loaded = loadRequests(store(), runId, [id], new Set())
      assert.ok('requests' in loaded, JSON.stringify(loaded))
      const [step] = requestStepsOf(
        ...[loaded.requests, { storesContent: false, computes: false }],
        redactorOf({ zdr: false, secrets: [] }),
      )
      const command = step?.command ?? assert.fail('no command')
      assert.ok(command.includes(`${origin}/v1/projects/`), command)
      assert.ok(!command.includes(GOOGLE) && step?.text.includes(GOOGLE))
      const said = JSON.stringify(step)
      for (const part of token.split('.')) assert.ok(!said.includes(part), said)
    }
  })
})
