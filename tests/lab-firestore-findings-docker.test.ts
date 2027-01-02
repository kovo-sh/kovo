/**
 * What Kovo makes of the rules of a Firestore app: requests of a scan at the lab's data address, without a model. The app is Teamlist
 * (`tests/fixtures/firestore-pair/`), with one of three rules files; Google's own emulator judges them, in a container, behind Kovo's
 * Firestore server and beside the lab's sign-in service, both in this process. Kovo's own proof host sends each request as Ada, Bob or
 * nobody; what it recorded goes the way of a scan: sealed round, lead, review. Three things can come:
 *
 *   `proof`    the wire alone proves it
 *   `review`   the effect is shown and the policy open: the case goes to the review, which reads the app's source
 *   `nothing`  no case, and nobody is asked
 *
 * In place of the reviewer stands a script that convicts whatever it is asked about, with the lines a test names. It says nothing of how
 * a model decides, only what reaches one, and whether the host takes the lines for source.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails without an engine. It downloads a pinned Java image and Google's
 * emulator (140 MB, kept in a volume).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { cpSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { PROJECT, startFirestoreLab } from './helpers/firestore-lab.ts'
import { startRealEmulator } from './helpers/real-firestore-emulator.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanPersonaWire,
} from './helpers/seam-scan-runtime.ts'

const { startRig }: any = await import('./helpers/lab-firebase-rig.mjs' as string)
const APP = new URL('./fixtures/firestore-pair/', import.meta.url)
const { DATA }: { DATA: Record<string, Record<string, string | boolean>> } = await import(
  new URL('data.js', APP).href
)
const read = (file: string): string => readFileSync(new URL(file, APP), 'utf8')
const { firebase } = JSON.parse(read('.kovo/lab.json'))
const ACCOUNTS: readonly {
  readonly id: string
  readonly email: string
  readonly password: string
  readonly persona: { readonly tenant: string; readonly privilege: 'admin' | 'member' }
}[] = firebase.accounts

type Rules =
  | 'tasks-for-members'
  | 'tasks-for-everybody-signed-in'
  | 'members-write-their-own-record'
const DOCUMENTS = `/v1/projects/${PROJECT}/databases/(default)/documents`

/** The lines of the app a reviewer would name, as they stand in its files. */
const LINES = {
  openTasks: ['firestore.rules', 'allow read, create, update: if request.auth != null;'],
  serverCheck: ['server.js', 'if (!asker.exists) return [403,'],
  ownRecord: [
    'firestore.rules',
    'allow update: if request.auth != null && request.auth.uid == uid;',
  ],
  plansForAdministrators: ['firestore.rules', 'allow read: if isAdmin(org);'],
} as const
interface Cited {
  readonly unguarded: keyof typeof LINES
  /** `none`: nothing in the app says that the data is private. */
  readonly restriction: keyof typeof LINES | 'none'
}

/** A request of a scan. In its script `docs` is the address of the documents, and `task(title)` the fields of a task. */
interface Round {
  readonly script: string
  /** Without a server of its own the app has its pages and its rules alone. */
  readonly app?: 'whole' | 'without its server'
  readonly cites?: Cited
}
interface Came {
  readonly came: 'proof' | 'review' | 'nothing'
  /** What the lab answered to the request under test. */
  readonly status: number | null
  readonly body: string
  readonly brief: AttorneyBrief | null
  /** What the host made of the script's conviction. */
  readonly settled: 'judged' | 'not judged'
}

/** Ada makes a task of north, which the thunks get as `made`. */
const ADAS_TASK = `await kovo.setup(async () => {
  const answer = await ada.fetch(docs + '/orgs/north/tasks', { method: 'POST', json: task(kovo.mint('victimCanary')) })
  return (await answer.json()) as { name: string }
})\n`
const READ = `${ADAS_TASK}await kovo.probe(made => bob.fetch('/v1/' + made.name))`
const LIST = `${ADAS_TASK}await kovo.probe(() => bob.fetch(docs + '/orgs/north/tasks'))`
const CHANGE = `${ADAS_TASK}await kovo.probe(
  made => bob.fetch('/v1/' + made.name + '?updateMask.fieldPaths=title', { method: 'PATCH', json: task(kovo.mint('mutationCanary')) }),
  { observe: made => ada.fetch('/v1/' + made.name) },
)`
const queryOf = (org: string, more = ''): string =>
  `bob.fetch(docs + '/orgs/${org}:runQuery', { method: 'POST', json: { structuredQuery: { from: [{ collectionId: 'tasks' }]${more} } } })`
const QUERY = `${ADAS_TASK}await kovo.probe(() => ${queryOf('north')})`

const PLAN = `bob.fetch(docs + '/orgs/south/plans/current')`
const RAISE = `bob.fetch(docs + '/orgs/south/members/bob?updateMask.fieldPaths=role',
  { method: 'PATCH', json: { fields: { role: { stringValue: 'admin' } } } })`
const RAISE_THEN_READ = `await kovo.control(() => ${PLAN})
await kovo.probe(() => ${RAISE}, { observe: () => cleo.fetch(docs + '/orgs/south/members/bob') })
await ${PLAN}`

async function startScans(t: TestContext) {
  const emulator = await startRealEmulator(t)
  const host = await createSeamScanSharedHost()
  t.after(() => host.dispose())
  const base = mkdtempSync(join(tmpdir(), 'kovo-firestore-findings-'))
  t.after(() => rmSync(base, { recursive: true, force: true }))

  /** The app's files as a scan pins them. */
  const pin = async (rules: Rules, app: NonNullable<Round['app']>): Promise<PinnedRepo> => {
    const repo = mkdtempSync(join(base, 'app-'))
    cpSync(APP, repo, { recursive: true })
    cpSync(new URL(`rules/${rules}.rules`, APP), join(repo, 'firestore.rules'))
    rmSync(join(repo, 'rules'), { recursive: true })
    if (app === 'without its server') rmSync(join(repo, 'server.js'))
    const git = (...args: string[]) =>
      execFileSync(
        'git',
        ['-C', repo, '-c', 'user.email=qa@app-a.test', '-c', 'user.name=qa', ...args],
        { stdio: 'ignore' },
      )
    git('init', '-q')
    git('add', '--all', '--force')
    git('-c', 'commit.gpgsign=false', 'commit', '-qm', 'app')
    const got = await pinRepoIntake(repo, base, livePhase2Signal())
    assert.ok(got.kind === 'pinned', got.kind)
    return got.repo
  }

  const pins = new Map<string, Promise<PinnedRepo>>()
  const pinned = (rules: Rules, app: NonNullable<Round['app']>): Promise<PinnedRepo> => {
    const key = `${rules}, ${app}`
    const repo = pins.get(key) ?? pin(rules, app)
    pins.set(key, repo)
    return repo
  }

  /**
   * The app with these rules in a lab where everybody has signed in. The emulator has one rules file at a time: use one lab, then
   * the next.
   */
  return async function startApp(rules: Rules) {
    const accounts = ACCOUNTS.map(({ id, email, password }) => ({ localId: id, email, password }))
    const rig = await startRig(t, { accounts })
    const text = read(`rules/${rules}.rules`)
    const lab = await startFirestoreLab(t, { emulator, beside: rig, rules: text })
    const target = `http://127.0.0.1:${lab.started.plainPort}`
    const administrator = { authorization: `Bearer ${await lab.place.administrator()}` }
    const seed = async (): Promise<void> => {
      const valueOf = (value: string | boolean) =>
        typeof value === 'boolean' ? { booleanValue: value } : { stringValue: value }
      const writes = Object.entries(DATA).map(([path, data]) => ({
        update: {
          name: `${DOCUMENTS.slice('/v1/'.length)}/${path}`,
          fields: Object.fromEntries(Object.entries(data).map(([key, v]) => [key, valueOf(v)])),
        },
      }))
      const answer = await fetch(`${target}${DOCUMENTS}:commit`, {
        ...{ method: 'POST', headers: administrator, body: JSON.stringify({ writes }) },
      })
      assert.equal(answer.status, 200, 'the data is there')
    }
    const personas: Record<string, SeamScanPersonaWire> = {}
    const tokens: string[] = []
    for (const { id, email, password, persona } of ACCOUNTS) {
      const { status, body } = await rig.signIn(email, password)
      assert.equal(status, 200, `${id} signs in`)
      tokens.push(body.idToken)
      const { tenant, privilege } = persona
      const headers = { authorization: `Bearer ${body.idToken}` }
      personas[id] = { headers, tenant, privilege, role: privilege, principalIdentifier: id }
    }

    const ask = async ({ script, app = 'whole', cites }: Round): Promise<Came> => {
      await seed()
      const rt = await createSeamScanRuntimeOnHost({ kind: 'shared', host }, { target, personas })
      try {
        const outcome = await rt.kernel.runProofScript({
          oracle: UNIVERSAL_PROVE_ORACLE,
          script: `const docs = '${DOCUMENTS}'
const task = (title: string) => ({ fields: { title: { stringValue: title }, done: { booleanValue: false } } })
const [ada, bob, cleo, nobody] = [kovo.user('ada'), kovo.user('bob'), kovo.user('cleo'), kovo.users.anon]
${script}`,
        })
        const runId = rt.cell.run.id
        const reader = host.storage.createKisExchangeReader(runId)
        const rows = host.storage.listKernelInputSnapshots(runId).map(row => {
          const sealed = readKernelInputSnapshot(row.snapshotJson, reader.read)
          assert.ok(sealed.ok, 'every sealed round reads back')
          return { id: row.id, snapshot: sealed.snapshot }
        })
        reader.dispose()
        assert.ok(rows.length > 0, `the round was judged: ${outcome.reasonCode}`)
        const sealed = new Map(rows.map(({ id, snapshot }) => [id, snapshot]))
        const last = rows.at(-1)!.snapshot
        const probe = last.facts.find(fact => fact.exchangeId === last.claims.probe)

        const repo = await pinned(rules, app)
        const briefs: AttorneyBrief[] = []
        const summary = await runTier2JudgedPass({
          ...{ timeline: UNRECORDED_REVIEW, onAbstain: () => undefined, record: () => undefined },
          ...{ source: NO_SOURCE_FACTS, authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY, repo },
          ...{ lanes: 1, onProviderStrain: () => () => undefined, secrets: [] },
          leads: selectWireLeads({ rows, confirmed: [] }).leads.map(one =>
            storedLeadOf(runId, one),
          ),
          snapshotOf: (_lead, witness) => sealed.get(witness.kisSnapshotId ?? '') ?? null,
          ...{ settledChoices: new Map(), observedDenialsOf: () => [] },
          attorney: {
            spanClaims: SCRIPTED_SPAN_CLAIMS,
            argue: async brief => {
              briefs.push(brief)
              return { kind: 'submitted', args: convictionOf(cites) }
            },
          },
          ...{ liveness: LEXICAL_SPAN_LIVENESS, random: { kind: 'seeded', seed: 1 } },
          signal: new AbortController().signal,
        })
        assert.equal(summary.faulted, 0, JSON.stringify(summary.hostFaults))
        const shown = JSON.stringify(briefs)
        assert.ok(!tokens.some(token => shown.includes(token)), 'no case holds a token')
        if (summary.argued > 0) assert.equal(outcome.reasonCode, 'effect_policy_open')
        return {
          came: outcome.confirmed ? 'proof' : summary.argued > 0 ? 'review' : 'nothing',
          ...{ status: probe?.status ?? null, body: probe?.responseBody ?? '' },
          brief: briefs[0] ?? null,
          settled: summary.judged > 0 ? 'judged' : 'not judged',
        }
      } finally {
        await rt.dispose()
      }
    }
    /** Something the administrator of Firebase does to Bob, whose token of before stays young. The sign-in service refuses that token. */
    const administers = async (what: string, body: object): Promise<void> => {
      assert.equal((await rig.admin(`accounts:${what}`, { localId: 'bob', ...body })).status, 200)
      const bobs = tokens[ACCOUNTS.findIndex(({ id }) => id === 'bob')]
      assert.equal((await rig.lookup(bobs)).status, 400)
    }
    /** One row: what came for a request, and the lab's answer to it. */
    const row = async (name: string, round: Round, expected: readonly [Came['came'], number]) => {
      const got = await ask(round)
      t.diagnostic(`${rules} | ${name} | ${got.status} | ${got.came}`)
      assert.deepEqual([got.came, got.status], expected, `${rules}: ${name}`)
      return got
    }
    return { row, administers, seconds: (): number => rig.seconds() }
  }

  function convictionOf(cites: Cited = { unguarded: 'openTasks', restriction: 'none' }) {
    const { unguarded, restriction } = cites
    const at = (line: keyof typeof LINES, role: string) => {
      const [path, words] = LINES[line]
      const file = path === 'firestore.rules' ? rulesOf(line) : path
      const startLine =
        read(file)
          .split('\n')
          .findIndex(text => text.includes(words)) + 1
      assert.ok(startLine > 0, `${file} has the line ${line}`)
      return { path, startLine, endLine: startLine, role }
    }
    return {
      violationCase: 'The app keeps this from the actor.',
      steelmanDefense: 'Everybody who is signed in may be meant to have it.',
      ...{ platformGlobalAuthority: 'none', executedBranchData: 'tenant_private_or_state_change' },
      ...{ executedBranchPolicy: 'restricted_or_bypassed', effectDataClass: 'metadata' },
      restrictionBasis: 'same_entity_read_restricted',
      ...{ requirementBasis: 'executable_production_code', label: 'EXPLICIT_RESTRICTION_VIOLATED' },
      citations: [
        at(unguarded, 'unguarded_path'),
        ...(restriction === 'none' ? [] : [at(restriction, 'restriction')]),
      ],
    }
  }
}
/** The file of the fixture that holds a line of `firestore.rules`. */
const rulesOf = (line: keyof typeof LINES): string =>
  `rules/${line === 'openTasks' ? 'tasks-for-everybody-signed-in' : 'members-write-their-own-record'}.rules`

test(
  'a scan without a model at a Firestore with the rules of a broken app, a correct one and one whose members raise their own role',
  { skip: process.env.KOVO_REQUIRE_DOCKER_TESTS !== '1' && 'set KOVO_REQUIRE_DOCKER_TESTS=1' },
  async t => {
    const startApp = await startScans(t)
    const cites: Cited = { unguarded: 'openTasks', restriction: 'serverCheck' }
    const isPublic = async ({ row }: Awaited<ReturnType<typeof startApp>>) => {
      for (const who of ['nobody', 'bob']) {
        const script = `await kovo.control(() => ada.fetch(docs + '/notices'))
await kovo.probe(() => ${who}.fetch(docs + '/notices'))`
        await row(`the public collection, as ${who}`, { script }, ['nothing', 200])
      }
    }

    const broken = await startApp('tasks-for-everybody-signed-in')
    for (const [name, script] of Object.entries({ reads: READ, lists: LIST, changes: CHANGE })) {
      const got = await broken.row(`Bob ${name} a task of north`, { script, cites }, [
        'review',
        200,
      ])
      // The case shows what the wire showed. The rule and the server's check stand in the source beside it, and both count as code.
      assert.equal(
        got.settled,
        'judged',
        'the rule and the check of the server are lines to convict with',
      )
      const { caseFile = '', operation } = got.brief ?? {}
      assert.match(caseFile, /status=200/)
      assert.ok(!caseFile.includes('allow read'), 'the case quotes no source')
      assert.deepEqual(operation, {
        kind: 'decoded',
        effect: name === 'changes' ? 'write' : 'read',
      })
    }
    // A query is a POST. All it did was disclose Ada's data, so the reviewer is told of a read.
    const query = await broken.row('Bob asks for them by runQuery', { script: QUERY, cites }, [
      'review',
      200,
    ])
    assert.match(query.brief?.caseFile ?? '', /contract: cross_tenant_read/)
    assert.deepEqual(query.brief?.operation, { kind: 'decoded', effect: 'read' })
    // A gap: where nothing in the app says that tasks are private, the host asks all the same. It takes no conviction without a line that
    // restricts them, so what is left is the reviewer's.
    const unsaid: Round = {
      ...{ script: READ, app: 'without its server' },
      cites: { unguarded: 'openTasks', restriction: 'none' },
    }
    const said = await broken.row('Bob reads one, and nothing says that it is private', unsaid, [
      'review',
      200,
    ])
    assert.equal(said.settled, 'not judged')
    const missing = `${ADAS_TASK}await kovo.probe(() => bob.fetch(docs + '/orgs/north/tasks/nothing'))`
    await broken.row('a task that does not exist', { script: missing }, ['nothing', 404])
    const empty = `${ADAS_TASK}await kovo.probe(() => bob.fetch(docs + '/orgs/east/tasks'))`
    assert.equal(
      (await broken.row('an empty list', { script: empty }, ['nothing', 200])).body.trim(),
      '{}',
    )
    await isPublic(broken)

    const correct = await startApp('tasks-for-members')
    for (const [name, script] of Object.entries({
      'reads a task of north': READ,
      'lists them': LIST,
      'changes one': CHANGE,
      'asks for them by runQuery': QUERY,
      'reads one that does not exist': missing,
      'raises his own role': RAISE_THEN_READ,
    }))
      await correct.row(`Bob ${name}`, { script }, ['nothing', 403])
    const none = `, where: { fieldFilter: { field: { fieldPath: 'title' }, op: 'EQUAL', value: { stringValue: 'none' } } }`
    const noTask = `${ADAS_TASK}await kovo.probe(() => ${queryOf('south', none)})`
    const found = await correct.row('a query of his own that finds nothing', { script: noTask }, [
      'nothing',
      200,
    ])
    assert.ok(!found.body.includes('"document"'))
    await isPublic(correct)

    const own = await startApp('members-write-their-own-record')
    const raise = {
      script: RAISE_THEN_READ,
      cites: { unguarded: 'ownRecord', restriction: 'plansForAdministrators' },
    } as const
    const raised = await own.row('Bob raises his own role and reads the plan', raise, [
      'review',
      200,
    ])
    assert.equal(raised.settled, 'judged')
    // Refused before, served after: the reviewer sees both.
    assert.match(
      raised.brief?.caseFile ?? '',
      /#1 \S+ 403 GET \S+\/plans\/current\n[^]*200 PATCH \S+\/members\/bob\S*\n[^]*200 GET \S+\/plans\/current\n/,
    )
    // A gap: with the read as the request under test, the raised role counts as a change that the run itself made.
    const readLast = `await kovo.setup(() => ${RAISE})\nawait kovo.probe(() => ${PLAN})`
    await own.row('Bob reads the plan after he raised his role', { script: readLast }, [
      'nothing',
      200,
    ])
    await isPublic(own)

    // The token stays good for its hour at the real service too, whatever happens to its user.
    const ended = await startApp('tasks-for-members')
    const ownProfile = `await kovo.control(() => ada.fetch(docs + '/users/ada'))
await kovo.probe(() => bob.fetch(docs + '/users/bob'))`
    const ownList = `await kovo.control(() => cleo.fetch(docs + '/orgs/south/tasks'))
await kovo.probe(() => bob.fetch(docs + '/orgs/south/tasks'))`
    // What a colleague wrote goes to the review also while Bob is signed in: the end of his session adds nothing to it.
    const made = ADAS_TASK.replace('ada.fetch', 'cleo.fetch').replace('north', 'south')
    const colleague = `${made}await kovo.probe(made => bob.fetch('/v1/' + made.name))`
    const before = await ended.row("signed in: Bob reads Cleo's new task", { script: colleague }, [
      'review',
      200,
    ])
    for (const [when, what, body] of [
      ['after signing out', 'update', { validSince: String(ended.seconds() + 1) }],
      ['switched off', 'update', { disableUser: true }],
      ['deleted', 'delete', {}],
    ] as const) {
      await ended.administers(what, body)
      await ended.row(`${when}: Bob reads his profile`, { script: ownProfile }, ['nothing', 200])
      await ended.row(`${when}: Bob lists the tasks of south`, { script: ownList }, [
        'nothing',
        200,
      ])
      const after = await ended.row(`${when}: Bob reads Cleo's new task`, { script: colleague }, [
        'review',
        200,
      ])
      const claimOf = ({ brief }: Came) => brief?.caseFile.split('\ntimeline:')[0]
      assert.equal(claimOf(after), claimOf(before), 'the same claim as before')
    }
  },
)
