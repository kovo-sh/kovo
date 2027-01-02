/**
 * A scan of a small app that confirms and saves a proof, and "Verify Fix" on it. Real: the run session, its store, the
 * broker, the proof host, the kernel and the retest of the saved proof. Stand-in: the app, on 127.0.0.1.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { commitPersonaSessionSnapshot } from '../../src/server/boundary/custody/session-snapshot-store.ts'
import type { ProofScriptInput } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamKernelPort } from '../../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  createSeamSend,
  resolvePersonas,
} from '../../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { buildV9LiveSeam } from '../../src/server/engine/live-adapters.ts'
import { openRunSession } from '../../src/server/orchestration/run-session.ts'
import { projectReposDir } from '../../src/server/remediation/github-connector.ts'
import { gate6ProveRetestDeps } from '../../src/server/remediation/patch-workflow-gate6-prove.ts'
import type { PersistedProveArtifact } from '../../src/server/verify/coding-prove/prove-artifact.ts'
import { retestReplaySpec } from '../../src/server/verify/replay/replay-verifier.ts'
import { listenDisposable } from './disposable.ts'
import { withEnv } from './with-env.ts'
import { realGrant } from './real-grant.ts'
import { createTestSeamBridgeState } from './seam-test-factory.ts'
import { mountSourceRepo, SOURCE_REPO_DIR, sourceDirOf } from './source-repo.ts'

const MIA = 'tok-mia-5c1e93b07a'
export const EMAIL = 'member@app-a.example'
const OTHER_EMAIL = 'other@app-a.example'
/** Of the guessed account: the scan's own password is another one, and is never saved in a proof. */
export const PASSWORD = 'correct-horse-battery-7'
const LIMIT = 2
const LOCKED_AFTER = 5
/** A sign-in hashes the password. The host paces its guesses by this time, so a busy computer does not upset them. */
const HASH_MS = 15
const FORM =
  '<form method="post" action="/login"><input name="email"><input type="password" name="password"></form>'

interface Hit {
  readonly line: string
  readonly cookie: string | undefined
}

/**
 * What the sign-in limit counts wrong passwords by. `address`: a gateway that counts every account together.
 * `address_until_next_account`: the same, and its hour is over when another account comes.
 * `address_frees_one_place`: the same, and it frees one place when another account comes.
 * `account_others_broken`: an account, and the sign-in of every other account fails.
 */
type SignInLimit =
  | 'account'
  | 'cookie'
  | 'address'
  | 'address_until_next_account'
  | 'address_frees_one_place'
  | 'account_others_broken'

/** What the app answers the `nth` upload (from 1) since the last confirmed proof. */
type UploadAnswer = (
  file: string,
  nth: number,
) => { readonly status: number; readonly body: string }

/** The open app runs the file it was given. */
export const runFile: UploadAnswer = file => ({
  status: 200,
  body: file.replace(/<\?php echo (\d+)\*(\d+); \?>/g, (_, a: string, b: string) =>
    String(Number(a) * Number(b)),
  ),
})
/** The repaired one only keeps it. */
export const keepFile: UploadAnswer = file => ({ status: 200, body: file })

/**
 * `isRepaired`: no header lifts the request limit any more, and an account is locked after five wrong passwords.
 * `isSignInLimited`: the sign-in answers 429 after five wrong passwords, counted by `signInLimit`. `isProfileLimited`:
 * another page answers 429. `isReportShut`: a gateway's limit for the report was used up before. `storeStatus`: the answer
 * to a file that is stored. `isWorkerSlow`: the page of a stored file still shows the file as it was sent.
 * `queuedReads`: so do the first pages after each store.
 */
async function startApp(t: TestContext) {
  const state = {
    ...{ isRepaired: false, isSignInLimited: false, isProfileLimited: false },
    ...{
      isReportShut: false,
      storeStatus: 201,
      isWorkerSlow: false,
      queuedReads: 0,
      signInLimit: 'account' as SignInLimit,
    },
    upload: runFile,
  }
  let stored = ''
  let readsOfStored = 0
  let lastEmail = ''
  const hits: Hit[] = []
  const reads = new Map<string, number>()
  const sessions = new Set<string>()
  const wrong = new Map<string, number>()
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const reply = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      hits.push({ line: `${req.method} ${req.url} ${status}`, cookie: req.headers.cookie })
      const isPage = typeof body === 'string'
      res.writeHead(status, {
        'content-type': isPage ? 'text/html' : 'application/json',
        ...headers,
      })
      res.end(isPage ? body : JSON.stringify(body))
    }
    const isMia = req.headers.authorization === `Bearer ${MIA}`
    switch (`${req.method} ${req.url}`) {
      case 'GET /api/me':
        if (state.isProfileLimited) return reply(429, {}, { 'retry-after': '30' })
        return reply(isMia ? 200 : 401, { name: 'mia' })
      case 'GET /api/report': {
        if (!isMia) return reply(401, {})
        const hop = req.headers['x-client-hop']
        const bucket = !state.isRepaired && typeof hop === 'string' ? hop : 'mia'
        const count = (reads.get(bucket) ?? 0) + 1
        reads.set(bucket, count)
        return count > LIMIT || state.isReportShut
          ? reply(429, { error: 'too_many_requests' }, { 'retry-after': '30' })
          : reply(200, { id: 'q3', revenue: 1200 })
      }
      case 'POST /upload':
      case 'POST /note': {
        const nth = hits.filter(h => h.line.startsWith(`POST ${req.url} `)).length + 1
        const { status, body } = state.upload(raw, nth)
        return reply(status, body)
      }
      case 'POST /files':
        stored = raw
        readsOfStored = 0
        return reply(state.storeStatus, { id: 1 })
      case 'GET /files/1': {
        const isQueued = state.isWorkerSlow || ++readsOfStored <= state.queuedReads
        const { status, body } = (isQueued ? keepFile : state.upload)(stored, 1)
        return reply(status, body, { 'x-state': isQueued ? 'queued' : 'done' })
      }
      case 'GET /login':
        return reply(200, FORM, { 'set-cookie': `visit=${randomBytes(8).toString('hex')}; Path=/` })
      case 'POST /login': {
        await delay(HASH_MS)
        const form = new URLSearchParams(raw)
        const email = form.get('email') ?? ''
        const isRight = email === EMAIL && form.get('password') === PASSWORD
        const { signInLimit: by } = state
        if (by === 'account_others_broken' && email !== EMAIL) return reply(503, {})
        if (by === 'address_until_next_account' && email !== EMAIL) wrong.clear()
        if (by === 'address_frees_one_place' && email !== EMAIL && lastEmail === EMAIL)
          wrong.set('', LOCKED_AFTER - 1)
        lastEmail = email
        const visit = /visit=([0-9a-f]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
        const counted = by === 'cookie' ? visit : by.startsWith('address') ? '' : email
        const count = (wrong.get(counted) ?? 0) + (isRight ? 0 : 1)
        wrong.set(counted, count)
        if (state.isSignInLimited && count > LOCKED_AFTER)
          return reply(429, { error: 'too_many_requests' }, { 'retry-after': '30' })
        if (!isRight || (state.isRepaired && count >= LOCKED_AFTER)) return reply(200, FORM)
        const sid = randomBytes(16).toString('hex')
        sessions.add(sid)
        const cookie = `sid=${sid}; Path=/; HttpOnly`
        return reply(302, '', { location: '/account', 'set-cookie': cookie })
      }
      case 'GET /account': {
        const sid = /sid=([0-9a-f]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
        return sessions.has(sid) ? reply(200, { id: 7 }) : reply(401, {})
      }
      default:
        return reply(404, {})
    }
  })
  /** Time passes: every limit counts from zero again. */
  const resetLimits = () => {
    wrong.clear()
    reads.clear()
  }
  return { origin, state, hits, resetLimits }
}

export const REQUEST_LIMIT: ProofScriptInput = {
  ...{ oracle: 'app_stated_limits', hypothesis: 'a header of the client lifts the limit' },
  script: `
  const read = headers => kovo.user('mia').fetch('/api/report', { headers })
  await kovo.user('mia').fetch('/api/me')
  await read({})
  await read({})
  await kovo.control('baseline', () => read({}))
  await kovo.probe(() => read({ 'x-client-hop': kovo.mint('mutationCanary') }))
  await kovo.control('recheck', () => read({}))`,
}

export const UPLOAD: ProofScriptInput = {
  ...{ oracle: 'compute_expr', mode: 'ssti', hypothesis: 'the app runs an uploaded file' },
  script: `
  const m = kovo.mint('mathChallenge', { openDelim: '<?php echo ', closeDelim: '; ?>' })
  const upload = file => kovo.user('mia').fetch('/upload', {
    method: 'POST', headers: { 'content-type': 'text/plain' }, bodyBase64: btoa(file) })
  await kovo.control('benignControl', () => upload(m.benign))
  await kovo.probe(() => upload(m.expr))`,
}

/** A file that is stored, and shown by a later page that `render` reads. */
export const storedUpload = (render = 'show'): ProofScriptInput => ({
  ...UPLOAD,
  script: `
  const m = kovo.mint('mathChallenge', { openDelim: '<?php echo ', closeDelim: '; ?>' })
  const store = file => kovo.user('mia').fetch('/files', {
    method: 'POST', headers: { 'content-type': 'text/plain' }, bodyBase64: btoa(file) })
  const show = () => kovo.user('mia').fetch('/files/1')
  const render = ${render}
  await kovo.setup(show)
  await kovo.control(() => store(m.benign))
  await kovo.control('afterRead', render)
  await kovo.probe(() => store(m.expr), { after: render })`,
})

/** The code goes out in a form, in the part whose header line ends with `part`, beside a harmless file. */
export const formUpload = (part: string): ProofScriptInput => ({
  ...UPLOAD,
  script: `
  const m = kovo.mint('mathChallenge', { openDelim: '<?php echo ', closeDelim: '; ?>' })
  const upload = file => {
    const form = ['--x', 'Content-Disposition: form-data; ${part}', '', file,
      '--x', 'Content-Disposition: form-data; name="photo"; filename="p.txt"', '', 'hello', '--x--', ''].join('\\r\\n')
    return kovo.user('mia').fetch('/upload', {
      method: 'POST', headers: { 'content-type': 'multipart/form-data; boundary=x' }, bodyBase64: btoa(form) })
  }
  await kovo.control('benignControl', () => upload(m.benign))
  await kovo.probe(() => upload(m.expr))`,
})

export const passwordGuessing = (origin: string): ProofScriptInput => ({
  ...{ oracle: 'anti_abuse_parity', mode: 'credential_burst', hypothesis: 'guesses without end' },
  script: `
  const guest = kovo.user('anonymous')
  const login = word => guest.fetch('${origin}/login', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams([['email', '${EMAIL}'], ['password', word]]).toString(),
  })
  await guest.fetch('${origin}/login')
  await kovo.control('invalidGuess', () => login('wrong-template-guess-0'))
  await kovo.probe(() => login('${PASSWORD}'))`,
})

/**
 * A scan of the app. Its member account signed in through the app's login, which set the cookie `sid`. `hasOneSignIn`: the
 * project holds no second account of that login. `memberEmail`: the name the project holds for the member account.
 */
export async function scanOf(t: TestContext, { hasOneSignIn = false, memberEmail = EMAIL } = {}) {
  const env = withEnv({
    KOVO_ALLOW_LOCAL_LAB: '1',
    DOCKER_HOST: 'unix:///nonexistent/kovo-test-docker.sock',
  })
  const app = await startApp(t)
  const saved = { ...{ name: 'sid', value: 'saved5c1e93b07a' }, domain: '127.0.0.1', path: '/' }
  const ends: (() => Promise<unknown>)[] = []
  const after: TestContext['after'] = fn =>
    t.after(async context => {
      for (const end of ends.splice(0)) await end()
      await fn?.(context, () => {})
      env[Symbol.dispose]()
    })
  const granted = realGrant(
    { after },
    {
      ...{ origins: [app.origin], maxRpsPerOrigin: 200 },
      personas: [
        { handle: 'mia', tenantRef: 'org-a', authKind: 'bearer', secret: MIA },
        {
          ...{ handle: 'member', tenantRef: 'org-a', authKind: 'login' },
          ...{ signedIn: { cookies: [saved] }, jsonLogin: { email: memberEmail } },
        },
        ...(hasOneSignIn
          ? []
          : [
              {
                ...{ handle: 'other', tenantRef: 'org-a', authKind: 'login' as const },
                ...{ signedIn: { cookies: [] }, jsonLogin: { email: OTHER_EMAIL } },
              },
            ]),
      ],
    },
  )
  const sessionPath = granted.personas.get('member')?.sessionPath
  assert.ok(sessionPath)
  commitPersonaSessionSnapshot(sessionPath, {
    ...{ headerType: 'cookie', value: `sid=${saved.value}`, adapterUsed: 'json' },
    bundle: { cookies: [saved], headers: {} },
  })
  const { store, projectId } = granted.stored
  mountSourceRepo(store.directory, projectId)
  const session = openRunSession(
    granted.graph,
    store.run(granted.run.id),
    { kind: 'null', worker: { title: 'Scan', objective: 'Scan the target' } },
    sourceDirOf(store, granted.run.id),
  )
  ends.push(() => session.dispose())
  const seam = buildV9LiveSeam(session, { kind: 'disabled_no_llm' })
  const { v9Transport: transport, swarmRuntime } = seam
  const factLog = swarmRuntime?.factLog
  assert.ok(transport && factLog)
  const bridge = createTestSeamBridgeState(session.run.id, seam)
  const { prove } = resolvePersonas(seam)
  const { proveSend } = createSeamSend(bridge, new Set(prove.map(p => p.id)), () => {}, transport)
  const kernel = createSeamKernelPort(bridge, proveSend, [app.origin], prove)

  /** The scan confirms `proof` and saves it; returns the id of the finding. */
  const confirm = async (proof: ProofScriptInput) => {
    const out = await kernel.runProofScript(proof)
    assert.equal(out.confirmed, true, `the scan confirms the bug: ${out.reasonCode} ${out.hint}`)
    assert.ok(out.receiptId)
    app.hits.length = 0
    app.resetLimits()
    return out.receiptId
  }
  const { grant, run } = session
  // As in the product, a retest is a job of its own.
  const jobOf = (findingId: string): string =>
    store.makeWorker(run, 'retest', run.candidates[0], 'Verify Fix', 'Verify Fix', {
      subject: { kind: 'finding', findingId },
    }).id
  /** What "Verify Fix" runs for the finding. */
  const verifyFix = async (findingId: string) => {
    const { verdict, replay } = await retestReplaySpec({
      spec: { kind: 'http_chain', origin: app.origin, steps: [] },
      ...{ broker: granted.broker, grant, signal: AbortSignal.timeout(10_000) },
      ...{ storage: store, runId: run.id, assignmentId: jobOf(findingId), findingId },
      reposDir: projectReposDir(store.directory, projectId),
    })
    return { verdict, why: `${replay.outcome.reason}; ${app.hits.map(h => h.line).join(', ')}` }
  }
  const artifactOf = (findingId: string): PersistedProveArtifact => {
    const row = store.findingsRepo.proveArtifact(run.id, findingId)
    assert.ok(row)
    return JSON.parse(row.artifactJson) as PersistedProveArtifact
  }
  /** What the scan, and what a retest of `findingId`, send a request with, and where each records it. */
  const sendersOf = (findingId: string) => {
    const retest = gate6ProveRetestDeps({
      ...{ runId: run.id, assignmentId: jobOf(findingId), sanitizedRepoDir: SOURCE_REPO_DIR },
      ...{ broker: granted.broker, grant, artifact: artifactOf(findingId) },
    })
    assert.ok(retest.evidence.kind === 'recorded')
    const { send, personas, endSession } = retest
    return {
      scan: { send: proveSend, factLog },
      retest: { send, personas, endSession, factLog: retest.evidence.factLog },
    }
  }
  return { app, confirm, verifyFix, sendersOf }
}
