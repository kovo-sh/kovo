/**
 * The chat of a scan sends the operator's question to a model. The passwords and tokens of the scan's accounts are
 * replaced first, in the request and in the saved chat session. Real store, `Execution` and chat; the model is a server
 * on loopback. No assertion prints a text that may hold a secret.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createPersona, newProject } from '../src/domain.ts'
import { getOrCreatePrincipalCustodyStore } from '../src/server/boundary/custody/principal.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { Execution } from '../src/server/execution.ts'
import { buildSecretEncodingVariants } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'
import { soloModelProfile } from './helpers/solo-model-profile.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { withEnv } from './helpers/with-env.ts'
import { startHttpFixture } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app-a.example.test'
// Made up, and of a shape no pattern names a secret: only the run's own accounts can.
const PASSWORD = 'plum orchard/17&west'
const TOKEN = 'qm4vTz81LrXe20WpKd93'

type Reply = { readonly status: 200 | 400; readonly text: string }

function wireReply({ status, text }: Reply): string {
  if (status !== 200) return JSON.stringify({ error: { message: text } })
  const frame = (delta: object, finish_reason: string | null) =>
    `data: ${JSON.stringify({
      ...{ id: 'c1', object: 'chat.completion.chunk', created: 1, model: 'synthetic' },
      choices: [{ index: 0, delta, finish_reason }],
    })}\n\n`
  return `${frame({ role: 'assistant', content: text }, null)}${frame({}, 'stop')}data: [DONE]\n\n`
}

/** A running scan with one account, and a model that answers what `reply` says. */
async function scanWithAccount(t: TestContext, reply: () => Reply) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  const scratch = storeScratchDir('kovo-chat-secrets-')
  // The password is in the path, so that an error about a file repeats it.
  const dir = join(scratch, PASSWORD)
  const store = new Store(dir)
  const execution = new Execution(store, { deterministicOnly: true })
  t.after(async () => {
    await execution.stop()
    store.close()
    rmSync(scratch, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const bodies: string[] = []
  const model = await startHttpFixture(t, (_req, body, res) => {
    bodies.push(body)
    const answer = reply()
    const type = answer.status === 200 ? 'text/event-stream' : 'application/json'
    res.writeHead(answer.status, { 'content-type': type })
    res.end(wireReply(answer))
  })
  const { id: projectId } = store.createProject(
    newProject.parse({ requestId: randomUUID(), name: 'Chat', seeds: [ORIGIN] }),
  )
  const { id: personaId } = createProjectPersona(
    store,
    createPersona.parse({
      ...{ requestId: randomUUID(), projectId, handle: 'member-a', roleLabel: 'Member' },
      ...{ originAllowlist: [ORIGIN], authKind: 'login', secret: PASSWORD },
      loginConfig: { adapter: 'json', email: 'member@app-a.example', loginUrl: `${ORIGIN}/login` },
    }),
  )
  const approvedPersonaIds = [personaId]
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check the app' },
    ...{ capabilityTier: 2, approvedPersonaIds },
  } as Parameters<Store['createRun']>[0])
  placeRun(store, runId, { phase: 'investigation', status: 'running', approvedPersonaIds })
  const profile = soloModelProfile({
    ...{ endpoint: model.origin, model: 'synthetic' },
    ...{ protocol: 'chat-completions', key: 'inert-chat-fixture-key' },
  })

  /** Asks in the chat as the operator does; returns what the operator then reads under the question. */
  const ask = async (question: string): Promise<string> => {
    const run = store.run(runId)
    const id = store.message(runId, run.coordinatorId, 'operator', question)
    execution.reconPlanner.startCoordinator(run, [profile])
    while (execution.coordinator.has(runId)) await new Promise(resolve => setTimeout(resolve, 5))
    const { messages } = store.runDetail(runId)
    const asked = messages.find(m => m.id === id)
    assert.equal(asked?.content === question, true, 'the stored question is not as typed')
    const answers = messages.filter(m => m.replyTo === id)
    assert.equal(answers.length, 1)
    return answers[0]!.content
  }
  const savedSession = (): string => {
    const sessions = join(dir, 'agent-sessions')
    return readdirSync(sessions)
      .map(file => readFileSync(join(sessions, file)).toString('latin1'))
      .join('\n')
  }
  const unavailable = (): Record<string, unknown> => {
    const [event, ...more] = store
      .eventsAfter(runId, 0, 1_000)
      .filter(e => e.kind === 'coordinator.unavailable')
    assert.ok(event && more.length === 0, 'the chat did not fail exactly once')
    return event.detail as Record<string, unknown>
  }
  const secretPath = resolveRunPersonas(store, projectId, approvedPersonaIds).get(
    'member-a',
  )!.secretPath
  assert.ok(secretPath)
  return { ask, bodies, execution, runId, savedSession, secretPath, store, unavailable }
}

/** `text` holds `secret` in no spelling the redaction knows. */
function assertHidden(text: string, secret: string, holder: string): void {
  buildSecretEncodingVariants(secret).forEach((spelling, index) =>
    assert.equal(text.includes(spelling), false, `${holder} holds the secret (spelling ${index})`),
  )
}

/** The operator's question as the model reads it in the last message of a request. */
function questionIn(body: string): unknown {
  const { messages } = JSON.parse(body) as { messages: { content: unknown }[] }
  const content = messages.at(-1)?.content
  const text =
    typeof content === 'string'
      ? content
      : (content as { text: string }[]).map(p => p.text).join('')
  return (JSON.parse(text) as { question: unknown }).question
}

test('a saved password in a question reaches neither the model nor the saved session', async t => {
  const scan = await scanWithAccount(t, () => ({ status: 200, text: 'Noted.' }))
  const spellings = buildSecretEncodingVariants(PASSWORD)
  const answer = await scan.ask(`Why does member-a fail to sign in with ${spellings.join(' or ')}?`)
  assert.equal(answer, 'Noted.')
  assert.equal(scan.bodies.length, 1)
  assertHidden(scan.bodies[0]!, PASSWORD, 'the request')
  const sent = String(questionIn(scan.bodies[0]!))
  const shown = sent.startsWith(
    'Why does member-a fail to sign in with [persona:member-a:secret] or ',
  )
  assert.equal(shown, true, 'the request does not hold the usual placeholder')
  const session = scan.savedSession()
  assert.equal(session.includes('Why does member-a fail'), true, 'the session was not read')
  assertHidden(session, PASSWORD, 'the saved session')
})

test('a token the scan gets while the chat waits for the model is hidden from then on', async t => {
  const scan = await scanWithAccount(t, () => {
    // The app renews the session cookie during the first question; the model then repeats its value.
    getOrCreatePrincipalCustodyStore(scan.runId, {
      persistDir: scan.store.directory,
    }).recordRotatedCloneCookies({
      ...{ assignmentId: 'a1', personaHandle: 'member-a' },
      setCookieLines: [`sid=${TOKEN}; Path=/; HttpOnly`],
    })
    return { status: 200, text: `It uses ${TOKEN} now.` }
  })
  assertHidden(await scan.ask('How does it go?'), TOKEN, 'the answer')
  assertHidden(await scan.ask(`Is ${TOKEN} still valid?`), TOKEN, 'the second answer')
  assert.equal(scan.bodies.length, 2)
  assertHidden(scan.bodies[1]!, TOKEN, 'the second request')
  assertHidden(scan.savedSession(), TOKEN, 'the saved session')
})

test('the error of a failed turn is shown without the password it repeats', async t => {
  const scan = await scanWithAccount(t, () => ({ status: 400, text: `Cannot read ${PASSWORD}` }))
  const answer = await scan.ask('How does it go?')
  assert.equal(answer.startsWith('The coordinator could not reach the model.'), true)
  const { detail } = scan.unavailable()
  assertHidden(String(detail), PASSWORD, 'the event')
  assert.equal(String(detail).includes('Cannot read [persona:member-a:secret]'), true)
})

test('an error thrown in the turn is shown without the password it repeats', async t => {
  const scan = await scanWithAccount(t, () => ({ status: 200, text: 'Noted.' }))
  // A file where the folder of the chat sessions goes: the error names the path, which holds the password.
  writeFileSync(join(scan.store.directory, 'agent-sessions'), '')
  await scan.ask('How does it go?')
  const { detail } = scan.unavailable()
  assertHidden(String(detail), PASSWORD, 'the event')
  assert.equal(String(detail).includes('[persona:member-a:secret]/agent-sessions'), true)
})

test('a question is not sent when the secrets to hide in it cannot be read', async t => {
  const scan = await scanWithAccount(t, () => ({ status: 200, text: 'Noted.' }))
  chmodSync(scan.secretPath, 0o644)
  const answer = await scan.ask(`Why does member-a fail to sign in with ${PASSWORD}?`)
  assert.equal(scan.bodies.length, 0, 'the model was asked')
  assert.equal(
    answer,
    'The coordinator could not reach the model. Review the workflow for current progress.',
  )
  const detail = scan.unavailable()
  const fields = Object.keys(detail).sort().join()
  assert.equal(fields, 'errorName,failureKind', 'the event says more than the kind of the error')
  assert.equal(detail['failureKind'], 'secrets_unreadable')
  assertHidden(scan.savedSession(), PASSWORD, 'the saved session')

  // The chat is not blocked: the next question is answered once the secrets can be read.
  chmodSync(scan.secretPath, 0o600)
  assert.equal(await scan.ask('How does it go?'), 'Noted.')
})

test('a question without a secret reaches the model word for word', async t => {
  const scan = await scanWithAccount(t, () => ({ status: 200, text: 'Noted.' }))
  const question = 'Did member-a (the Member) "open" /invoices/17?\nWhich plum orchard, 50%?'
  assert.equal(await scan.ask(question), 'Noted.')
  assert.equal(scan.bodies.length, 1)
  assert.equal(questionIn(scan.bodies[0]!) === question, true, 'the question was changed')
})
