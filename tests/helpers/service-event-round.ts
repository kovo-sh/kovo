/**
 * One `kovo-run --prove` round against an app of `tests/fixtures/service-event-pairs`: the real app behind the brokered
 * loopback harness (real `RequestBroker` -> real `CodingProveHost` -> untouched kernel -> live KIS taps). The app keeps
 * its own cookie sessions: a loopback gateway swaps each persona's vault header for the session that persona signed in with.
 */
import assert from 'node:assert/strict'
import type { TestContext } from 'node:test'
import { buffer } from 'node:stream/consumers'
import { storedLeadOf } from '../../src/server/verify/leads/stored-lead-projection.ts'
import { selectWireLeads } from '../../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../../src/server/verify/policy-corroboration/unified-intake.ts'
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { type Lab, startLab } from '../fixtures/service-event-pairs/lab.ts'
import { listenDisposable } from './disposable.ts'
import { leadWitness, leadWitnessesOf } from './lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './review-offer.ts'
import { newWebhookSecret } from './service-event-sender.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  type LoopbackPersona,
} from './universal-prove-loopback.ts'

type Person = 'alice' | 'bob' | 'mallory' | 'admin'
const SESSION_HEADER = 'x-fixture-session'

const personaOf = (handle: Person): LoopbackPersona => ({
  handle,
  tenant: 'org-a',
  role: handle === 'admin' ? 'admin' : 'member',
  token: `tok-${handle}-uev-41c7`,
})

async function sessionOf(app: string, username: Person): Promise<string> {
  const response = await fetch(`${app}/sign-in`, {
    method: 'POST',
    body: new URLSearchParams({ username, password: `${username}-lab-password` }),
    redirect: 'manual',
  })
  const [cookie = ''] = response.headers.getSetCookie()
  if (response.status !== 303 || cookie === '') throw new Error(`${username} did not sign in`)
  return cookie.split(';')[0]!
}

/** The app with the sessions of `people`, reached at a gateway origin; `read` asks it as one of them, outside any round. */
export async function serviceEventApp(t: TestContext, lab: Lab, people: readonly Person[]) {
  const secret = newWebhookSecret()
  const secrets = { STRIPE_WEBHOOK_SECRET: secret, CLERK_WEBHOOK_SIGNING_SECRET: secret }
  const app = await startLab(lab, secrets)
  t.after(() => app[Symbol.asyncDispose]())
  const personas = people.map(personaOf)
  const cookies = new Map<string, string>()
  for (const [i, person] of people.entries())
    cookies.set(personas[i]!.token, await sessionOf(app.origin, person))
  const gateway = await listenDisposable(t, (req, res) => {
    const relay = async (): Promise<void> => {
      const cookie = cookies.get(String(req.headers[SESSION_HEADER] ?? ''))
      const type = req.headers['content-type']
      const body = req.method === 'GET' ? null : new Uint8Array(await buffer(req))
      const answer = await fetch(app.origin + req.url, {
        method: req.method ?? 'GET',
        headers: { ...(cookie ? { cookie } : {}), ...(type ? { 'content-type': type } : {}) },
        body,
        redirect: 'manual',
      })
      const headers = Object.fromEntries(
        [...answer.headers].filter(([name]) => name === 'content-type' || name === 'location'),
      )
      res.writeHead(answer.status, headers).end(Buffer.from(await answer.arrayBuffer()))
    }
    relay().catch((error: unknown) => res.destroy(error as Error))
  })
  const read = async (person: Person, path: string): Promise<any> =>
    (
      await fetch(gateway.origin + path, { headers: { [SESSION_HEADER]: personaOf(person).token } })
    ).json()
  return { origin: gateway.origin, personas, read }
}

type LoopbackApp = Pick<Awaited<ReturnType<typeof serviceEventApp>>, 'origin' | 'personas'>

/**
 * Runs `script` as one `missing_authentication` proof round, then the production lead selector and review intake over every
 * capsule it sealed.
 */
export async function reviewedRound(
  t: TestContext,
  { origin, personas }: LoopbackApp,
  script: string,
) {
  const kis = loopbackKisCapture(t, origin, personas)
  const { host } = loopbackProveHost(t, origin, personas, {
    kernelSnapshots: kis.port,
    redirects: 'recorded',
  })
  const outcome = await kis.prove(host, { oracle: 'missing_authentication', script })
  assert.deepEqual(kis.failures, [])
  assert.equal(outcome.confirmed, false, 'Tier 1 stays silent')
  const [row, ...others] = kis.rows
  assert.ok(row !== undefined && others.length === 0, `one capsule: ${JSON.stringify(outcome)}`)
  const snapshot = kis.read(row)
  assert.ok(snapshot, 'the capsule hydrates')
  const { leads, drops } = selectWireLeads({ rows: [{ id: row.id, snapshot }], confirmed: [] })
  return {
    snapshot,
    leads,
    drops: [...drops.keys()],
    wire: thinWireEffectOf(snapshot, WIRE_ONLY),
    reviews: reviewsOf(leads, snapshot),
  }
}

/** What the post-loop review makes of `leads`: the case files a reviewer is shown. */
export const reviewsOf = (
  leads: ReturnType<typeof selectWireLeads>['leads'],
  snapshot: KernelInputSnapshotV1,
) =>
  selectUnifiedReviewCandidates(
    {
      leads: leads.map(lead => storedLeadOf('run', lead)),
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, snapshot)]),
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
