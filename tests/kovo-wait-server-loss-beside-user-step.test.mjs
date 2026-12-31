// `kovo wait` while a scan runs and the user still has a vendor key to type. When Kovo's server goes away, nobody brings news of that scan
// any more: the wait has to end and say so, and not stay for the key. One error of a server that still answers is no such end.
import assert from 'node:assert/strict'
import { mkdirSync } from 'node:fs'
import test from 'node:test'
import { initialSetupState, saveSetupState, SETUP_STEPS } from '../packages/cli/src/setup-state.mjs'
import { askVendorKey, vendorKeyCame } from '../packages/cli/src/user-steps.mjs'
import { decodePayload, encodePayload, SERVER_FNS, serverFnId } from '../packages/cli/src/wire.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const RUN = '22222222-2222-4222-8222-222222222222'
const TROUBLE_AT = 2
/** When the user types the key at last: a wait that missed its end stops here, not never. */
const KEY_AT = 8

/** Setup is over, scan RUN is at work, and the user was asked for a Stripe key. */
function scanBesideVendorKey(t) {
  const h = harness(t)
  const state = initialSetupState(Date.now())
  const at = new Date().toISOString()
  for (const step of SETUP_STEPS) state.steps[step] = { status: 'done', at, details: {} }
  mkdirSync(h.home, { recursive: true })
  const app = { kind: 'repo', path: h.repo }
  saveSetupState(h.home, { ...state, app, driver: { kind: 'agent', since: at } })
  askVendorKey(h.home, { repo: h.repo, vendor: 'stripe', label: 'Stripe' })

  const names = new Map(Object.keys(SERVER_FNS).map(name => [serverFnId(name), name]))
  const world = { gone: false, failsOnce: false, failed: 0 }
  h.setup.checkHealth = async () => ({ ok: !world.gone, status: world.gone ? 0 : 200 })
  const run = { id: RUN, projectId: 'project-1', status: 'running', phase: 'investigation' }
  const answers = {
    workspaceData: () => ({
      ...{ projects: [], recentRuns: [] },
      openRuns: [{ id: RUN, status: 'running' }],
    }),
    runData: () => {
      if (world.failsOnce) {
        world.failsOnce = false
        world.failed += 1
        throw new Error('The database is busy.')
      }
      return {
        run: { ...run, budgetUsd: 25, spentUsd: 3 },
        ...{ approvals: [], findings: [], reports: [] },
      }
    },
  }
  const request = async (url, { method, body }) => {
    if (world.gone) throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    const { pathname, searchParams } = new URL(url)
    const payload = method === 'GET' ? searchParams.get('payload') : body
    const { data } = decodePayload(JSON.parse(payload))
    let answer
    try {
      answer = { result: answers[names.get(pathname.split('/').at(-1))](data) }
    } catch (error) {
      answer = { error: { message: error.message } }
    }
    const headers = { 'content-type': 'application/json' }
    return { status: 200, headers, text: JSON.stringify(encodePayload(answer).t) }
  }

  /** `kovo wait --json`, with `trouble` after its second look. */
  const wait = async trouble => {
    let looks = 0
    const sleep = async () => {
      looks += 1
      assert.ok(looks <= KEY_AT, 'the wait goes on after the key came')
      if (looks === TROUBLE_AT) trouble()
      if (looks === KEY_AT) vendorKeyCame(h.home, h.repo, 'stripe', 'Stripe: recorded "test".')
    }
    const env = { KOVO_TOKEN: 'a'.repeat(64) }
    const out = await h.cli(['wait', '--json'], { env, request, pollMs: 1, sleep })
    return { ...out, looks }
  }
  return { world, wait }
}

test("Kovo's server goes away during a scan while the user has a vendor key to type: the wait ends at once and says so", async t => {
  const { world, wait } = scanBesideVendorKey(t)
  const out = await wait(() => (world.gone = true))
  assert.equal(out.looks, TROUBLE_AT, 'the wait ends at the look that finds the server gone')
  assert.match(out.data.message, new RegExp(`Kovo's server went away while run ${RUN} was at work`))
  assert.deepEqual(
    out.data.stillGoingOn.map(({ kind }) => kind),
    ['vendor_key'],
  )
})

test('one error about a scan, of a server that still answers, does not end the wait beside a vendor key', async t => {
  const { world, wait } = scanBesideVendorKey(t)
  const out = await wait(() => (world.failsOnce = true))
  assert.equal(world.failed, 1, 'the wait met the error')
  assert.equal(out.looks, KEY_AT, 'the wait goes on until the user has typed the key')
  assert.match(out.data.message, /^Stripe: recorded "test"\. /)
  assert.doesNotMatch(out.data.message, /went away|does not say how run/)
  assert.deepEqual(out.data.stillGoingOn, [{ kind: 'scan', onUser: false, runId: RUN }])
})
