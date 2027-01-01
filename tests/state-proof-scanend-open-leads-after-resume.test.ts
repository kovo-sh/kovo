/**
 * PROOF BRANCH, never merged. Claim 3.2: the leads a scan had open are gone for the agent that resumes it.
 *
 * The Root posts a lead, the operator pauses, and resumes. The new session's Root asks for the open leads. The request
 * bodies of the model are the evidence: nothing else reaches an agent.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { FINISH, held, startScan, type ModelAnswer } from './state-proof-scanend-rig.test.ts'

const HYPOTHESIS = 'the rotate handler never compares the key owner with the caller'
const bash = (command: string): ModelAnswer => ({
  calls: [{ name: 'bash', arguments: { command } }],
})
const POST_LEAD = bash(
  `kovo-board lead src/keys.js --route 'POST /api/keys/rotate' --at src/keys.js:1 "${HYPOTHESIS}"`,
)
const LIST_OPEN = bash('kovo-board leads --open')

async function leadThen(t: TestContext, operator: 'pauses and resumes' | 'does nothing') {
  const afterLead = held<ModelAnswer>()
  const s = await startScan(t, ({ nth }) => {
    if (nth === 0) return POST_LEAD
    if (nth === 1) return afterLead.wait()
    return nth === 2 && operator === 'pauses and resumes' ? LIST_OPEN : FINISH
  })
  const ended = s.nextEvent('seam.session.closed')
  await s.start()
  await afterLead.arrived
  const stored = s.store.listBoardLeads(s.runId)
  assert.equal(stored.length, 1, 'the store has the lead')
  assert.ok(stored[0]!.text.includes(HYPOTHESIS))
  if (operator === 'pauses and resumes') {
    s.command('pause')
    await ended
    const reopened = s.nextEvent('seam.session.closed')
    s.command('resume')
    await reopened
    assert.equal(s.mainSessions(), 2, 'a second session ran')
  } else {
    afterLead.release(LIST_OPEN)
    await ended
  }
  assert.equal(s.store.run(s.runId).status, 'complete')
  return s
}

test('normal: in one session the Root lists the lead it posted', async t => {
  const s = await leadThen(t, 'does nothing')
  const listed = s.requestsOf('root')[2]!.body
  assert.ok(listed.includes('leads --open') && listed.split(HYPOTHESIS).length > 2)
})

test('CLAIM: after pause and resume the open lead is still shown to the Root', async t => {
  const s = await leadThen(t, 'pauses and resumes')
  const [, , opening, listed] = s.requestsOf('root').map(r => r.body)
  t.diagnostic(`asked for the open leads, the resumed Root read: ${lastOutputOf(listed!)}`)
  t.diagnostic(`its opening names the lead's route: ${opening!.includes('/api/keys/rotate')}`)
  assert.ok(
    opening!.includes(HYPOTHESIS) || listed!.includes(HYPOTHESIS),
    'the resumed Root reads the open lead in its opening or in `kovo-board leads --open`',
  )
})

function lastOutputOf(body: string): string {
  const { input } = JSON.parse(body) as { input: { type?: string; output?: unknown }[] }
  return JSON.stringify(input.findLast(item => item.type === 'function_call_output')?.output)
}
