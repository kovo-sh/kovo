/**
 * A rejection speaks only for attempts whose script came in the same way (<5s, no Chromium). Every round is the real
 * `CodingProveHost`, saved by the live KIS taps with what the host saw of the page and read back by the lead selector; only
 * the target app and its browser are in-memory fakes.
 *   - a script in the address that the page left out does not close the stored-script lead of that page, in either order;
 *   - it still closes another script in the address, and a stored round the page showed safe still closes a stored one.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  PRIVILEGED,
  savedRound,
  select,
  settledRound,
  type RoundShape,
} from './helpers/stored-execution-round.ts'

const PEERS = { writer: { privilege: 'admin' }, viewer: { privilege: 'admin' } } as const

/** The saved capsule of one rejected round, whose script came in by `source` and was refused for `leaf`. */
async function rejected(
  shape: Omit<RoundShape, 'writer' | 'viewer'>,
  source: 'stored' | 'dom',
  leaf: string,
): Promise<KernelInputSnapshotV1> {
  const settled = await settledRound({ ...PEERS, ...shape })
  assert.equal(settled.outcome.confirmed, false)
  const snapshot = await savedRound(settled)
  assert.ok(snapshot.causal?.family === 'browser_exec')
  assert.equal(snapshot.causal.sinkCustody.execution.kind, source)
  assert.equal(snapshot.failedStage, leaf)
  return snapshot
}

const storedRan = () => rejected({}, 'stored', PRIVILEGED)
const storedLeftOut = () =>
  rejected({ page: 'drops_script', controlAt: '/posts/1002' }, 'stored', 'binding_not_invoked')
const addressLeftOut = () =>
  rejected({ scriptIn: 'address', page: 'drops_script' }, 'dom', 'binding_not_invoked')
const addressRan = (by: Pick<RoundShape, 'openedBy'> = {}) =>
  rejected({ ...by, scriptIn: 'address', controlStatus: 404 }, 'dom', 'clean_twin_unserved')

const shown = ({ leads, drops, wireVetoes }: ReturnType<typeof select>) => ({
  leads: leads.map(l => [l.oracle, l.operationKey, l.reasonCode]),
  drops: Object.fromEntries(drops),
  vetoes: wireVetoes.map(v => [v.vulnClass, v.operationKey]),
})

test('TP twin: a script in the address that the page left out keeps the stored-script lead open', async () => {
  const [stored, address] = [await storedRan(), await addressLeftOut()]
  const open = [['browser_exec', 'GET /posts/:id', PRIVILEGED]]
  assert.deepEqual(shown(select(stored)), { leads: open, drops: {}, vetoes: [] })
  for (const rows of [
    [stored, address],
    [address, stored],
  ])
    assert.deepEqual(shown(select(...rows)), {
      leads: open,
      drops: { reject_class_not_admissible: 1 },
      // The lead and the veto would carry one stored name, so the open lead takes the veto away.
      vetoes: [],
    })
  assert.deepEqual(shown(select(address)).vetoes, [['browser_exec', 'GET /posts/:id']])
})

test('clean twin: a page shown safe for a script in the address closes another one there', async () => {
  const [safe, other] = [await addressLeftOut(), await addressRan()]
  assert.equal(select(other).leads.length, 1, 'alone it opens a lead')
  for (const rows of [
    [safe, other],
    [other, safe],
  ])
    assert.deepEqual(shown(select(...rows)), {
      leads: [],
      drops: { reject_class_not_admissible: 1, operation_kernel_refuted: 1 },
      vetoes: [['browser_exec', 'GET /posts/:id']],
    })
})

test('clean twin: a stored round the page showed safe closes another stored round there', async () => {
  const [safe, other] = [await storedLeftOut(), await storedRan()]
  for (const rows of [
    [safe, other],
    [other, safe],
  ])
    assert.deepEqual(shown(select(...rows)), {
      leads: [],
      drops: { reject_class_not_admissible: 1, operation_kernel_refuted: 1 },
      vetoes: [['browser_exec', 'GET /posts/:id']],
    })
})

test('two sources on one page share one stored lead: another viewer rides on it, the same one is a duplicate', async () => {
  const stored = await storedRan()
  const otherViewer = await addressRan({ openedBy: 'writer' })
  for (const [address, witnesses, drops] of [
    [otherViewer, ['kis-2'], {}],
    [await addressRan(), [], { duplicate_operation: 1 }],
  ] as const) {
    const selection = select(stored, address)
    assert.deepEqual(
      selection.leads.map(l => [
        l.kisSnapshotId,
        l.alternateWitnesses.map(w => (w.kind === 'sealed' ? w.kisSnapshotId : w.kind)),
      ]),
      [['kis-1', witnesses]],
    )
    assert.deepEqual(Object.fromEntries(selection.drops), drops)
    assert.deepEqual(selection.wireVetoes, [])
  }
})
