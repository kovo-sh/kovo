/**
 * One script serves two handlers, `?view=edit` (declared in source) and `?action=export` (reached by dynamic dispatch, so
 * nobody declared it). A confirmation on the first proves nothing about the second: a lead on the export handler stays
 * open until a proof that sent `action=export`. A lead that only carries a page filter still settles on its page.
 * Drives the real board, lead verbs, source-route sink and ledger, and keys each confirmation as the prove host does.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { confirmedSubjectOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceLeadEmitter } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { variantIdentityOf } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { realSwarmRuntime } from './helpers/real-swarm-runtime.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ORIGIN = 'http://app-a.test'
const LIST = '/list.php'
const SOURCE = "<?php\nif ($_GET['view'] === 'edit') edit();\nelse $handlers[$_GET['action']]();\n"

const source = mkdtempSync(join(tmpdir(), 'lead-undeclared-source-'))
after(() => rmSync(source, { recursive: true, force: true }))
writeFileSync(join(source, 'list.php'), SOURCE)
/** One run for every case: no case reads back what it stores. */
const { rt } = await realSwarmRuntime({ after }, { repoDir: source })

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'lead-undeclared-handler-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  mkdirSync(plane.hostDir)
  const { board } = factBoundBoard()
  const ledger = new RunSurfaceLedger()
  board.leads.bindDeclaredVariants(ledger)
  const routeLedger = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'mia', authenticated: true, role: 'member' }],
  })
  const sourceRoutes = new SourceRouteSink()
  sourceRoutes.bind({
    repoRoot: rt.repo!.rootDir,
    plane,
    routeLedger,
    spillRouteCoverage: () => {},
  })
  const emitter = new SourceLeadEmitter({
    ...{ rt, board, workerId: 'w1', area: 'src', plane },
    role: { kind: 'subworker', duty: 'prover', brief: 'verify leads' },
    ledger: { sourceRoutes },
  })
  const run = (...argv: string[]) => {
    const out = emitter.runBoardCommand(argv, undefined)
    assert.equal(out.exitCode, 0, out.text)
  }
  run('route', 'GET', `${LIST}?view=edit`, '--at', 'list.php:2')
  return {
    lead: (path: string) =>
      run('lead', 'src', '--route', `GET ${path}`, '--oracle', 'bola', `any member reads ${path}`),
    /** Another worker's confirmed receipt whose probe sent `GET <path>`. */
    confirm: (path: string) => {
      const { method: probeMethod, dispatch: probeDispatch } = variantIdentityOf({
        ...{ origin: ORIGIN, method: 'GET', pathAndQuery: path },
        ...{ rawRequestUrl: `${ORIGIN}${path}`, requestHeaders: {} },
      })
      const pathTemplate = path.split('?')[0]!
      const probe = { pathTemplate, probeMethod, probeDispatch, probeProtocolOp: null }
      const confirmed = board.markConfirmed({
        ...{ kind: 'floor', workerId: 'w2', oracle: 'bola', receiptId: `receipt ${path}` },
        operationKey: confirmedSubjectOf(probe, undefined),
        origin: toCanonicalOrigin(ORIGIN),
      })
      assert.ok(confirmed)
    },
    states: () => board.leads.rows().map(r => r.state.kind),
  }
}

describe('a confirmation on one declared handler of a page script', () => {
  it('leaves a lead on an undeclared sibling handler open until that handler is proved', t => {
    const h = harness(t)
    h.lead(`${LIST}?action=export`)
    h.confirm(`${LIST}?view=edit`)
    assert.deepEqual(h.states(), ['open'], 'view=edit proves nothing about action=export')
    h.confirm(`${LIST}?action=export`)
    assert.deepEqual(h.states(), ['settled_confirmed'])
  })

  it('still lets a lead that only carries a page filter settle on the bare page', t => {
    const h = harness(t)
    h.lead(`${LIST}?sort=name`)
    h.confirm(LIST)
    assert.deepEqual(h.states(), ['settled_confirmed'])
  })
})
