/**
 * A lead may be posted on the page URL its worker had open, filters included (`GET /list.php?sort=name`). A filter nobody
 * declared names no handler, so a confirmation or a wire row of the page settles that lead with or without it; a variant
 * source declared still takes only its own. Drives the real board, lead verbs, source-route sink, ledger and hop tap.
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
import { tapExchanges } from './helpers/route-hops.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const A = 'http://app-a.test'
const LIST = 'GET /list.php'
const split = (op: string) => op.split(' ') as [string, string]

const source = mkdtempSync(join(tmpdir(), 'lead-page-filter-source-'))
after(() => rmSync(source, { recursive: true, force: true }))
writeFileSync(join(source, 'list.php'), "<?php\nif ($_GET['view'] === 'edit') edit();\n")
/** One run for every case: no case reads back what it stores. */
const { rt } = await realSwarmRuntime({ after }, { repoDir: source })

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'lead-page-filter-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  mkdirSync(plane.hostDir)
  const { board } = factBoundBoard()
  const ledger = new RunSurfaceLedger()
  board.leads.bindDeclaredVariants(ledger)
  const adapter = new RunSurfaceAdapter({
    ...{ target: A, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'mia', authenticated: true, role: 'member' }],
  })
  const sourceRoutes = new SourceRouteSink()
  sourceRoutes.bind({
    repoRoot: rt.repo!.rootDir,
    plane,
    routeLedger: adapter,
    spillRouteCoverage: () => {},
  })
  const emitter = new SourceLeadEmitter({
    ...{ rt, board, workerId: 'w1', area: 'src', plane },
    role: { kind: 'subworker', duty: 'prover', brief: 'verify leads' },
    ledger: { sourceRoutes },
  })
  const ok = (...argv: string[]) => {
    const out = emitter.runBoardCommand(argv, undefined)
    assert.equal(out.exitCode, 0, out.text)
    return out.text
  }
  let seq = 0
  /** Board one confirmed receipt whose probe sent `op`, keyed as `prove-host` and the worker loop key it; `null`: a duplicate. */
  const boarded = (op: string): string | null => {
    const [method, pathAndQuery] = split(op)
    const { method: probeMethod, dispatch: probeDispatch } = variantIdentityOf({
      ...{ origin: A, method, pathAndQuery, rawRequestUrl: `${A}${pathAndQuery}` },
      requestHeaders: {},
    })
    const pathTemplate = pathAndQuery.split('?')[0]!
    const probe = { pathTemplate, probeMethod, probeDispatch, probeProtocolOp: null }
    const confirmed = board.markConfirmed({
      ...{ kind: 'floor', workerId: 'w1', oracle: 'bola', receiptId: `rc${++seq}` },
      ...{ operationKey: confirmedSubjectOf(probe, undefined), origin: toCanonicalOrigin(A) },
    })
    return confirmed?.kind === 'confirmed' ? confirmed.operationKey : null
  }
  return {
    ok,
    lead: (op: string, ...flags: string[]) =>
      ok('lead', 'src', '--route', op, ...flags, '--oracle', 'bola', `any member reads ${op}`),
    declare: (op: string) => ok('route', ...split(op), '--at', 'list.php:2'),
    explore: (roundId: string, op: string) => {
      const [method, path] = split(op)
      const exchange = {
        ...{ exchangeId: `x${++seq}`, persona: 'mia', method, path, status: 403 },
        universe: { kind: 'canonical' as const },
        ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${seq}`, foreignCanaryHits: [] },
      }
      adapter.foldExplore({
        ...{ workerId: 'w1', roundId, personaCount: 1, plane: plane.hostDir },
        exchanges: tapExchanges(adapter, A, [exchange]),
      })
    },
    confirm: (op: string) => assert.ok(boarded(op)),
    boarded,
    states: () => board.leads.rows().map(r => r.state.kind),
  }
}

describe('a lead posted with a page filter nobody declared', () => {
  for (const sent of [LIST, `${LIST}?id=7`, `${LIST}?sort=date`, `${LIST}?sort=name`])
    it(`is settled by a confirmation of ${sent}`, t => {
      const h = harness(t)
      h.lead(`${LIST}?sort=name`)
      h.lead('GET /other.php?sort=name')
      h.confirm(sent)
      assert.deepEqual(h.states(), ['settled_confirmed', 'open'], 'another script stays open')
    })

  it('shows and is acquitted by the wire rows of the page', t => {
    const h = harness(t)
    h.lead(`${LIST}?sort=name`)
    h.explore('r1', `${LIST}?id=7`)
    assert.match(h.ok('claim', '1'), /observed_wire=mia 403 w1:r1/)
    assert.match(h.ok('leads', '--open'), /observed_wire=mia 403 w1:r1/)
    h.explore('r2', LIST)
    h.ok('acquit', '1', '--basis', 'wire', '--round', 'r2', 'the member is refused')
    assert.deepEqual(h.states(), ['acquitted'])
  })
})

describe('a lead on a REST path posted with a query nobody declared', () => {
  it('is settled by a confirmation of the bare read, never of another path', t => {
    const h = harness(t)
    h.lead('GET /items?sort=name')
    h.lead('GET /orders?sort=name')
    h.confirm('GET /items')
    assert.deepEqual(h.states(), ['settled_confirmed', 'open'])
  })

  it('is one confirmation per read, whatever undeclared pairs it was proved with', t => {
    const h = harness(t)
    h.declare('GET /items?view=edit')
    assert.equal(h.boarded('GET /items?sort=name'), 'GET /items')
    for (const query of ['?sort=date', '?next=Billing/View.php', ''])
      assert.equal(h.boarded(`GET /items${query}`), null, 'already on the board')
    assert.equal(h.boarded('GET /items?view=edit&sort=name'), 'GET /items?view=edit')
  })

  it('stays open on a write until a proof sent its pair: it may name an action', t => {
    const h = harness(t)
    h.lead('POST /items/7?mode=approve')
    h.confirm('POST /items/7?mode=reject')
    h.confirm('POST /items/7')
    assert.deepEqual(h.states(), ['open'])
    h.confirm('POST /items/7?mode=approve')
    assert.deepEqual(h.states(), ['settled_confirmed'])
  })
})

describe('a lead on a query nobody declared, beside a declared handler', () => {
  const EXPORT = `${LIST}?action=export`
  const EDIT = `${LIST}?view=edit`

  it('takes a confirmation of another handler only when that request also sent its query', t => {
    const h = harness(t)
    h.declare(EDIT)
    h.lead(EXPORT)
    h.confirm(EDIT)
    h.confirm(`${LIST}?page=Billing/View.php`)
    assert.deepEqual(h.states(), ['open'])
    h.confirm(`${EDIT}&action=export`)
    assert.deepEqual(h.states(), ['settled_confirmed'])
  })

  it('stays open when the other handler was confirmed before it was posted', t => {
    const h = harness(t)
    h.declare(EDIT)
    h.confirm(EDIT)
    h.lead(EXPORT)
    h.lead(LIST)
    assert.deepEqual(h.states(), ['open', 'settled_confirmed'], 'the bare page takes any handler')
  })

  it('is not acquitted by wire rows of the other handler', t => {
    const h = harness(t)
    h.declare(EDIT)
    h.lead(EXPORT)
    h.explore('r1', EDIT)
    assert.match(h.ok('claim', '1'), /observed_wire=unprobed/)
    h.explore('r2', EXPORT)
    assert.match(h.ok('leads', '--open'), /observed_wire=mia 403 w1:r2/)
  })
})

describe('a lead on a declared variant', () => {
  const EDIT = `${LIST}?view=edit`

  it('takes only confirmations of that variant, its own filters left out', t => {
    const h = harness(t)
    h.lead(`${EDIT}&sort=name`)
    h.declare(EDIT)
    h.confirm(LIST)
    h.confirm(`${LIST}?view=show`)
    assert.deepEqual(h.states(), ['open'])
    h.confirm(`${EDIT}&id=7`)
    assert.deepEqual(h.states(), ['settled_confirmed'])
  })

  it('takes only wire rows of that variant', t => {
    const h = harness(t)
    h.declare(EDIT)
    h.lead(EDIT)
    h.explore('r1', LIST)
    assert.match(h.ok('claim', '1'), /observed_wire=unprobed/)
    h.explore('r2', `${EDIT}&sort=name`)
    assert.match(h.ok('leads', '--open'), /observed_wire=mia 403 w1:r2/)
  })

  it('is declared by its own anchor before an earlier confirmation of the page is matched to it', t => {
    const h = harness(t)
    h.confirm(LIST)
    h.lead(EDIT, '--at', 'list.php:2')
    h.ok('lead', 'src', '--at', 'list.php:2', '--oracle', 'bola', 'the edit view is unguarded')
    const unrouted = h.states().length
    assert.deepEqual(h.states(), ['open', 'open'])
    h.ok('attach', String(unrouted + 1), '--route', `${LIST}?view=all`)
    assert.deepEqual(h.states(), ['open', 'routed', 'open'])
  })

  it('stays apart when its value is a path, declared or not', t => {
    const h = harness(t)
    h.lead(`${LIST}?page=Billing/View.php&sort=name`)
    h.confirm(LIST)
    assert.deepEqual(h.states(), ['open'])
    h.confirm(`${LIST}?page=Billing/View.php`)
    assert.deepEqual(h.states(), ['settled_confirmed'])
  })
})
