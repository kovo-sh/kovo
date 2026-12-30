/**
 * A lead posted under any spelling of an oracle settles on the proof of that oracle, and only on it: the real
 * board and fork registry over synthetic confirmed receipts.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { settledOracleRefsOf } from '../src/server/engine/coding-swarm/seam-receipt-identity.ts'
import { agenticConfirmationOf } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import {
  AttemptGroupForks,
  confirmationSettlesLead,
  leadInputOf,
} from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import {
  confirmedOracleRefs,
  describeOracles,
  oracleRefSettles,
  parseOracleRef,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { hostProofOf } from './helpers/host-proof.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ROUTE = 'POST /api/items/:id'
const ROUTE_KEY = operationKey(ROUTE)

/** One confirmed `--prove <oracle> [--mode]` and the facts its confirming round recorded. */
interface Proof {
  readonly oracle: string
  readonly mode?: string
  readonly round?: Readonly<Record<string, unknown>>
}
const settles = (lead: string, { oracle, mode, round = {} }: Proof): boolean => {
  const outcome: ProofScriptOutcome = {
    confirmed: true,
    oracle,
    round: 2,
    receipt: { round1: round, round2: round },
  }
  return settledOracleRefsOf(oracle, mode ?? null, outcome).some(ref =>
    oracleRefSettles(parseOracleRef(lead), ref),
  )
}

describe('a lead settles on the proof of the oracle it names', () => {
  test('any spelling of the route, in either direction', () => {
    const read = { oracle: 'cross_tenant_read' }
    for (const lead of ['bola', 'BOLA', ' idor ', 'tenancy_canary', 'cross_tenant_read'])
      assert.equal(settles(lead, read), true, lead)
    assert.equal(settles('cross_tenant_read', { oracle: 'idor' }), true)
    assert.equal(settles('bola', { oracle: 'intra_tenant_rbac' }), false)
    for (const lead of ['bfla', 'role_escalation'])
      assert.equal(settles(lead, { oracle: 'intra_tenant_rbac' }), true, lead)
    const sqli = { oracle: 'query_differential', round: { vulnClass: 'sqli_boolean' } }
    for (const lead of ['sqli', 'sql_injection', 'sqli_error', 'query_differential'])
      assert.equal(settles(lead, sqli), true, lead)
  })

  test('a sibling class of the same route never settles it; the whole-route lead takes either', () => {
    const cmdi = { oracle: 'compute_expr', mode: 'cmdi', round: { vulnClass: 'cmdi' } }
    assert.equal(settles('cmdi', cmdi), true)
    assert.equal(settles('compute_expr', cmdi), true)
    for (const lead of ['ssti', 'template_eval', 'template_injection', 'code_eval'])
      assert.equal(settles(lead, cmdi), false, lead)
    // The host-settled class wins over the name the prove was called by.
    const recast = { oracle: 'cmdi', mode: 'ssti', round: { vulnClass: 'ssti' } }
    assert.deepEqual([settles('ssti', recast), settles('cmdi', recast)], [true, false])
    // The protocol receipt names its sub-oracle in `mode`; its `vulnClass` is another route's class.
    const stepUp = {
      oracle: 'protocol_state',
      round: { mode: 'step_up_bypass', vulnClass: 'auth_bypass' },
    }
    assert.equal(settles('step_up_bypass', stepUp), true)
    assert.equal(settles('csrf_bypass', stepUp), false)
    const nosqli = { oracle: 'nosqli', round: { vulnClass: 'nosqli' } }
    assert.equal(settles('sqli', nosqli), false)
    const grant = { oracle: 'intra_tenant_rbac', mode: 'self_role_grant' }
    assert.deepEqual([settles('self_role_grant', grant), settles('bfla', grant)], [true, false])
    const redirect = { oracle: 'header_contract', round: { mode: 'open_redirect' } }
    assert.equal(settles('cors', redirect), false)
  })

  test('an alias whose class the registry does not declare settles on its own proof', () => {
    const cors = { oracle: 'cors', round: { mode: 'cors_credentialed_read' } }
    assert.equal(settles('cors', cors), true)
    assert.equal(settles('cors_credentialed_read', cors), true)
    assert.equal(settles('open_redirect', cors), false)
  })

  test('a name no route owns settles on itself only', () => {
    assert.deepEqual(parseOracleRef(' Not_An_Oracle '), {
      kind: 'unlisted',
      normalized: 'not_an_oracle',
    })
    assert.equal(settles('NOT_AN_ORACLE', { oracle: 'not_an_oracle' }), true)
    assert.equal(settles('not_an_oracle', { oracle: 'another_one' }), false)
    assert.equal(settles('not_an_oracle', { oracle: 'cross_tenant_read' }), false)
  })

  test('every advertised name settles on its own proof, and never on another route', () => {
    const routes = describeOracles()
    for (const route of routes)
      for (const name of [route.canonical, ...route.aliases]) {
        const lead = parseOracleRef(name)
        const by = (oracle: string): boolean =>
          confirmedOracleRefs(oracle, []).some(ref => oracleRefSettles(lead, ref))
        assert.equal(by(name), true, name)
        for (const other of routes)
          if (other !== route)
            assert.equal(by(other.canonical), false, `${name} ${other.canonical}`)
      }
  })
})

const INPUT = { kind: 'param', name: 'expr' } as const
const MUTATION = { kind: 'input', input: INPUT } as const

/** One boarded `--prove compute_expr --mode cmdi` confirmation by `w9`. */
const commandProof = {
  oracle: 'compute_expr',
  settles: confirmedOracleRefs('compute_expr', ['cmdi']),
  subject: ROUTE,
  origin: null,
  receiptId: 'rcpt-1',
}

describe('the board and the fork registry compare oracle classes', () => {
  const boardOf = (t: TestContext) => {
    const { board } = factBoundBoard()
    t.after(() => board.dispose())
    return board
  }

  test('a confirmation settles the alias lead and leaves the sibling class and the oracle-less lead open', t => {
    const board = boardOf(t)
    const anchor = { origin: null, route: ROUTE_KEY }
    for (const oracle of ['CMDI', 'compute_expr', 'ssti', null])
      board.postLead(
        'w1',
        'src',
        `lead ${oracle}`,
        { kind: 'model_authored' },
        { ...anchor, oracle },
        ...([null, null, INPUT] as const),
      )
    const event = board.markConfirmed(
      agenticConfirmationOf(hostProofOf('rcpt-1', MUTATION), 'w9', commandProof, 'return 1'),
    )
    assert.ok(event?.kind === 'confirmed')
    assert.deepEqual(event.settles, commandProof.settles)
    assert.deepEqual(
      board.leads.rows().map(r => r.state.kind),
      ['settled_confirmed', 'settled_confirmed', 'open', 'open'],
    )
  })

  test('only the attempt siblings on the proved class are cancelled', () => {
    const cancelled: string[] = []
    const forks = new AttemptGroupForks(() => {})
    for (const [id, oracle] of [
      ['w1', 'cmdi'],
      ['w2', 'ssti'],
      ['w9', 'compute_expr'],
    ] as const)
      forks.join('g', id, {
        isSettledBy: c =>
          confirmationSettlesLead(
            { origin: null, route: ROUTE_KEY, oracle, input: leadInputOf(oracle, INPUT) },
            c,
          ),
        cancel: () => void cancelled.push(id),
      })
    const { oracle, settles: proved } = commandProof
    const c = {
      ...{ workerId: 'w9', oracle, settles: proved, operationKey: ROUTE_KEY, origin: null },
      mutation: MUTATION,
    }
    assert.deepEqual(forks.onConfirmed(c), ['w1'])
    assert.deepEqual(cancelled, ['w1'])
  })
})
