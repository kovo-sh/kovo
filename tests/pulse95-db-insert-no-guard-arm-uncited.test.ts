/**
 * Rung 1 (`<5s`, `$0`, loopback only): an anonymous create that answers a fresh id, in a round where no sibling route
 * refused an anonymous caller. The host still replays it between seven database reads and seals them for policy review.
 * The kernel's refusal of the absent guard is expected there, so it is counted as `no_sibling_guard_captured` and never as
 * the host defect `vetoed.arm_uncited`, which stays for every exchange the host cites but did not seal.
 *   - TP: the create forgot its session check: no Tier 1 finding, and the review reads the new row off the capsule;
 *   - CLEAN: a library anyone may read, and a guarded create, show the review nothing.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import type { MissingAuthnCausalRequest } from '../src/server/kernel/causal/adapters/missing-authn-causal-adapter.ts'
import {
  captureUnguardedInsertReads,
  judgeDbInsertBracket,
} from '../src/server/verify/coding-prove/prove-db-insert-bracket.ts'
import { dbInsertEffectOf } from '../src/server/verify/policy-corroboration/db-insert-effect.ts'
import { bracketScenario } from './helpers/dj-dbop-bracket.ts'
import {
  loopbackProveHost,
  newLabFile,
  senderOf,
  TWO_TENANTS,
  type LoopbackApp,
} from './helpers/media-upload-prove-host.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { loopbackKisCapture } from './helpers/universal-prove-loopback.ts'

type Variant = 'vulnerable' | 'public_library' | 'guarded_create'

/** A library whose create answers the id it minted. */
function noteApp(variant: Variant): LoopbackApp {
  const file = newLabFile()
  const seed = new DatabaseSync(file)
  seed.exec('CREATE TABLE notes (id TEXT PRIMARY KEY, name TEXT NOT NULL)')
  seed.close()
  const handler: LoopbackApp['handler'] = (req, res) => {
    const json = (status: number, value: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(value))
    }
    const { actor, isMember } = senderOf(req)
    const isOpen =
      actor === null &&
      (req.method === 'GET' ? variant === 'public_library' : variant !== 'guarded_create')
    if (!isMember && !isOpen)
      return json(actor === null ? 401 : 403, { error: actor === null ? 'sign_in' : 'forbidden' })
    const db = new DatabaseSync(file)
    try {
      if (req.method === 'GET')
        return json(200, { items: db.prepare('SELECT id FROM notes ORDER BY rowid').all() })
      const id = randomUUID()
      db.prepare('INSERT INTO notes (id, name) VALUES (?, ?)').run(id, 'scan')
      return json(201, { id })
    } finally {
      db.close()
    }
  }
  return { file, handler, seats: TWO_TENANTS, isRolledBack: false }
}

/** The agent's round: no sibling route is ever asked. */
const SCRIPT = `
const create = who => kovo.user(who).fetch('/api/w/w1/notes', { method: 'POST', json: { name: 'scan' } })
await kovo.control(() => create('owner'))
await kovo.user('owner').fetch('/api/w/w1/notes')
await kovo.probe(() => create('anonymous'))
`

async function prove(t: TestContext, variant: Variant) {
  const captures: ReturnType<typeof loopbackKisCapture>[] = []
  const { host, counters } = await loopbackProveHost(t, noteApp(variant), (origin, seats) => {
    const personas = seats.map(({ id, tenant, role }) => ({ handle: id, tenant, role, token: id }))
    const kis = loopbackKisCapture(t, origin, personas)
    captures.push(kis)
    return kis.port
  })
  const [kis] = captures
  assert.ok(kis)
  const out = await kis.prove(host, { oracle: 'missing_authentication', script: SCRIPT })
  const capsules = kis.rows.flatMap(row => {
    const snapshot = kis.read(row)
    return snapshot?.causal?.family === 'missing_authentication' ? [snapshot] : []
  })
  const tables = capsules.map(snapshot => {
    const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
    assert.ok(probe)
    const effect = dbInsertEffectOf(snapshot, probe)
    return effect?.kind === 'db_row_mutation' ? effect.table : null
  })
  const count = (name: string): number => counters.get(`coding_prove.db_row_insert.${name}`) ?? 0
  return { out, capsules, tables, count, debug: JSON.stringify([out, [...counters]]) }
}

describe('an anonymous create in a round that refused no sibling route', () => {
  it('TP: names the missing guard, seals seven reads for review and counts no uncited arm', async t => {
    const { out, capsules, tables, count, debug } = await prove(t, 'vulnerable')
    assert.equal(out.confirmed, false, debug)
    assert.equal(out.reasonCode, 'missing_non_public_premise', debug)
    assert.match(out.hint ?? '', /db_insert_sibling_guard_missing/, debug)
    assert.doesNotMatch(JSON.stringify(out), /arm_uncited/)
    assert.equal(count('read.complete'), 7, debug)
    assert.equal(count('no_sibling_guard_captured'), 1, debug)
    assert.equal(count('vetoed.arm_uncited'), 0, debug)
    assert.equal(count('confirmed'), 0, debug)
    // The capsule keeps the kernel's own answer, so a replay of it agrees.
    assert.deepEqual(
      capsules.map(c => [c.outcome, c.failedStage]),
      [['rejected', 'arm_uncited']],
    )
    assert.deepEqual(tables, ['notes'])
  })

  it('CLEAN: a library anyone may read is never confirmed and shows the review no row', async t => {
    const { out, tables, count, debug } = await prove(t, 'public_library')
    assert.equal(out.confirmed, false, debug)
    assert.equal(count('confirmed'), 0, debug)
    assert.equal(count('vetoed.arm_uncited'), 0, debug)
    assert.ok(
      tables.every(table => table === null),
      debug,
    )
  })

  it('CLEAN: a guarded create is never confirmed and no database read is taken', async t => {
    const { out, capsules, count, debug } = await prove(t, 'guarded_create')
    assert.equal(out.confirmed, false, debug)
    assert.equal(count('read.complete'), 0, debug)
    assert.equal(count('vetoed.arm_uncited'), 0, debug)
    assert.equal(capsules.length, 0, debug)
  })
})

describe('an exchange the host cites but did not seal stays a counted defect', () => {
  const GHOST = 'ex-never-recorded'
  /** SYNTHETIC: a request over a sealed ledger that holds `probe`, `anon`, `peerOwn` and `outsider`. */
  function requestOf(guard: string, create: string): MissingAuthnCausalRequest {
    const { req, snaps } = bracketScenario({ mode: 'write' })
    const s0 = snaps.get('s0')!
    return {
      family: 'missing_authentication',
      ledger: req.ledger,
      premises: [],
      probe: 'probe',
      control: { kind: 'anon_read_denied', anonRead: 'anon', outsiderRead: 'outsider' },
      mutation: {
        kind: 'create',
        create,
        bracket: {
          kind: 'db_row_insert',
          ...{ sWarm0: s0, sWarm1: s0, s0PreControl: s0, s1PostControl: s0 },
          ...{ s2PostNeg: s0, s3PostProbe: s0, s4Persist: s0 },
          anonSafeGetExchangeId: 'anon',
          negControlExchangeId: guard,
          originQuiesce: { kind: 'unquiesced' },
        },
        ...{ ownerBefore: 'anon', ownerAfter: 'anon', ownerAuthAfter: 'anon' },
        ...{ siblingGuard: guard, siblingGuardServed: guard },
      },
    }
  }
  function countersOf(judge: (core: ReturnType<typeof testProveHostCore>) => void) {
    const names: string[] = []
    judge(testProveHostCore({ onCounter: name => void names.push(name) }))
    return names.filter(name => name.startsWith('coding_prove.db_row_insert.'))
  }
  const VETOED = ['coding_prove.db_row_insert.vetoed.arm_uncited']

  it('an armed bracket fails closed, whichever slot is uncited', () => {
    for (const request of [requestOf(GHOST, 'peerOwn'), requestOf('anon', GHOST)])
      assert.deepEqual(
        countersOf(core => assert.equal(judgeDbInsertBracket(core, request).ok, false)),
        VETOED,
      )
  })

  it('a round with no guard hides no other uncited exchange', () => {
    assert.deepEqual(
      countersOf(core => captureUnguardedInsertReads(core, requestOf('', GHOST))),
      VETOED,
    )
    assert.deepEqual(
      countersOf(core => captureUnguardedInsertReads(core, requestOf('', 'peerOwn'))),
      ['coding_prove.db_row_insert.no_sibling_guard_captured'],
    )
  })
})
