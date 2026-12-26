/**
 * tsaf-wA2: closed unions across discovery, orchestration and the engine are read exhaustively. Covers the shared
 * `BrokerDenied` classifier, the role-denial ledger's host-order / session custody arms
 * (each vulnerable pair beside its clean twin), the repo-mount reading and the plugin that locks the class. No mocks.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import {
  CLOSED_MODULES,
  invariant,
} from '../scripts/static-invariants/closed-union-exhaustiveness.mts'
import {
  classifyBrokerFailure,
  isBrokerDenied,
} from '../src/server/boundary/transport/broker-denial.ts'
import { BrokerCircuitOpen, BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import {
  LiveRoleDenialLedger,
  type LedgerSession,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { sessionReadingOf } from '../src/server/engine/live-role-denial-alive.ts'
import { resolveV9RepoDir } from '../src/server/engine/multirepo-layout.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import type { Store } from '../src/server/store.ts'
import { backfillRoleDenialLedgerFromPhase0 } from '../src/server/verify/coding-prove/live-role-denial-backfill.ts'

const scratch = mkdtempSync(join(tmpdir(), 'tsaf-wa2-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

describe('shared BrokerDenied classification', () => {
  it('separates a refusal (typed subclasses included), an open circuit and any other failure', () => {
    class SpecificDenial extends BrokerDenied {}
    for (const denial of [new BrokerDenied('no', 'out_of_scope'), new SpecificDenial('no')]) {
      assert.equal(isBrokerDenied(denial), true)
      assert.deepEqual(classifyBrokerFailure(denial), { kind: 'denied', denial })
    }
    const circuit = new BrokerCircuitOpen('https://app.test', 'cooling', 'unsent')
    assert.deepEqual(classifyBrokerFailure(circuit), { kind: 'circuit_open', circuit })
    const lookalike = Object.assign(new Error('no'), { name: 'BrokerDenied' })
    for (const error of [new TypeError('fetch failed'), lookalike, null, 'BrokerDenied'])
      assert.deepEqual(classifyBrokerFailure(error), { kind: 'other', error })
  })
})

const ORIGIN = 'https://app.test'
const JSON_HDR = { 'content-type': 'application/json' }
const attested = (generation: string): LedgerSession => ({ kind: 'attested', generation })
/** Records hops in order; each is dispatched after every earlier one completed and stamped by the host fact log. */
function ledgerOf(hops: readonly Partial<LiveRoleDenialExchange>[]): LiveRoleDenialLedger {
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => [`${k}@example.test`] })
  hops.forEach((hop, i) =>
    ledger.recordExchange({
      exchangeId: `x${i + 1}`,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/reports/7',
      status: 200,
      credKey: 'owner',
      tenant: 'acme',
      dispatchedAfter: ledger.dispatchOrder(),
      hostOrder: { kind: 'fact_log', seq: i + 1 },
      session: attested('g1'),
      requestHeaders: { accept: 'application/json' },
      responseHeaders: JSON_HDR,
      responseBody: '{"id":7,"name":"q3"}',
      ...hop,
    }),
  )
  return ledger
}
const denial = {
  credKey: 'member',
  status: 401,
  responseBody: '{"error":"unauthorized"}',
} as const
const selfRead = {
  credKey: 'member',
  pathAndQuery: '/api/me',
  responseBody: '{"id":"u2","email":"member@example.test"}',
} as const

describe('role-denial ledger custody arms', () => {
  it('sessionReadingOf: expiry outranks a known generation', () => {
    assert.deepEqual(sessionReadingOf(true, 'g1'), { kind: 'expired' })
    assert.deepEqual(sessionReadingOf(false, 'g1'), { kind: 'attested', generation: 'g1' })
    assert.deepEqual(sessionReadingOf(false, null), { kind: 'unattested' })
  })

  it('a 401 under a live attested session pairs; its clean twin under an expired session never does', () => {
    const live = ledgerOf([{}, denial, selfRead])
    assert.equal(live.pairs().length, 1)
    assert.equal(live.pairs()[0]?.kind, 'operation_denial')
    assert.equal(live.pairs()[0]?.memberAliveExchangeId, 'x3')
    const expired = ledgerOf([{}, { ...denial, session: { kind: 'expired' } }, selfRead])
    assert.equal(expired.pairs().length, 0)
  })

  it('an unattested session never backs the liveness of a 401', () => {
    const l = ledgerOf([
      {},
      { ...denial, session: { kind: 'unattested' } },
      { ...selfRead, session: { kind: 'unattested' } },
    ])
    assert.equal(l.pairs()[0]?.memberAliveExchangeId, null)
  })

  it('each member class witnesses its own denial kind', () => {
    const html = { 'content-type': 'text/html' }
    const page = { responseHeaders: html, responseBody: '<main>Reports</main>' }
    const kindOf = (
      owner: Partial<LiveRoleDenialExchange>,
      member: Partial<LiveRoleDenialExchange>,
    ) => ledgerOf([owner, { credKey: 'member', ...member }]).witnesses()[0]?.kind ?? null
    const post = { method: 'POST', requestBody: '{}' }
    assert.equal(kindOf({}, { status: 403, responseBody: '{}' }), 'operation_denial')
    assert.equal(kindOf(page, { ...page, status: 403 }), 'page_denial')
    assert.equal(kindOf(page, { ...page, status: 401 }), 'page_denial')
    const away = { status: 302, responseHeaders: { location: '/home' }, responseBody: '' }
    assert.equal(kindOf(page, away), 'page_denial')
    assert.equal(kindOf(post, { ...post, ...away }), null)
    assert.equal(kindOf(post, { ...post, status: 401, responseBody: '{}' }), null)
    assert.equal(kindOf(post, { ...post, status: 403, responseBody: '{}' }), 'operation_denial')
    assert.equal(kindOf({}, { status: 404, responseBody: '{}' }), 'visibility_not_found')
    assert.equal(kindOf(post, { ...post, status: 500, responseBody: '{}' }), null)
  })

  it('only a fact-log sequenced hop reads as live in the veto transcript', () => {
    const l = ledgerOf([{}, { credKey: null, hostOrder: { kind: 'unsequenced' } }])
    const t = l.sameOriginExchanges(ORIGIN)
    assert.ok(t.kind === 'complete')
    assert.equal(t.exchanges.length, 2)
    assert.deepEqual([...t.backfilled], ['x2'])
  })
})

describe('Phase-0 backfill drop reasons', () => {
  const frame = (persona: string, over: { readonly responseBodyTruncated?: boolean } = {}) => ({
    persona,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/reports/7',
    pathTruncated: false,
    requestHeaders: {},
    rawRequestBody: null,
    requestBodyTruncated: false,
    status: 200,
    responseHeaders: JSON_HDR,
    rawResponseBody: '{"id":7}',
    responseBodyTruncated: false,
    hostExchangeId: `h-${persona}`,
    ...over,
  })
  const run = (f: ReturnType<typeof frame>, fingerprint: string | null) => {
    const ledger = ledgerOf([])
    const outcome = backfillRoleDenialLedgerFromPhase0({
      ledger,
      frames: [f],
      tenantOf: () => 'acme',
      attestationOf: () => ({
        credentialFingerprint: fingerprint,
        authGeneration: 1,
        wireSeq: 1,
      }),
      emit: () => undefined,
    })
    assert.ok(outcome.kind === 'backfilled')
    return { outcome, transcript: ledger.sameOriginExchanges(ORIGIN).kind }
  }
  it('an anonymous frame rides the veto transcript; an unattested or truncated one cuts its origin', () => {
    const anon = run(frame('anon'), 'fp')
    assert.deepEqual(anon.outcome.dropped, { no_principal: 1 })
    assert.deepEqual([anon.outcome.vetoOnly, anon.transcript], [1, 'complete'])
    const unattested = run(frame('owner'), null)
    assert.deepEqual(unattested.outcome.dropped, { fingerprint_unattested: 1 })
    assert.deepEqual([unattested.outcome.vetoOnly, unattested.transcript], [0, 'truncated'])
    const cut = run(frame('owner', { responseBodyTruncated: true }), 'fp')
    assert.deepEqual([cut.outcome.dropped, cut.transcript], [{ truncated: 1 }, 'truncated'])
    const fed = run(frame('owner'), 'fp')
    assert.deepEqual([fed.outcome.fed, fed.transcript], [1, 'complete'])
  })
})

describe('resolveV9RepoDir', () => {
  const at = (directory: unknown) => resolveV9RepoDir({ directory } as Store, 'p1')
  it('a failed read is `unreadable`, never "no repository mounted"', () => {
    assert.deepEqual(at(scratch), { kind: 'none_mounted' })
    assert.equal(at(null).kind, 'unreadable')
    const repo = join(projectReposDir(scratch, 'p1'), 'acme', 'shop')
    mkdirSync(repo, { recursive: true })
    assert.deepEqual(at(scratch), { kind: 'mounted', dir: repo })
  })
})

describe('closed-union-exhaustiveness plugin', () => {
  const violationsOf = (files: Readonly<Record<string, string>>): readonly string[] => {
    const root = mkdtempSync(join(scratch, 'tree-'))
    for (const [rel, text] of Object.entries({ ...invariant.fixtures.clean, ...files })) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return invariant.check(createRepoContext(root))
  }
  const consumer = (body: string) => ({
    'src/server/verify/extra.ts': `import type { Move, Verdict } from '../kernel/move.ts'\n${body}\n`,
  })
  const one = (files: Readonly<Record<string, string>>, message: RegExp) => {
    const found = violationsOf(files)
    assert.equal(found.length, 1, found.join('\n'))
    assert.match(found[0]!, message)
  }

  it('passes the clean tree and names the arm a partial switch drops', () => {
    assert.deepEqual(violationsOf({}), [])
    one(
      consumer(
        "export function f(m: Move) { switch (m.kind) { case 'attach': return 1\n case 'seize': return 2 } }",
      ),
      /extra\.ts:2 partial switch over a closed union \(unnamed: birth\)/,
    )
  })
  it('flags a silent default over a literal union and an indexed discriminant type', () => {
    const cases = "{ case 'pass': return true\n case 'fail': return true\n default: return false }"
    one(consumer(`export function f(v: Verdict) { switch (v) ${cases} }`), /partial switch/)
    one(
      consumer("export function f(k: Move['kind']) { switch (k) { case 'attach': return 1 } }"),
      /unnamed: seize, birth/,
    )
  })
  it('bans `default: return false` in replay decoders even over an untyped record', () => {
    one(
      {
        'src/server/verify/replay/old.ts':
          "export function f(v: any) { switch (v.kind) { case 'attach': return true\n default: return false } }\n",
      },
      /replay decoder: use closedTagOf/,
    )
  })
  it('bans an aliased instanceof BrokerDenied and leaves an open-string switch alone', () => {
    one(
      {
        'src/server/engine/x.ts':
          "import { BrokerDenied as D } from '../boundary/transport/broker-types.ts'\n" +
          'export const f = (e: unknown) => e instanceof D\n',
      },
      /ad-hoc instanceof BrokerDenied/,
    )
    assert.deepEqual(
      violationsOf(
        consumer("export function f(s: string) { switch (s) { case 'pass': return 1 } return 0 }"),
      ),
      [],
    )
  })
  /** A module declaring a union under `rel`, and a reader that drops one of its arms. */
  const partialReaderOf = (rel: string, header: string) => ({
    [rel]: `${header}export type Cause = { readonly kind: 'ended' } | { readonly kind: 'lost' }\n`,
    'src/server/verify/extra.ts':
      `import type { Cause } from '../${rel.slice('src/server/'.length)}'\n` +
      "export function f(c: Cause) { switch (c.kind) { case 'ended': return true\n default: return false } }\n",
  })
  const partial = /extra\.ts:2 partial switch over a closed union \(unnamed: lost\)/
  it('closes a module by its header tag, line or block, above or inside the docblock', () => {
    for (const header of [
      '// @closed-union\n',
      '/** @closed-union */\n',
      '/** Why it ended. */\n// @closed-union\n',
      '/**\n * Why it ended.\n * @closed-union\n */\n',
    ])
      one(partialReaderOf('src/server/engine/cause.ts', header), partial)
  })
  it('closes kernel and replay modules without a tag', () => {
    one(partialReaderOf('src/server/kernel/cause.ts', ''), partial)
    one(partialReaderOf('src/server/verify/replay/cause.ts', ''), partial)
  })
  it('leaves an untagged module open, prose naming the tag included', () => {
    for (const header of ['', '// Not a @closed-union module.\n'])
      assert.deepEqual(violationsOf(partialReaderOf('src/server/engine/cause.ts', header)), [])
  })
  it('flags a tag below the first statement instead of ignoring it', () => {
    one(
      partialReaderOf('src/server/engine/cause.ts', 'export const x = 1\n// @closed-union\n'),
      /cause\.ts @closed-union below the first statement closes nothing/,
    )
  })
})

describe('modules closed by the plugin instead of by a header tag', () => {
  for (const rel of CLOSED_MODULES)
    it(`${rel} exists and carries no tag (a tagged module leaves the list)`, () => {
      const text = readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8')
      assert.doesNotMatch(text, /^\/\/ @closed-union\b/m)
      assert.match(text, /^export (type|const) /m)
    })
})
