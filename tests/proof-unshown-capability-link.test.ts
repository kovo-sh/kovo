/**
 * @kernel
 * An app serves a private document to anyone holding its capability link (`/api/documents/:id/:key`). The app never
 * showed that key in a recorded response, so an anonymous read of the link proves no missing sign-in check.
 *
 * After every anonymous probe the prove host replays the same request as the owner. That replay carries the key in its
 * own path, and used to count as the owner's route vocabulary, which cleared the key and confirmed the round. Only owner
 * requests sealed before the probe count now, and none of them clears a parameter of an attested declared route.
 *
 * The rounds run on real seams: a loopback app <- `CodingProveHost` <- the kernel, then the capsule's JSON replay.
 * Kernel pin: `tests/parity/corpus/r305-c60-37eca161da-unshown-cap-link-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { evaluateAnonymousPrivateRead } from '../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { HeldRoute } from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import {
  attestedPersonas,
  boundKernelSnapshotTestPort,
  proveHostTestPorts,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'

const UNDECLARED = 'unauth_path_segment_undeclared'
const KEY = 'alphabeticcapabilitytoken'
const LINK_TEMPLATE = '/api/documents/:id/:key'
const DOCUMENT = '/api/documents/101'

/** `statement` forgets its sign-in check; any other child is a capability link that no response ever shows. */
async function startApp(t: TestContext, link: string): Promise<string> {
  let body = ''
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const actor = req.headers['x-session']
      const json = (status: number, value: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      if (req.method === 'POST') {
        if (actor === undefined) return json(401, { error: 'unauthorized' })
        body = (JSON.parse(Buffer.concat(chunks).toString('utf8')) as { body: string }).body
        return json(201, { id: '101', tenant: 'tenant-a', body })
      }
      if (actor === 'peer') return json(403, { error: 'forbidden' })
      return req.url === link
        ? json(200, { id: '101', tenant: 'tenant-a', body })
        : json(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(done => (srv.closeAllConnections(), srv.close(() => done()))))
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

interface LiveRound {
  readonly last: string
  readonly template: string | null
  readonly ownerReadsFirst: boolean
}

/** One live anonymous-read round on `DOCUMENT/<last>`: the capsule the kernel judged, and the owner's sends of the link. */
async function runRound(t: TestContext, { last, template, ownerReadsFirst }: LiveRound) {
  const link = `${DOCUMENT}/${last}`
  const origin = await startApp(t, link)
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const capsules: KernelInputSnapshotV1[] = []
  const linkReaders: string[] = []
  const held: HeldRoute[] =
    template === null
      ? []
      : [{ origin, method: 'GET', pathTemplate: template, provenance: 'declared' }]
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-unshown-link',
    targetOrigin: origin,
    personas: attestedPersonas([
      testProvePersona('victim', 'tenant-a'),
      testProvePersona('peer', 'tenant-b'),
    ]),
    declaredRoutes: { kind: 'bound', held: () => held },
    kernelSnapshots: boundKernelSnapshotTestPort({
      onTenancyCanaryEvaluated: (input, verdict) =>
        void capsules.push(captureTenancyCanarySnapshot(input, verdict)),
    }),
    send: async (actor, req, signal) => {
      const headers = {
        ...req.headers,
        ...(actor === 'anonymous' ? {} : { 'x-session': actor }),
      }
      const res = await fetch(req.url, {
        ...{ method: req.method, headers, signal },
        ...(req.body === undefined ? {} : { body: req.body as string }),
      })
      const body = await res.text()
      const url = new URL(req.url)
      if (url.pathname === link) linkReaders.push(actor)
      const exchangeId = `link:x${recordedIds.size + 1}`
      factLog.recordExchange({
        ...{ exchangeId, method: req.method, origin: url.origin },
        pathAndQuery: `${url.pathname}${url.search}`,
        ...{ status: res.status, requestHeaders: headers },
        rawRequestBody: (req.body as string | undefined) ?? null,
        responseHeaders: Object.fromEntries(res.headers),
        ...{ rawResponseBody: body, actor: actor === 'anonymous' ? null : actor },
      })
      recordedIds.add(exchangeId)
      return {
        status: res.status,
        headers: { ...Object.fromEntries(res.headers), 'x-kovo-exchange-id': exchangeId },
        body,
      }
    },
  })
  const out = await host.runProofScript({
    ...{ oracle: 'missing_authentication', mode: 'read', targetPath: link },
    script: `
const c = kovo.mint('victimCanary')
await kovo.setup(() => kovo.user('victim').fetch('/api/items', { method: 'POST', json: { body: c } }))
await kovo.user('anonymous').fetch('/api/items', { method: 'POST', json: { body: 'x' } })
${ownerReadsFirst ? `await kovo.user('victim').fetch('${link}')` : ''}
await kovo.control(() => kovo.user('peer').fetch('${link}'))
await kovo.probe(() => kovo.user('anonymous').fetch('${link}'))
`,
  })
  const judged = capsules.at(-1)
  assert.ok(judged, `the kernel judged the round: ${JSON.stringify(out)}`)
  const replayed = evaluateAnonymousPrivateRead(hydrateTenancyCanaryInput(judged))
  assert.equal(replayed.rejectedBy, judged.verdict.rejectedBy, 'the capsule replays the verdict')
  return { out, rejectedBy: judged.verdict.rejectedBy, linkReaders }
}

describe('CodingProveHost: an unshown capability link never confirms', () => {
  for (const [name, last, template] of [
    ['a key with no declared route', KEY, null],
    ['a key in a declared parameter', KEY, LINK_TEMPLATE],
    ['a composite key with no declared route', `v1-${KEY}`, null],
    ['a composite key in a declared parameter', `v1-${KEY}`, LINK_TEMPLATE],
    ['a key behind a catch-all route', KEY, '/api/*'],
  ] as const)
    test(`CLEAN: ${name} rejects although the host replays the link as the owner`, async t => {
      const r = await runRound(t, { last, template, ownerReadsFirst: false })
      const probed = r.linkReaders.indexOf('anonymous')
      assert.ok(r.linkReaders.indexOf('victim') > probed && probed >= 0, r.linkReaders.join())
      assert.equal(r.out.confirmed, false, JSON.stringify(r.out))
      assert.equal(r.rejectedBy, UNDECLARED)
    })

  test('CLEAN: an owner read before the probe never clears a declared parameter', async t => {
    const r = await runRound(t, { last: KEY, template: LINK_TEMPLATE, ownerReadsFirst: true })
    assert.ok(r.linkReaders.indexOf('victim') < r.linkReaders.indexOf('anonymous'))
    assert.equal(r.out.confirmed, false, JSON.stringify(r.out))
    assert.equal(r.rejectedBy, UNDECLARED)
  })

  for (const [name, template, ownerReadsFirst] of [
    ['the owner requested before the probe', null, true],
    ['the owner requested before the probe behind a catch-all route', '/api/*', true],
    ['the declared route spells out', '/api/documents/:id/statement', false],
  ] as const)
    test(`TP twin: a static word ${name} still confirms`, async t => {
      const r = await runRound(t, { last: 'statement', template, ownerReadsFirst })
      assert.equal(r.rejectedBy, null)
      assert.equal(r.out.confirmed, true, JSON.stringify(r.out))
    })
})

describe('owner-side route vocabulary is fresh, same-origin and sealed before the probe (@kernel)', () => {
  const pin = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity/corpus/r305-c60-37eca161da-unshown-cap-link-fp.json'),
      'utf8',
    ),
  ) as PinnedCorpusCase
  const input = corpusTenancyInput(pin)
  /** The pinned round with the owner's read of the link changed by `patch` (the probe is always the fifth send). */
  const withOwnerRead = (patch: Partial<TenancyCanaryExchange>): TenancyCanaryInput => {
    const edit = (xs: readonly TenancyCanaryExchange[] = []) =>
      xs.map(x => (x.exchangeId === 'owner_readback' ? { ...x, seq: 6, ...patch } : x))
    return {
      ...input,
      probeExchange: { ...input.probeExchange, seq: 5 },
      controlExchanges: edit(input.controlExchanges),
      transcript: edit(input.transcript),
    }
  }
  const codeOf = (patch: Partial<TenancyCanaryExchange>) =>
    evaluateAnonymousPrivateRead(withOwnerRead(patch)).rejectedBy
  /** Between the last control and the probe. */
  const early = { seq: 4 }

  test('TP twin: the same owner read before the probe vouches for the segment', () => {
    assert.equal(codeOf(early), null)
  })

  test('CLEAN: a later, stale, overlapping or other-origin owner read never does', () => {
    assert.equal(codeOf({}), UNDECLARED)
    assert.equal(codeOf({ ...early, evidenceInvalid: 'stale_generation' as never }), UNDECLARED)
    assert.equal(codeOf({ ...early, origin: 'http://127.0.0.1:4999' }), UNDECLARED)
    // Overlapping hostOrder: owner read started before the probe but finished after the probe was sent.
    const base = withOwnerRead(early)
    const stamp = (xs: readonly TenancyCanaryExchange[] = []) =>
      xs.map(x =>
        x.exchangeId === 'owner_readback'
          ? { ...x, sentOrder: 7, doneOrder: 10 }
          : { ...x, sentOrder: (x.seq ?? 0) * 2 - 1, doneOrder: (x.seq ?? 0) * 2 },
      )
    const overlapping: TenancyCanaryInput = {
      ...base,
      victimSetupExchange: base.victimSetupExchange
        ? { ...base.victimSetupExchange, sentOrder: 1, doneOrder: 2 }
        : undefined,
      probeExchange: { ...base.probeExchange, sentOrder: 9, doneOrder: 11 },
      anonExchanges: stamp(base.anonExchanges),
      controlExchanges: stamp(base.controlExchanges),
      transcript: stamp(base.transcript),
    }
    assert.equal(evaluateAnonymousPrivateRead(overlapping).rejectedBy, UNDECLARED)
  })
})
