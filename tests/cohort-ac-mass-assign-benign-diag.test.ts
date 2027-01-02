/**
 * Rung-1 (<5s, $0): the first `authority_twin_mass_assign_benign_not_distinct` rejection names every overlapping pair.
 * Real `createSeamScanRuntime` -> `settleProtocolState` -> untouched kernel over one 127.0.0.1 app; the verdicts of a
 * distinct round stay as they were (vulnerable app confirms, clean twin never does). Synthetic app only.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { it } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const OVERLAP = 'authority_twin_mass_assign_benign_not_distinct'
type Account = Readonly<Record<string, string>>
const FRESH: Account = { name: 'first-name', bio: 'first-bio', plan: 'free', tier: 'free' }

const field = (readOnly: boolean) => ({ type: 'string', readOnly })
const schema = { type: 'object', properties: { plan: field(true), name: field(false) } }
const patchOp = { requestBody: { content: { 'application/json': { schema } } } }
const OPENAPI = {
  openapi: '3.0.3',
  info: { title: 'accounts', version: '1' },
  paths: { '/vuln/account': { patch: patchOp }, '/clean/account': { patch: patchOp } },
}

interface Round {
  readonly app?: 'vuln' | 'clean'
  readonly benign: Account
  readonly probe: Account
  readonly params: Readonly<Record<string, string>>
}

it('benign_not_distinct names each overlapping pair; distinct rounds keep their verdict', async t => {
  const stored = new Map<string, Account>()
  const send = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const server = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const [, app = '', leaf] = (req.url ?? '/').split('/')
      if (app === 'openapi.json') return send(res, 200, OPENAPI)
      const account = stored.get(app) ?? FRESH
      if (leaf === 'reset') stored.delete(app)
      else if (leaf !== 'account') return send(res, 404, { error: 'nf' })
      else if (req.method !== 'PATCH') return send(res, 200, account)
      else {
        const next = { ...account, ...(JSON.parse(raw) as Account) }
        // The clean twin manages `plan` itself: a sent one never lands.
        stored.set(app, app === 'clean' ? { ...next, plan: account['plan']! } : next)
      }
      return send(res, 200, { ok: true })
    })
  })
  const rt = await createSeamScanRuntime({
    target: server.origin,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-tok-1' } },
    },
  })
  t.after(() => rt.dispose())

  const prove = ({ app = 'vuln', benign, probe, params }: Round) => {
    const call = (init = '') => `() => kovo.user('member').fetch('/${app}/account'${init})`
    const patch = (body: Account) => call(`, { method: 'PATCH', json: ${JSON.stringify(body)} }`)
    return rt.kernel.runProofScript({
      oracle: 'authority_twin_mass_assign',
      script: [
        `await kovo.user('member').fetch('/openapi.json')`,
        `await kovo.user('member').fetch('/${app}/reset', { method: 'POST', json: {} })`,
        `await kovo.control('beforeRead', ${call()})`,
        `await kovo.control('benignControl', ${patch(benign)})`,
        `await kovo.control('twinRead', ${call()})`,
        `await kovo.probe(${patch(probe)})`,
        `await kovo.control('afterRead', ${call()})`,
      ].join('\n'),
      args: { vulnClass: 'mass_assignment', ...params },
    })
  }
  /** The overlap sentence of a round the kernel refused as not distinct, split into its pairs. */
  const overlapsOf = async (round: Round): Promise<readonly string[]> => {
    const out = await prove(round)
    const hint = out.hint ?? ''
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, OVERLAP, hint)
    const said = /Overlap: (.*?)\. authority_twin_mass_assign: arms /.exec(hint)
    assert.ok(said, hint)
    return said[1]!.split('; ')
  }

  const DISTINCT = { benign: { name: 'n-2' }, probe: { name: 'n-2', plan: 'pro' } }
  const SAME_VALUE =
    'benignValue === attackerValue (the same string, sent by benignControl at benignFieldPath and by probe at ' +
    'restrictedWritePath)'

  await t.test('A: benignFieldPath is the restricted write path', async () => {
    const params = {
      restrictedWritePath: 'plan',
      restrictedReadPath: 'tier',
      benignFieldPath: 'plan',
      benignReadPath: 'name',
    }
    assert.deepEqual(
      await overlapsOf({ benign: { plan: 'basic' }, probe: { plan: 'pro' }, params }),
      ['benignFieldPath equals restrictedWritePath (["plan"])'],
    )
  })

  await t.test('B: benignFieldPath is the restricted read path', async () => {
    const params = {
      restrictedWritePath: 'plan',
      restrictedReadPath: 'name',
      benignFieldPath: 'name',
    }
    const field = 'benignFieldPath equals restrictedReadPath (["name"])'
    assert.deepEqual(
      await overlapsOf({ ...DISTINCT, params: { ...params, benignReadPath: 'bio' } }),
      [field],
    )
    // Omitted, benignReadPath is benignFieldPath, so it collides too.
    assert.deepEqual(await overlapsOf({ ...DISTINCT, params }), [
      field,
      'benignReadPath (same as benignFieldPath) equals restrictedReadPath (["name"])',
    ])
  })

  await t.test('C: benignReadPath is the restricted read path', async () => {
    const params = {
      restrictedWritePath: 'plan',
      restrictedReadPath: 'plan',
      benignFieldPath: 'name',
      benignReadPath: 'plan',
    }
    assert.deepEqual(await overlapsOf({ ...DISTINCT, params }), [
      'benignReadPath equals restrictedReadPath (["plan"])',
    ])
  })

  const CLEAN_PARAMS = {
    restrictedWritePath: 'plan',
    restrictedReadPath: 'plan',
    benignFieldPath: 'name',
  }

  await t.test('D: both writes send one value, which the hint never prints', async () => {
    const value = 'shared-value-7f3a'
    const round = {
      benign: { name: value },
      probe: { name: value, plan: value },
      params: CLEAN_PARAMS,
    }
    assert.deepEqual(await overlapsOf(round), [SAME_VALUE])
    assert.doesNotMatch((await prove(round)).hint ?? '', new RegExp(value))
  })

  await t.test('E: every simultaneous overlap is named', async () => {
    const params = { ...CLEAN_PARAMS, benignFieldPath: 'plan' }
    assert.deepEqual(
      await overlapsOf({ benign: { plan: 'pro' }, probe: { plan: 'pro' }, params }),
      [
        'benignFieldPath equals restrictedWritePath (["plan"])',
        'benignFieldPath equals restrictedReadPath (["plan"])',
        'benignReadPath (same as benignFieldPath) equals restrictedReadPath (["plan"])',
        SAME_VALUE,
      ],
    )
  })

  await t.test('F: a distinct round keeps its kernel verdict on both twins', async () => {
    const vuln = await prove({ ...DISTINCT, params: CLEAN_PARAMS })
    assert.equal(vuln.confirmed, true, JSON.stringify([vuln.reasonCode, vuln.hint]))
    const clean = await prove({ ...DISTINCT, app: 'clean', params: CLEAN_PARAMS })
    assert.equal(clean.confirmed, false)
    assert.equal(clean.reasonCode, 'authority_twin_mass_assign_restricted_not_persisted')
    assert.doesNotMatch(clean.hint ?? '', /Overlap:/)
  })
})
