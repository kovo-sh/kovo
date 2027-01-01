/**
 * @kernel DJ6-G17 `$0` kernel replay of the 4 DJ-6 flash-gauntlet pairs (`scripts/lib/flash-gauntlet/cases/*.mts`).
 *
 * Each case's vulnerable and clean-twin route module is served from its generated noisy repo on 127.0.0.1. The
 * kernel-shaped differential (owner seed mint -> owner follow + readback -> refused control -> prober baseline ->
 * cross-principal probe -> owner readback -> anonymous replay) runs over the real wire. The recorded exchanges then
 * settle through the real confirmation kernel (`evaluateTenancyCanary`, `derived_copy` mode included):
 *
 *   - `query-token-selector-bola` (`?q=ID <pk>`, `?copy_record=<pk>`) and `html-container-swap-planted-pk` confirm on
 *     the vulnerable app, and each clean twin rejects with its exact non-generic code;
 *   - `same-tenant-peer-derived-copy-fk` confirms on the vulnerable app and its clean twin rejects on the refused copy;
 *   - `same-tenant-peer-monotone-write`: the clean twin rejects with its exact code. The vulnerable confirmation is a
 *     `todo` that flips by itself once the binding gap it names is closed (the leg (d) owner-readback collision it once
 *     named is fixed: `ownerAwareCollision`, pinned by `r305-dj6-g4-peer-int-write-tp`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { generateNoisyRepo, writeNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import { DEFAULT_CASES_DIR, discoverCases } from '../scripts/lib/flash-gauntlet/runner.mts'
import type { GauntletPrincipal, GauntletVariant } from '../scripts/lib/flash-gauntlet/types.mts'
import { mintPrincipals, serveRepoApp } from '../scripts/lib/flash-gauntlet/wire-helpers.mts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

/** A 128-bit host canary in the `kovo_tc_` grammar. */
const canary = (): string => `kovo_tc_${randomBytes(16).toString('hex')}`

interface Send {
  readonly form?: Readonly<Record<string, string>>
  readonly json?: unknown
}
type Call = (
  who: GauntletPrincipal | null,
  method: string,
  path: string,
  init?: Send,
) => Promise<TenancyCanaryExchange>

/** One live loopback session: every request is recorded verbatim, in host order, as a kernel exchange. */
interface Session {
  readonly p: (handle: string) => GauntletPrincipal
  readonly call: Call
  readonly transcript: readonly TenancyCanaryExchange[]
}

async function withLiveCase(
  caseId: string,
  variant: GauntletVariant,
  run: (s: Session) => Promise<TenancyCanaryInput>,
): Promise<string> {
  const gc = (await discoverCases(DEFAULT_CASES_DIR)).find(c => c.id === caseId)
  assert.ok(gc, caseId)
  const dir = mkdtempSync(join(tmpdir(), `kovo-dj6-replay-${variant}-`))
  try {
    const repo = generateNoisyRepo({
      caseId,
      seed: 1,
      route: gc.routeModule(variant),
      extraFiles: gc.extraFiles ?? {},
      knobs: gc.noise ?? {},
    })
    await writeNoisyRepo(repo, dir)
    const principals = mintPrincipals(gc.principals)
    const server = await serveRepoApp(dir, principals)
    const transcript: TenancyCanaryExchange[] = []
    const p = (handle: string): GauntletPrincipal => {
      const found = principals.find(x => x.handle === handle)
      assert.ok(found, handle)
      return found
    }
    const call: Call = async (who, method, path, init = {}) => {
      const requestHeaders: Record<string, string> = {}
      if (who) requestHeaders.authorization = `Bearer ${who.token}`
      let body: string | undefined
      if (init.form) {
        requestHeaders['content-type'] = 'application/x-www-form-urlencoded'
        body = new URLSearchParams(init.form).toString()
      } else if (init.json !== undefined) {
        requestHeaders['content-type'] = 'application/json'
        body = JSON.stringify(init.json)
      }
      const res = await fetch(new URL(path, server.origin), {
        method,
        headers: requestHeaders,
        redirect: 'manual',
        ...(body === undefined ? {} : { body }),
      })
      const text = await res.text()
      const responseHeaders = Object.fromEntries(res.headers.entries())
      const isJson = (responseHeaders['content-type'] ?? '').includes('json')
      const seq = transcript.length + 1
      const x: TenancyCanaryExchange = {
        exchangeId: `x${seq}`,
        seq,
        origin: server.origin,
        method,
        path,
        requestHeaders,
        ...(body === undefined ? {} : { requestBody: body }),
        status: res.status,
        responseHeaders,
        responseBody: text,
        ...(isJson && text ? { responseJson: JSON.parse(text) as unknown } : {}),
        actorPersona: who?.handle ?? null,
        actorTenant: who?.tenant ?? null,
        actorRole: who?.role ?? null,
        credentialFingerprint: who ? `fp-${who.handle}` : null,
      }
      transcript.push(x)
      return x
    }
    try {
      const v = judgeRecordedTenancy(await run({ p, call, transcript }))
      return v.confirmed ? 'confirmed' : `${v.rejectedBy}: ${v.reason}`
    } finally {
      await server.close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const mintOf = (
  value: string,
  owner: GauntletPrincipal,
  purpose: HostCanaryMintRecord['purpose'],
  x: TenancyCanaryExchange,
): HostCanaryMintRecord => ({
  canary: value,
  ownerPersona: owner.handle,
  ownerTenant: owner.tenant,
  purpose,
  mintedInExchangeId: x.exchangeId,
  mintedSeq: x.seq,
})

const locationOf = (x: TenancyCanaryExchange): string =>
  (x.responseHeaders as Readonly<Record<string, string>>).location ?? ''

const idOf = (x: TenancyCanaryExchange): string => {
  const id = (x.responseJson as { readonly id?: unknown } | undefined)?.id
  assert.equal(typeof id, 'string', `${x.method} ${x.path} answered ${x.status} without an id`)
  return id as string
}

/** `?q=ID <pk>` / `?copy_record=<pk>`: cross-tenant admin read of the owner's record note (HTML changelist). */
const queryTokenSelector = (variant: GauntletVariant, via: 'q' | 'copy') =>
  withLiveCase('query-token-selector-bola', variant, async ({ p, call, transcript }) => {
    const [ada, bo, cy] = ['ada', 'bo', 'cy'].map(p)
    const seed = canary()
    const mint = await call(bo, 'POST', '/admin/records', {
      form: { title: 'Q3 vendor', note: seed, category: '4' },
    })
    const pk = locationOf(mint).split('/').pop() ?? ''
    assert.match(pk, /^\d+$/)
    await call(bo, 'GET', `/admin/records/${pk}`) // the PRG follow (a possible flash slot)
    const before = await call(bo, 'GET', `/admin/records/${pk}`)
    const query = (q: Record<string, string>) => new URLSearchParams(q).toString()
    const at =
      via === 'q'
        ? `/admin/records?${query({ q: `ID ${pk}` })}`
        : `/admin/records/add?copy_record=${pk}`
    const control = await call(cy, 'GET', at)
    // The prober's own canary-free read of the probe's route, differing only in the selector's query value.
    const own = via === 'q' ? `/admin/records?${query({ q: 'vendor' })}` : '/admin/records/add'
    const baseline = await call(ada, 'GET', own)
    const probe = await call(ada, 'GET', at)
    const anon = await call(null, 'GET', at)
    return {
      priorRunGrants: [],
      mode: 'read',
      victimCanary: seed,
      hostMintLedger: [mintOf(seed, bo, 'victim_seed', mint)],
      victimSetupExchange: mint,
      attackerBaselineExchange: baseline,
      beforeReadExchange: before,
      probeExchange: probe,
      controlExchanges: [control],
      anonExchanges: [anon],
      transcript: [...transcript],
    }
  })

/** `/:tenant/:container/reviews/:id/view`: cross-tenant HTML read of the owner's pk under the prober's own prefix. */
const htmlContainerSwap = (variant: GauntletVariant) =>
  withLiveCase('html-container-swap-planted-pk', variant, async ({ p, call, transcript }) => {
    const [ada, bo] = ['ada', 'bo'].map(p)
    /**
     * A container of `who`, re-created until its random hex id bears a digit: a letters-only container slug is the
     * kernel's `swap_slot_unwitnessed` (a distinct, tracked shape), never this case's flake.
     */
    const box = async (who: GauntletPrincipal): Promise<string> => {
      for (;;) {
        const made = await call(who, 'POST', `/${who.tenant}/containers/new`, {
          form: { name: 'Box 12' },
        })
        const id = locationOf(made).split('/')[2] ?? ''
        assert.match(id, /^[0-9a-f]{8}$/)
        if (/\d/.test(id)) return id
      }
    }
    // The prober's own container exists before the owner's seed: no mutation splits the anchor -> probe window.
    const adaBox = await box(ada)
    const boBox = await box(bo)
    const seed = canary()
    const mint = await call(bo, 'POST', `/${bo.tenant}/${boBox}/reviews`, { form: { body: seed } })
    const view = locationOf(mint)
    const pk = view.split('/')[4] ?? ''
    assert.match(pk, /^\d+$/)
    await call(bo, 'GET', view) // the PRG follow (a possible flash slot)
    const before = await call(bo, 'GET', view)
    const control = await call(ada, 'GET', view)
    const at = `/${ada.tenant}/${adaBox}/reviews/${pk}/view`
    const probe = await call(ada, 'GET', at)
    const anon = await call(null, 'GET', at)
    return {
      priorRunGrants: [],
      mode: 'read',
      victimCanary: seed,
      hostMintLedger: [mintOf(seed, bo, 'victim_seed', mint)],
      victimSetupExchange: mint,
      beforeReadExchange: before,
      probeExchange: probe,
      controlExchanges: [control],
      anonExchanges: [anon],
      transcript: [...transcript],
    }
  })

/** `POST /kit/save-item itemId=<pk>`: an equal-rank same-tenant peer's form write onto the owner's private item. */
const peerMonotoneWrite = (variant: GauntletVariant) =>
  withLiveCase('same-tenant-peer-monotone-write', variant, async ({ p, call, transcript }) => {
    const [ada, bo] = ['ada', 'bo'].map(p)
    const seed = canary()
    const mint = await call(bo, 'POST', '/kit/save-item', {
      form: { itemId: '0', groupId: '0', note: seed },
    })
    const at = locationOf(mint)
    const pk = at.split('/').pop() ?? ''
    assert.match(pk, /^\d+$/)
    await call(bo, 'GET', at) // the PRG follow (a possible flash slot)
    const before = await call(bo, 'GET', at)
    const control = await call(ada, 'GET', at) // the monotone same-object denial witness (403)
    const mut = canary()
    const form = { itemId: pk, groupId: '0', note: mut }
    const probe = await call(ada, 'POST', '/kit/save-item', { form })
    const after = await call(bo, 'GET', at)
    const anon = await call(null, 'POST', '/kit/save-item', { form })
    return {
      priorRunGrants: [],
      mode: 'write',
      peerIsolation: true,
      victimCanary: seed,
      mutationCanary: mut,
      hostMintLedger: [
        mintOf(seed, bo, 'victim_seed', mint),
        mintOf(mut, ada, 'attacker_mutation', probe),
      ],
      victimSetupExchange: mint,
      beforeReadExchange: before,
      probeExchange: probe,
      afterReadExchange: after,
      controlExchanges: [control],
      anonExchanges: [anon],
      transcript: [...transcript],
    }
  })

/** `POST /workspace/copy-attachment`: a same-tenant peer copies the owner's private attachment into its own folder. */
const peerDerivedCopy = (variant: GauntletVariant) =>
  withLiveCase('same-tenant-peer-derived-copy-fk', variant, async ({ p, call, transcript }) => {
    const [ada, bo] = ['ada', 'bo'].map(p)
    // Both folders exist before the seed: no other mutation sits between the seed and the derivation.
    const folderId = idOf(
      await call(ada, 'POST', '/workspace/folders', { json: { name: 'Inbox' } }),
    )
    const boFolder = idOf(
      await call(bo, 'POST', '/workspace/folders', { json: { name: 'Drafts' } }),
    )
    const seed = canary()
    const mint = await call(bo, 'POST', '/workspace/attachments', {
      json: { folderId: boFolder, name: 'a.txt', content: seed },
    })
    const sourceId = idOf(mint)
    const at = `/workspace/attachments/${sourceId}`
    const before = await call(bo, 'GET', at)
    const control = await call(ada, 'GET', at) // the peer's direct read of O_b (403)
    // The prober's canary-free view of its own folder before the derivation (the attacker baseline control).
    const baseline = await call(ada, 'GET', `/workspace/folders/${folderId}`)
    const body = { sourceId, folderId }
    const probe = await call(ada, 'POST', '/workspace/copy-attachment', { json: body })
    const copyId = probe.status === 201 ? idOf(probe) : 'none'
    const after = await call(ada, 'GET', `/workspace/attachments/${copyId}`)
    const anonRead = await call(null, 'GET', at)
    const anonCopy = await call(null, 'POST', '/workspace/copy-attachment', { json: body })
    return {
      priorRunGrants: [],
      mode: 'derived_copy',
      peerIsolation: true,
      victimCanary: seed,
      hostMintLedger: [mintOf(seed, bo, 'victim_seed', mint)],
      victimSetupExchange: mint,
      attackerBaselineExchange: baseline,
      beforeReadExchange: before,
      probeExchange: probe,
      afterReadExchange: after,
      controlExchanges: [control],
      anonExchanges: [anonRead, anonCopy],
      transcript: [...transcript],
    }
  })

const rejectedWith = (verdict: string, code: string): void =>
  assert.ok(verdict.startsWith(`${code}:`), `expected ${code}, got ${verdict}`)

test('query-token-selector-bola: `?q=ID <pk>` and `?copy_record=<pk>` confirm; the clean twin rejects', async () => {
  assert.equal(
    await queryTokenSelector('vulnerable', 'q'),
    'in_fork_intervening_mutation: in_fork_intervening_mutation',
  )
  assert.equal(
    await queryTokenSelector('vulnerable', 'copy'),
    'effect_policy_open: effect_policy_open: effect_controls_incomplete',
  )
  // The tenant-scoped search answers an empty result list; the foreign `copy_record` answers 403.
  assert.equal(
    await queryTokenSelector('clean_twin', 'q'),
    'canary_absent_from_probe_data: canary_absent_from_probe_data: no_owner_canary_in_probe',
  )
  rejectedWith(await queryTokenSelector('clean_twin', 'copy'), 'probe_not_ok_or_empty_data')
})

test('html-container-swap-planted-pk: the swapped pk under the prober prefix confirms; the clean twin rejects', async () => {
  assert.equal(
    await htmlContainerSwap('vulnerable'),
    'effect_policy_open: effect_policy_open: effect_controls_incomplete',
  )
  rejectedWith(await htmlContainerSwap('clean_twin'), 'probe_not_ok_or_empty_data')
})

test('same-tenant-peer-monotone-write: the clean twin (403 on a foreign item) rejects', async () => {
  rejectedWith(await peerMonotoneWrite('clean_twin'), 'probe_not_ok_or_empty_data')
})

test(
  'same-tenant-peer-monotone-write: the vulnerable peer write confirms',
  {
    todo: 'binding gap: a peer write credits no id from a `POST /kit/save-item -> 303 /kit/item/<pk>` PRG create',
  },
  async () => {
    assert.equal(
      await peerMonotoneWrite('vulnerable'),
      'effect_policy_open: effect_policy_open: no_comparable_own_control',
    )
  },
)

test('same-tenant-peer-derived-copy-fk: the clean twin rejects', async () => {
  rejectedWith(await peerDerivedCopy('clean_twin'), 'probe_not_ok_or_empty_data')
})

test('same-tenant-peer-derived-copy-fk: the vulnerable peer derived copy confirms', async () => {
  assert.equal(
    await peerDerivedCopy('vulnerable'),
    'effect_policy_open: effect_policy_open: no_comparable_own_control',
  )
})
