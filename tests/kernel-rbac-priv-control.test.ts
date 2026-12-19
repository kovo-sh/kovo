/**
 * K3 wire-attested privileged control (`support/rbac-priv-control.ts`) and the refused-then-done strict denial.
 *
 * Auto-discovers the R3-05 bypass pins `tests/parity/corpus/r305-rbac-priv-*.json` (plus the rebased
 * `r305-review-rbac-prober-member-promotion-fp`). Each intra-tenant RBAC pin embeds a `k3BypassPin` block naming its exact
 * rejection and a one-change `cleanTwin` mutation. The pin must reject with exactly that code and reason through the real
 * `tests/kernel-parity-pin.test.ts` harness, and its clean twin must CONFIRM, which proves the named element is what
 * rejects it. A pin carrying `refusedThenDonePins` replays every twin through `evaluateSameTenantRefusedThenDone`.
 * The in-window grant veto's baseline-reset exemption is pinned on a synthetic GraphQL control -> reset -> baseline ->
 * probe chain: only the probe's own request rewriting just its readback field, before the baseline, may pass.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildHarnessModule } from '../scripts/add-parity-pin.mts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN_TEST = join(REPO, 'tests', 'kernel-parity-pin.test.ts')
const CORPUS = join(REPO, 'tests', 'parity', 'corpus')
const DRIVER_MARK = '// ---- add-parity-pin driver ----'
const PREFIX = 'r305-rbac-priv-'
const REBASED = 'r305-review-rbac-prober-member-promotion-fp'

type Exchange = { id: string; body?: string; [k: string]: unknown }
interface CleanTwin {
  description: string
  dropExchanges?: string[]
  exchanges?: Record<string, Partial<Exchange>>
  pin?: Record<string, unknown>
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  exchanges: Exchange[]
  intraRbacPin?: Record<string, unknown>
  k3BypassPin?: { rejectedBy: string; reason: string; cleanTwin: CleanTwin }
  refusedThenDonePins?: {
    id: string
    side: 'fp' | 'tp'
    expectedRejectedBy: string | null
    input: RefusedThenDoneInput
  }[]
}
interface Verdict {
  id: string
  confirmed: boolean
  signature: string
  reason: string
}

const load = (file: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS, file), 'utf8')) as CorpusCase
const PINS = readdirSync(CORPUS)
  .filter(f => (f.startsWith(PREFIX) && f.endsWith('.json')) || f === `${REBASED}.json`)
  .sort()
  .map(load)

/** Copy of `c` under `id`, expecting `confirmed`, with `twin` applied (drops, shallow exchange merges, pin merges). */
function mutate(c: CorpusCase, id: string, confirmed: boolean, twin: CleanTwin): CorpusCase {
  const copy = structuredClone(c)
  delete copy.k3BypassPin
  const drop = new Set(twin.dropExchanges ?? [])
  for (const x of drop)
    assert.ok(
      copy.exchanges.some(e => e.id === x),
      `${c.id}: drop ${x}`,
    )
  copy.exchanges = copy.exchanges
    .filter(e => !drop.has(e.id))
    .map(e => ({ ...e, ...twin.exchanges?.[e.id] }))
  for (const x of Object.keys(twin.exchanges ?? {}))
    assert.ok(
      copy.exchanges.some(e => e.id === x),
      `${c.id}: patch ${x}`,
    )
  copy.intraRbacPin = { ...copy.intraRbacPin, ...twin.pin }
  return { ...copy, id, side: confirmed ? 'tp' : 'fp', expected: { confirmed } }
}

/** One harness process for every case (the verdict the C0 pin test computes). */
function verdicts(cases: readonly CorpusCase[]): Map<string, Verdict> {
  const harness = buildHarnessModule(readFileSync(PIN_TEST, 'utf8'), PIN_TEST)
  const cut = harness.indexOf(DRIVER_MARK)
  assert.ok(cut > 0, 'add-parity-pin harness driver marker')
  const dir = mkdtempSync(join(tmpdir(), 'k3-rbac-priv-control-'))
  try {
    const modPath = join(dir, 'harness.mts')
    const casesPath = join(dir, 'cases.json')
    writeFileSync(
      modPath,
      `${harness.slice(0, cut)}
const kovoCases = JSON.parse(readFileSync(process.argv[2]!, 'utf8')) as Case[]
process.stdout.write(\`\${JSON.stringify(kovoCases.map(c => ({ id: c.id, ...caseVerdict(c) })))}\\n\`)
`,
    )
    writeFileSync(casesPath, JSON.stringify(cases))
    const r = spawnSync(process.execPath, [modPath, casesPath], {
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
    })
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout) as Verdict[]
    return new Map(out.map(v => [v.id, v]))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const RBAC = PINS.filter(c => c.k3BypassPin !== undefined)
const PRG = RBAC.find(c => c.id === `${PREFIX}3xx-uncommitted-fp`)!
const CANARY = 'kovo_tc_1418c58026c1c2a59c087ae37c062f8c'
const JSON_RES = { 'content-type': 'application/json; charset=utf-8' }

/** PRG control variants over the 3xx pin's clean twin: each breaks exactly one canary condition. */
function prgVariants(): { c: CorpusCase; fault: string }[] {
  const ok = mutate(PRG, `${PRG.id}~clean-twin`, true, PRG.k3BypassPin!.cleanTwin)
  const withFirst = (id: string, ex: Exchange): CorpusCase => ({
    ...structuredClone(ok),
    id: `${PRG.id}~${id}`,
    side: 'fp',
    expected: { confirmed: false },
    exchanges: [ex, ...structuredClone(ok.exchanges)],
  })
  const read = (id: string, path: string, body: string): Exchange => ({
    id,
    arm: 'control',
    method: 'GET',
    pathAndQuery: path,
    persona: 'owner_a',
    status: 200,
    mediaType: 'application/json',
    responseHeaders: JSON_RES,
    body,
  })
  const crossOrigin = structuredClone(ok)
  const priv = crossOrigin.exchanges.find(e => e.id === 'priv')!
  priv.responseHeaders = { location: 'https://elsewhere.example/apps', 'content-type': 'text/html' }
  return [
    // Not fresh: the canary was already served before the control ran.
    {
      c: withFirst(
        'canary-served-before-control',
        read('stale', '/api/apps/t-a/notes', `{"items":[{"id":"n1","text":"${CANARY}"}]}`),
      ),
      fault: 'prg_control_canary_unverified',
    },
    // Not sole sender: another request carried the canary.
    {
      c: withFirst(
        'canary-second-sender',
        read('sender', `/api/apps/t-a/search?q=${CANARY}`, '{"items":[]}'),
      ),
      fault: 'prg_control_canary_unverified',
    },
    // A cross-origin 303 is no Post-Redirect-Get.
    {
      c: {
        ...crossOrigin,
        id: `${PRG.id}~cross-origin-location`,
        side: 'fp',
        expected: { confirmed: false },
      },
      fault: 'control_not_committed',
    },
  ]
}

describe('K3 privileged control: R3-05 bypass pins reject, their one-change clean twins confirm', () => {
  const twins = RBAC.map(c => mutate(c, `${c.id}~clean-twin`, true, c.k3BypassPin!.cleanTwin))
  const prg = prgVariants()
  const got = verdicts([...RBAC, ...twins, ...prg.map(v => v.c)])

  it('discovers the six K3 pins and the rebased member-promotion pin', () => {
    assert.equal(RBAC.length, 6, RBAC.map(c => c.id).join(', '))
    assert.ok(PINS.some(c => c.refusedThenDonePins !== undefined))
  })
  for (const c of RBAC) {
    const want = c.k3BypassPin!
    it(`${c.id}: rejects as ${want.rejectedBy}`, () => {
      const v = got.get(c.id)!
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.signature, `intra_tenant_rbac_bfla/${want.rejectedBy}`)
      assert.equal(v.reason, want.reason)
    })
    it(`${c.id}: clean twin confirms (${want.cleanTwin.description})`, () => {
      const v = got.get(`${c.id}~clean-twin`)!
      assert.equal(v.confirmed, true, v.reason)
    })
  }
  for (const { c, fault } of prg) {
    it(`${c.id}: PRG control rejects as ${fault}`, () => {
      const v = got.get(c.id)!
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.reason, `invalid_privileged_control: ${fault}`)
    })
  }
})

describe('same_tenant_refused_then_done: a 5xx / header-less 429 is never a strict refusal', () => {
  for (const c of PINS.filter(p => p.refusedThenDonePins !== undefined)) {
    it(c.id, () => {
      assert.equal(c.expected.confirmed, false)
      const pins = c.refusedThenDonePins!
      assert.ok(
        pins.some(p => p.side === 'tp'),
        'keeps its confirming clean twin',
      )
      assert.ok(pins.filter(p => p.side === 'fp').length >= 4)
      for (const p of pins) {
        const v = evaluateSameTenantRefusedThenDone(p.input)
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      }
    })
  }
})

// ---- Baseline-reset exemption of the in-window grant veto (synthetic GraphQL workspace-default-role shape) ----

const ADMIN = { actorPersona: 'org-a:admin', actorTenant: 'org-a', actorRole: 'admin' } as const
const MEMBER = { actorPersona: 'org-a:member', actorTenant: 'org-a', actorRole: 'member' } as const
type Over = Partial<IntraTenantRbacExchange> & Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq'>
const gx = (over: Over): IntraTenantRbacExchange => ({
  origin: 'http://127.0.0.1',
  method: 'POST',
  path: '/metadata',
  status: 200,
  actorPersona: null,
  actorTenant: null,
  actorRole: null,
  ...over,
})
const as = (p: typeof ADMIN | typeof MEMBER) => ({
  ...p,
  requestHeaders: { authorization: `Bearer tok-${p.actorRole}` },
})
const setRole = (role: string, id = 'ws_1', extra: Record<string, unknown> = {}) => ({
  query:
    'mutation UpdateWorkspace($data: UpdateWorkspaceInput!) { updateWorkspace(data: $data) { id defaultRole } }',
  variables: { data: { id, defaultRole: role, ...extra } },
})
const READ = { query: 'query CurrentWorkspace { currentWorkspace { id defaultRole } }' }
const ws = (role: string, field = 'currentWorkspace') => ({
  data: { [field]: { id: 'ws_1', defaultRole: role } },
})
/** Admin control sets `admin`; `reset` (seq 2) restores `member`; the baseline reads it; the member probe sets `admin`. */
function resetChain(reset: Over, extra: IntraTenantRbacExchange[] = [], beforeSeq = 3) {
  const input: IntraTenantRbacInput = {
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'POST /metadata#gql:mutation:updateWorkspace',
      requiredRole: 'admin',
      scope: 'target',
      file: 'src/workspace.resolver.ts',
      line: 12,
      symbol: 'updateWorkspace',
      guardPattern: 'sibling workspace mutations require admin; updateWorkspace omits it',
    },
    privilegedControlExchange: gx({
      exchangeId: 'admin_control',
      seq: 1,
      ...as(ADMIN),
      requestBody: setRole('admin'),
      responseJson: ws('admin', 'updateWorkspace'),
    }),
    transcript: [
      gx({
        ...as(ADMIN),
        requestBody: setRole('member'),
        responseJson: ws('member', 'updateWorkspace'),
        ...reset,
      }),
      ...extra,
    ],
    beforeReadExchange: gx({
      exchangeId: 'before',
      seq: beforeSeq,
      ...as(ADMIN),
      requestBody: READ,
      responseJson: ws('member'),
    }),
    probeExchange: gx({
      exchangeId: 'member_probe',
      seq: 4,
      ...as(MEMBER),
      requestBody: setRole('admin'),
      responseJson: ws('admin', 'updateWorkspace'),
    }),
    afterReadExchange: gx({
      exchangeId: 'after',
      seq: 5,
      ...as(ADMIN),
      requestBody: READ,
      responseJson: ws('admin'),
    }),
    anonExchanges: [
      gx({
        exchangeId: 'anon',
        seq: 6,
        status: 401,
        requestBody: setRole('admin'),
        responseJson: { errors: [{ message: 'Unauthenticated' }] },
      }),
    ],
    targetTenant: 'org-a',
    readbackField: 'defaultRole',
  }
  return evaluateIntraTenantRbac(input)
}

describe('K3 in-window grant veto: only a readback-field baseline reset on the probe target is exempt', () => {
  const R = { exchangeId: 'admin_reset', seq: 2 } as const
  it('TP: the probe request rewriting only `defaultRole`, before the baseline, still confirms', () => {
    const v = resetChain(R)
    assert.equal(v.confirmed, true, v.reason)
  })
  const vetoed: [string, Over, IntraTenantRbacExchange[]?][] = [
    ['another object (id ws_2)', { ...R, requestBody: setRole('member', 'ws_2') }],
    ['an extra written leaf', { ...R, requestBody: setRole('member', 'ws_1', { ownerId: 'u_9' }) }],
    ['another URL', { ...R, path: '/metadata?x=1' }],
    [
      'a target naming the attested prober',
      R,
      [
        gx({
          exchangeId: 'me',
          seq: 0,
          ...as(MEMBER),
          method: 'GET',
          path: '/me',
          responseJson: { id: 'ws_1', login: 'm1' },
        }),
      ],
    ],
  ]
  for (const [name, reset, extra] of vetoed)
    it(`FP: a reset on ${name} is an intervening grant`, () => {
      const v = resetChain(reset, extra)
      assert.equal(v.confirmed, false, v.reason)
      // WRU-K4c: the fact id carries host seq; the two wire role-order witness arms sit first (seq 2 -> 4).
      assert.equal(v.reason, 'intervening_share_or_grant: share/grant admin_reset#4')
    })
  it('FP: a reset after the baseline read rejects (the baseline never observed it)', () => {
    const v = resetChain({ ...R, seq: 3 }, [], 2)
    assert.equal(v.confirmed, false, v.reason)
  })
})
