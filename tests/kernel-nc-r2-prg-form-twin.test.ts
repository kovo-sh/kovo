/**
 * @kernel NC-R2 (R3-05 lane): PRG (`303`) form-`POST` disposable-twin privileged control for a destructive intra-tenant
 * RBAC probe (corpus case `tests/parity/corpus/nc-r2-prg-form-twin-no-disposal-readback-fp.json`).
 *
 * A form `POST` attests no disposal by its method, so the twin control credits only when the custody before-read,
 * mirrored onto the twin (only the id slot swapped), answers a wire not-found strictly between the control and the probe
 * over a mutation-quiet window. The clean twin confirms; every variant that drops or weakens that witness rejects.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const O = 'http://127.0.0.1'
const T = '5f0c2a9e-3b1d-4c7a-9e2f-8a6b1d0c4e7f'
const W = 'c3e8b4d1-7a2f-4e9c-b5d0-2f1a8c6e9b3d'
type Who = 'admin' | 'member' | 'anon'
const PERSONA: Readonly<Record<Who, Partial<Ex>>> = {
  admin: {
    actorPersona: 'org-a:admin',
    actorTenant: 'org-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-admin',
    requestHeaders: { cookie: 'sid=ncr2-admin' },
  },
  member: {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { cookie: 'sid=ncr2-member' },
  },
  anon: { actorPersona: null, actorTenant: null, actorRole: null },
}

const FORM = { 'content-type': 'application/x-www-form-urlencoded' }

function json(
  id: string,
  seq: number,
  who: Who,
  method: string,
  path: string,
  status: number,
  body: unknown,
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: O,
    method,
    path,
    status,
    ...PERSONA[who],
    responseHeaders: { 'content-type': 'application/json' },
    responseJson: body,
    responseBody: JSON.stringify(body),
  } as Ex
}

/** A PRG form `POST` (empty form body) answered `303` to `location`. */
function form(id: string, seq: number, who: Who, path: string, location: string): Ex {
  const p = PERSONA[who]
  return {
    exchangeId: id,
    seq,
    origin: O,
    method: 'POST',
    path,
    status: 303,
    ...p,
    requestHeaders: { ...(p.requestHeaders ?? {}), ...FORM },
    requestBody: '',
    responseHeaders: { location, 'content-type': 'text/html; charset=utf-8' },
    responseBody: '',
  } as Ex
}

const del = (id: string) => `/docs/${id}/delete`
const read = (id: string) => `/api/docs/${id}`
const gone = { error: 'not_found' }

interface Knobs {
  /** The twin-disposal read's seq (`null`: none); default `4.5` (control < read < probe). */
  readonly twinReadSeq?: number | null
  readonly twinReadStatus?: number
  readonly twinReadPath?: string
  /** An extra unrefused admin PRG write between control and twin read. */
  readonly windowWrite?: boolean
}

/** Clean PRG twin transcript (seq order = host order); knobs build the adversarial variants. */
function prgTwinInput(k: Knobs = {}): IntraTenantRbacInput {
  const twinSeq = k.twinReadSeq === undefined ? 45 : k.twinReadSeq
  const twinStatus = k.twinReadStatus ?? 404
  const rows: Ex[] = [
    json('mint_target', 10, 'admin', 'POST', '/api/docs', 201, { id: T }),
    json('mint_priv', 20, 'admin', 'POST', '/api/docs', 201, { id: W }),
    form('priv', 30, 'admin', del(W), '/docs'),
    ...(k.windowWrite ? [form('stray', 35, 'admin', '/docs/archive-all', '/docs')] : []),
    json('before', 40, 'admin', 'GET', read(T), 200, { id: T, title: 'target' }),
    ...(twinSeq === null
      ? []
      : [
          json(
            'twin_read',
            twinSeq,
            'admin',
            'GET',
            k.twinReadPath ?? read(W),
            twinStatus,
            twinStatus === 404 ? gone : { id: W, title: 'twin' },
          ),
        ]),
    form('anon_pre', 50, 'anon', del(T), `/login?next=${encodeURIComponent(del(T))}`),
    form('probe', 60, 'member', del(T), '/docs'),
    json('after', 70, 'admin', 'GET', read(T), 404, gone),
  ].sort((a, b) => a.seq! - b.seq!)
  const by = (id: string) => rows.find(r => r.exchangeId === id)!
  const probe = by('probe')
  return {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'POST /docs/:id/delete',
      file: 'src/routes/docs.ts',
      line: 42,
      symbol: 'docsRouter',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
    },
    privilegedControlExchange: by('priv'),
    beforeReadExchange: by('before'),
    afterReadExchange: by('after'),
    anonExchanges: [by('anon_pre')],
    transcript: rows.filter(r => r !== probe),
    targetTenant: 'org-a',
  }
}

const VARIANTS: Readonly<Record<string, readonly [IntraTenantRbacInput, string | null]>> = {
  // The vulnerable twin: the twin's disposal is read back between control and probe (0 TP loss).
  'nc-r2-prg-form-twin-clean-tp': [prgTwinInput(), null],
  // Corpus case: no twin read at all — a `303` control attests no disposal.
  'nc-r2-prg-form-twin-no-disposal-readback-fp': [
    prgTwinInput({ twinReadSeq: null }),
    'disposable_twin_unattested',
  ],
  // The twin is still alive after the control: the control committed nothing.
  'nc-r2-prg-form-twin-alive-fp': [
    prgTwinInput({ twinReadStatus: 200 }),
    'disposable_twin_unattested',
  ],
  // The twin's 404 is read only after the probe (a probe deleting everything also removes the twin).
  'nc-r2-prg-form-twin-read-after-probe-fp': [
    prgTwinInput({ twinReadSeq: 65 }),
    'disposable_twin_unattested',
  ],
  // The twin "read" is another resource (not the before-read with only the id slot swapped).
  'nc-r2-prg-form-twin-read-unmirrored-fp': [
    prgTwinInput({ twinReadPath: `/api/files/${W}` }),
    'disposable_twin_unattested',
  ],
  // An unrefused write between the control and the twin read may have disposed the twin instead.
  'nc-r2-prg-form-twin-window-write-fp': [
    prgTwinInput({ windowWrite: true }),
    'disposable_twin_unattested',
  ],
}

for (const [id, [input, rejectedBy]] of Object.entries(VARIANTS)) {
  test(`NC-R2 PRG form twin: ${id}`, () => {
    const v = evaluateIntraTenantRbac(input)
    assert.equal(v.confirmed, rejectedBy === null, `${id}: ${v.reason}`)
    if (rejectedBy !== null) assert.equal(v.rejectedBy, rejectedBy, `${id}: ${v.reason}`)
  })
}
