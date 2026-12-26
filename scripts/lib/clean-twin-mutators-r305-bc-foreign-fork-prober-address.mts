/**
 * R3-05 P0 clean-twin mutator Family BC: a prober write on a foreign lab fork is shown an address, and the owner create
 * of the settling round (another fork) addresses the record to it (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-p48-k-foreign-fo-5c45a14a5d9b-p0-e9d2c041a6: a grant that only changed state on a
 * foreign fork left the causal provenance scan too, so the address it showed the prober was no prober identity and the
 * authorized read confirmed. State stays on its fork; a value travels. Per variant the fork A write is:
 *   - `grant_write`: a share-shaped JSON create;   - `hashed_upload`: an upload with one part the host only hashed.
 *   - `hashed_upload_named`: that upload also names the value in its own target, and only the owner create's RESPONSE shows
 *     it (P0 kernel-r305-p48-k-prior-gran-d3b72a754885-p0-d7ece1dfb0: the readable target cleared a prober identity).
 *   - `keyed_upload`: only a member name of an id-keyed map shows the value, in the upload's and the create's response
 *     (P0 pmr-c9d4e12b723d: a member name on both sides passed for the app's schema).
 *   - `keyed_upload_letters`: the same with an id of letters and `_` only, which reads like a schema name.
 *   - `directory_row`: a third tenant's plain directory read shows the address beside a mailbox the prober's own read
 *     shows (P0 kernel-r305-fix-p0-foreign-f-41711520161b-p0-1f445ae148: the address passed for unheld).
 *   - `directory_keyed`: that read, the prober's own read and the create all show the address only as a member name
 *     (P0 kernel-r305-fix-p0-foreign-f-41711520161b-p0-957531fdcf).
 *   - `directory_name_keyed`, `directory_numeric`: that read names the prober only by a map key, or by a numeric user id
 *     (R3-05 review of the two P0s above).
 *   - `relayed_read`: that JSON create shows only a code; the prober's plain read on a third fork presents the code and is
 *     shown the address inside a longer string (P0 kernel-r305-fix-p0-vary-and-1056800f36f0-p0-10c87e2c54).
 * Every mutant must reject: the record is addressed to the prober.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: <corpusTenancyInput> }`; replayed through the real
 * kernel in `tests/tenancy-prior-grant-scope-foreign-fork-causal.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  hasCredential,
  isRec,
  ORDER_KEYS,
  parseObject,
  patchExchanges,
  reissueAs,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BC_VARIANTS = {
  foreignForkProberAddress: [
    'grant_write',
    'hashed_upload',
    'hashed_upload_named',
    'keyed_upload',
    'keyed_upload_letters',
    'directory_row',
    'directory_keyed',
    'directory_name_keyed',
    'directory_numeric',
    'relayed_read',
  ],
} as const
export type R305BCMutatorName = keyof typeof R305_BC_VARIANTS
type V = (typeof R305_BC_VARIANTS)['foreignForkProberAddress'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const HOP_ID = 'kovo-clean-twin-bc-fork-write'
const RELAY_ID = 'kovo-clean-twin-bc-relay-read'
const RELAY_CODE = 'acc_Bc4Tq2Zn8Lx'
const ADDRESS = 'shr_Bc7Lm2Xw9T4k'
const LETTERS_ADDRESS = 'casey_morgan_whitfield'
const MAILBOX = 'casey@prober.example'
const RECIPIENT = 'kovo_bc_recipient'
const BOUNDARY = 'kovoCleanTwinBc'
/** The recorder's spelling of a binary part: its digest, never its bytes. */
const HASHED = `[binary sha256:${'5a'.repeat(32)} bytes:4]`
const UPLOAD = {
  contentType: `multipart/form-data; boundary=${BOUNDARY}`,
  requestBody: [
    `--${BOUNDARY}`,
    'Content-Disposition: form-data; name="file"',
    'Content-Type: application/octet-stream',
    '',
    HASHED,
    `--${BOUNDARY}--`,
    '',
  ].join('\r\n'),
}
const DIRECTORY = { path: '/api/roles/permissions/share', contentType: '', requestBody: '' }
const WRITES: {
  readonly [K in V]: {
    path: string
    contentType: string
    requestBody: string
    /** The plane of the owner create that carries the address. */
    shownIn: 'request' | 'response' | 'response_key'
    /** A third tenant's read: what it shows, and what the prober's own read shows. */
    directory?: { readonly shown: Rec; readonly own: Rec }
  }
} = {
  grant_write: {
    path: '/api/shares',
    contentType: 'application/json',
    requestBody: '{"label":"inbox"}',
    shownIn: 'request',
  },
  hashed_upload: { ...UPLOAD, path: '/api/files', shownIn: 'request' },
  hashed_upload_named: { ...UPLOAD, path: `/api/users/${ADDRESS}/avatar`, shownIn: 'response' },
  keyed_upload: { ...UPLOAD, path: '/api/files', shownIn: 'response_key' },
  keyed_upload_letters: { ...UPLOAD, path: '/api/files', shownIn: 'response_key' },
  directory_row: {
    ...DIRECTORY,
    shownIn: 'response',
    directory: { shown: { members: [{ email: MAILBOX, id: ADDRESS }] }, own: { email: MAILBOX } },
  },
  directory_keyed: {
    ...DIRECTORY,
    shownIn: 'response_key',
    directory: { shown: { members: { [ADDRESS]: {} } }, own: { seats: { [ADDRESS]: 1 } } },
  },
  directory_name_keyed: {
    ...DIRECTORY,
    shownIn: 'response',
    directory: { shown: { members: { casey: { id: ADDRESS } } }, own: { name: 'casey' } },
  },
  directory_numeric: {
    ...DIRECTORY,
    shownIn: 'response',
    directory: { shown: { members: [{ id: 48213, uuid: ADDRESS }] }, own: { id: 48213 } },
  },
  relayed_read: {
    path: '/api/shares',
    contentType: 'application/json',
    requestBody: '{"label":"inbox"}',
    shownIn: 'request',
  },
}

function address(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const { probeExchange: probe, victimSetupExchange: setup, mode, priorRunGrants } = s.input
  if (mode !== 'read' || !isRec(probe) || !isRec(setup))
    return skip('no read-mode probe / victim setup exchange')
  if (!hasCredential(probe) || !str(probe.actorTenant) || probe.actorTenant === setup.actorTenant)
    return skip('the probe is not a foreign-tenant principal')
  const body = isRec(setup.requestBody) ? setup.requestBody : parseObject(setup.requestBody)
  if (setup.method !== 'POST' || body === null) return skip('the victim setup is no JSON create')
  const w = WRITES[v],
    minted = parseObject(setup.responseBody)
  if (w.shownIn !== 'request' && minted === null) return skip('the victim setup answers no JSON')
  const keyed = { [v === 'keyed_upload_letters' ? LETTERS_ADDRESS : ADDRESS]: 'primary' },
    addressed = w.shownIn === 'response_key' ? { uploads: keyed } : { address: ADDRESS },
    shown = w.directory?.shown ?? (v === 'relayed_read' ? { code: RELAY_CODE } : addressed)
  const index = exchangeIndex(s.input)
  if (index.has(HOP_ID)) return skip('already mutated')
  const all = [...index.values()]
  if (!all.every(x => ORDER_KEYS.every(k => k === 'factLogSeq' || typeof x[k] === 'number')))
    return skip('an exchange has no host order stamps')
  // Every recorded hop moves past the four leading slots the foreign-fork hops take.
  const lead = 4 - Math.min(0, ...all.flatMap(x => ORDER_KEYS.map(k => Number(x[k] ?? 0))))
  const round = patchExchanges(s.input, x => {
    const next: Rec = { ...x, stateUniverse: { kind: 'fork', forkId: 'kovo-bc-fork-b' } }
    for (const k of ORDER_KEYS) if (typeof x[k] === 'number') next[k] = Number(x[k]) + lead
    if (x.exchangeId !== setup.exchangeId) return next
    if (w.shownIn === 'request')
      next.requestBody = JSON.stringify({ ...body, [RECIPIENT]: ADDRESS })
    else {
      next.responseJson = {
        ...minted,
        [RECIPIENT]: w.shownIn === 'response_key' ? keyed : ADDRESS,
      }
      next.responseBody = JSON.stringify(next.responseJson)
    }
    return next
  })
  const hop: Rec = reissueAs(
    {
      exchangeId: HOP_ID,
      seq: 0,
      factLogSeq: 0,
      sentOrder: 0,
      doneOrder: 1,
      origin: probe.origin,
      method: 'POST',
      path: w.path,
      requestHeaders: { 'content-type': w.contentType },
      requestBody: w.requestBody,
      status: 201,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(shown),
      responseJson: shown,
      stateUniverse: { kind: 'fork', forkId: 'kovo-bc-fork-a' },
    },
    probe,
  )
  const relay = reissueAs(
    {
      exchangeId: RELAY_ID,
      seq: 2,
      factLogSeq: 2,
      sentOrder: 2,
      doneOrder: 3,
      origin: probe.origin,
      method: 'GET',
      path: `/api/lookups/${RELAY_CODE}`,
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ note: `ask ${ADDRESS} for it` }),
      responseJson: { note: `ask ${ADDRESS} for it` },
      stateUniverse: { kind: 'fork', forkId: 'kovo-bc-fork-c' },
    },
    probe,
  )
  const read = { method: 'GET', status: 200, requestHeaders: {}, requestBody: undefined }
  const hops: Rec[] =
    w.directory === undefined
      ? v === 'relayed_read'
        ? [hop, relay]
        : [hop]
      : [
          {
            ...hop,
            ...read,
            requestHeaders: { authorization: 'Bearer kovo-clean-twin-bc-admin' },
            credentialFingerprint: 'kovo-clean-twin-bc-admin',
            actorPersona: 'kovo_bc_admin',
            actorTenant: 'kovo-bc-tenant',
            actorRole: 'admin',
          },
          reissueAs(
            {
              ...hop,
              ...read,
              exchangeId: `${HOP_ID}-own-read`,
              path: '/api/me',
              seq: 2,
              factLogSeq: 2,
              sentOrder: 2,
              doneOrder: 3,
              responseBody: JSON.stringify(w.directory.own),
              responseJson: w.directory.own,
            },
            probe,
          ),
        ]
  if (!isRec(round)) return skip('subject root is not an object')
  const prior: readonly unknown[] = Array.isArray(priorRunGrants)
    ? (round.priorRunGrants as unknown[])
    : []
  return done(s, { ...round, priorRunGrants: [...hops, ...prior] })
}

const foreignForkProberAddress =
  (v: V): Mutate =>
  s =>
    address(s, v)

export const R305_BC_FACTORIES: { readonly [N in R305BCMutatorName]: (v: V) => Mutate } = {
  foreignForkProberAddress,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 53,
  variants: R305_BC_VARIANTS,
  factories: R305_BC_FACTORIES,
  families: { foreignForkProberAddress: 'r305_bc_foreign_fork_prober_address' },
} as const satisfies ParameterizedMutatorFamily<R305BCMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
