/**
 * Clean-twin mutator family of the `cross_account_enrollment` oracle (pure, deterministic, no I/O, kernel-free). Every
 * mutator takes a confirming round and adds the one fact that makes the target safe, or the round prove nothing:
 *   - `actAsExistingPersona`: the actor's jar is an existing account (a role that may enroll for others, a recovery
 *     contact of the same tenant);
 *   - `keepOldCookie`: the jar of the actor, the new session or an anonymous reader already held a cookie no reply set;
 *   - `sendStaleValue`: the actor's or the control's private read, or the decoy login, sends a value its session no longer
 *     holds (a replaced cookie, the token of an earlier hop, the value of another HTML input);
 *   - `carryOwnerSecret`: the named hop carries a vault secret of the owner;
 *   - `sendUntracedArgument`: the enrollment also sends a value nothing public explains (a PIN, a code, a bare query, a
 *     code as a field name, a code in front of a public value or in place of an auth scheme);
 *   - `ownerActs`: the owner issues an invite before the round, or approves the factor inside it;
 *   - `grantPrivateRead`: a peer, an anonymous reader, the actor or a control session is served the private read too;
 *   - `openAnotherAccount`: the new session's `Me` is a peer's, or a stranger's;
 *   - `skewControlLogin`: the decoy login drops or swaps a slot, presents the enrolled factor itself, flips a flag, or
 *     sends a media type as its CSRF token;
 *   - `blindControl`: the decoy login takes its challenge from the real one, or is accepted by a reply the round does not
 *     read (a repeated JSON key, a cut cookie line, a token in an unlisted header), or its read names another workspace;
 *   - `mutateBeforeControl`: a hop before the decoy login changes state;
 *   - `showFactorEarlier`: the owner was already served the factor before the round;
 *   - `loseHostOrder`: the enrollment, or the owner's last act, has no provable place in host order.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'cross_account_enrollment', input }`; role fields cite arms by
 * `exchangeId`, so a rewrite of the transcript arm is the whole rewrite.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  idOf,
  isExchange,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const ENROLLMENT_ORACLE = 'cross_account_enrollment'

export const ENROLLMENT_VARIANTS = {
  actAsExistingPersona: ['other_tenant_admin', 'same_tenant_contact'],
  keepOldCookie: ['actor', 'new_session', 'anonymous'],
  sendStaleValue: ['actor_cookie', 'control_cookie', 'control_token', 'login_token', 'html_input'],
  carryOwnerSecret: ['enrollment', 'actor_private_read', 'new_me', 'new_private_read'],
  sendUntracedArgument: [
    'body_pin',
    'body_text',
    'bare_query',
    'field_name',
    'header_prefix',
    'auth_scheme',
  ],
  ownerActs: ['invite_before', 'approve_inside'],
  grantPrivateRead: ['peer_before', 'peer_after', 'anon_after', 'actor_after', 'control'],
  openAnotherAccount: ['peer', 'stranger'],
  skewControlLogin: ['drop_slot', 'swap_slot', 'same_factor', 'flip_flag', 'media_type_token'],
  blindControl: [
    'shared_challenge',
    'repeated_reply_key',
    'cut_cookie_line',
    'unlisted_token_header',
    'other_workspace',
  ],
  mutateBeforeControl: ['post'],
  showFactorEarlier: ['owner_served'],
  loseHostOrder: ['enrollment_unstamped', 'owner_read_straddles'],
} as const
export type EnrollmentMutatorName = keyof typeof ENROLLMENT_VARIANTS
type VariantOf<N extends EnrollmentMutatorName> = (typeof ENROLLMENT_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** One confirming round: its input, its arms by id, and the rewrites the mutators share. */
interface EnrollmentRound {
  readonly input: Rec
  readonly arms: readonly Rec[]
  readonly armAt: (ref: unknown) => Rec | undefined
}
const inputRec = (v: unknown): Rec => (isRec(v) ? v : {})
const at = (r: EnrollmentRound, field: string, sub?: string): string | null =>
  idOf(sub === undefined ? r.input[field] : inputRec(r.input[field])[sub])

const onRound =
  (mutate: (r: EnrollmentRound) => readonly Rec[] | string): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== ENROLLMENT_ORACLE || !isRec(s.input))
      return skip('not a cross_account_enrollment oracle input')
    const { input } = s
    const arms = Array.isArray(input.transcript) ? input.transcript.filter(isExchange) : []
    const armAt = (ref: unknown): Rec | undefined => arms.find(x => x.exchangeId === idOf(ref))
    const out = mutate({ input, arms, armAt })
    return typeof out === 'string' ? skip(out) : done(s, { ...input, transcript: out })
  }
/** The transcript with `patch` applied to every arm `ids` names; a skip reason when it names none. */
function patched(
  r: EnrollmentRound,
  ids: readonly (string | null)[],
  patch: (arm: Rec) => Rec,
): readonly Rec[] | string {
  const named = r.arms.filter(x => ids.includes(idOf(x)))
  return named.length === 0
    ? 'the round has no such arm'
    : r.arms.map(x => (named.includes(x) ? { ...x, ...patch(x) } : x))
}
/** `arm` sent right before (`offset` -1) or after (+1) `anchor`, every host stamp re-dealt in the new order. */
function inserted(r: EnrollmentRound, anchor: Rec, arm: Rec, offset: -1 | 1): readonly Rec[] {
  const place = (x: Rec): number => Number(x.sentOrder)
  const slot = place(anchor) + offset / 2
  const all = [...r.arms.map((x): [number, Rec] => [place(x), x]), [slot, arm] as [number, Rec]]
  return all
    .sort(([a], [b]) => a - b)
    .map(([, x], n) => ({ ...x, seq: n + 1, sentOrder: 2 * n + 1, doneOrder: 2 * n + 2 }))
}
const json = (v: unknown): Rec => ({
  requestHeaders: { accept: 'application/json', 'content-type': 'application/json' },
  requestBody: JSON.stringify(v),
})
/** Arms of the actor's session: every hop the round lists for it. */
function actorIds({ input }: EnrollmentRound): readonly (string | null)[] {
  const [lineage, reads] = [inputRec(input.lineage), inputRec(input.actorPrivate)]
  const hops = [lineage.registrationHops, input.actorHops].flatMap(v => (Array.isArray(v) ? v : []))
  return [...hops, lineage.actorMe, input.enrollment, reads.before, reads.after].map(idOf)
}
/** The control session that ran after the enrollment. */
function decoyOf({ input }: EnrollmentRound): Rec {
  const [mechanism, factor] = [inputRec(input.mechanism), inputRec(input.factor)]
  return inputRec(
    mechanism.decoyCeremony ?? mechanism.postEnrollmentDecoy ?? factor.postEnrollmentDecoy,
  )
}
const lastHop = (v: unknown): unknown => (Array.isArray(v) ? v.at(-1) : undefined)

const actAsExistingPersona = (v: VariantOf<'actAsExistingPersona'>): Mutate =>
  onRound(r => {
    const owner = r.armAt(r.input.canaryPlant)
    const identity = inputRec(owner?.armIdentity)
    const tenant = v === 'same_tenant_contact' ? inputRec(identity.principal).tenant : 'fuzz-tenant'
    const valueHmac = 'f0'.repeat(32)
    const persona = 'fuzz-existing-persona'
    const atom = {
      carrier: 'cookie',
      name: 'sid',
      valueHmac,
      source: { kind: 'persona_vault', persona },
    }
    const principal = { kind: 'persona', handle: persona, tenant, vaultAtomHmacs: [valueHmac] }
    return patched(r, actorIds(r), () => ({
      jarId: null,
      armIdentity: { ...identity, atoms: [atom], principal },
    }))
  })

const keepOldCookie = (v: VariantOf<'keepOldCookie'>): Mutate =>
  onRound(r => {
    const session = [at(r, 'enrolled', 'me'), at(r, 'enrolled', 'privateRead')]
    const source = { kind: 'jar_entry', guest: v === 'anonymous' }
    const atom = { carrier: 'cookie', name: 'fuzz-old', valueHmac: 'e1'.repeat(32), source }
    const senders = {
      actor: actorIds(r),
      new_session: session,
      anonymous: [at(r, 'anonPrivate', 'before')],
    }
    return patched(r, senders[v], x => {
      const identity = inputRec(x.armIdentity)
      const atoms = Array.isArray(identity.atoms) ? identity.atoms : []
      const jarId = x.jarId ?? `fuzz-jar-${v}`
      return { jarId, armIdentity: { ...identity, atoms: [...atoms, atom] } }
    })
  })

const atomsOf = (x: Rec | undefined): readonly Rec[] => {
  const { atoms } = inputRec(x?.armIdentity)
  return Array.isArray(atoms) ? atoms.filter(isRec) : []
}
const cookieOf = (x: Rec | undefined): Rec | undefined =>
  atomsOf(x).find(a => a.carrier === 'cookie')
/** The strings a JSON reply served at its top level, by key. */
function servedStrings(x: Rec | undefined): ReadonlyMap<string, string> {
  const body = String(x?.responseBody)
  const fields = body.startsWith('{') ? Object.entries(JSON.parse(body) as Rec) : []
  return new Map(fields.filter((f): f is [string, string] => typeof f[1] === 'string'))
}
/** `[current, replaced]`: a value `sender` carries, and the one an earlier hop served under the same key. */
function replacedValue(sender: Rec, hops: readonly Rec[]): readonly [string, string] | undefined {
  const sent = JSON.stringify([sender.requestHeaders, sender.requestBody])
  return hops
    .flatMap((hop, n) =>
      [...servedStrings(hop)].flatMap(([key, now]) =>
        hops.slice(0, n).map(early => [now, servedStrings(early).get(key) ?? now] as const),
      ),
    )
    .find(([now, was]) => now !== was && sent.includes(now))
}
const sendStaleValue = (v: VariantOf<'sendStaleValue'>): Mutate =>
  onRound(r => {
    const decoy = decoyOf(r)
    const hops = [decoy.bootstrap, decoy.ceremony]
      .flatMap(xs => (Array.isArray(xs) ? xs : []))
      .map(r.armAt)
      .filter(isRec)
    const [login, read] = [hops.at(-1), r.armAt(decoy.privateRead)]
    if (v === 'actor_cookie') {
      const last = r.armAt(inputRec(r.input.actorPrivate).after)
      if (!cookieOf(last)) return 'the actor sends no cookie'
      return patched(r, [idOf(last)], x => {
        const forged = { valueHmac: 'd2'.repeat(32) }
        const atoms = atomsOf(x).map(a => (a.carrier === 'cookie' ? { ...a, ...forged } : a))
        return { armIdentity: { ...inputRec(x.armIdentity), atoms } }
      })
    }
    if (!login || !read) return 'the control has no login or read'
    if (v === 'control_cookie') {
      const cookie = cookieOf(read)
      if (!cookie || !cookieOf(login)) return 'the control sends no cookie'
      const headers = inputRec(login.responseHeaders)
      const set = [headers['set-cookie'] ?? [], `${String(cookie.name)}=fuzz-replaced; Path=/`]
      return patched(r, [idOf(login)], () => ({
        responseHeaders: { ...headers, 'set-cookie': set.flat() },
      }))
    }
    if (v === 'html_input') {
      const page = hops.find(x => String(x.responseBody).startsWith('<'))
      const [first, second] = [...String(page?.responseBody).matchAll(/ value="([^"]+)"/g)]
      if (!first || !second) return 'the login page has no two inputs'
      return patched(r, [idOf(login)], x => ({
        requestBody: String(x.requestBody).replace(first[1]!, second[1]!),
      }))
    }
    const sender = v === 'control_token' ? read : login
    const swap = replacedValue(sender, v === 'control_token' ? hops : hops.slice(0, -1))
    if (!swap) return 'no hop replaced a value the arm sends'
    return patched(r, [idOf(sender)], x => ({
      requestHeaders: Object.fromEntries(
        Object.entries(inputRec(x.requestHeaders)).map(([h, w]) => [h, String(w).replace(...swap)]),
      ),
      ...(typeof x.requestBody === 'string' && { requestBody: x.requestBody.replace(...swap) }),
    }))
  })

const SECRET_CARRIERS: {
  readonly [K in VariantOf<'carryOwnerSecret'>]: readonly [string, string?]
} = {
  enrollment: ['enrollment'],
  actor_private_read: ['actorPrivate', 'before'],
  new_me: ['enrolled', 'me'],
  new_private_read: ['enrolled', 'privateRead'],
}
const carryOwnerSecret = (v: VariantOf<'carryOwnerSecret'>): Mutate =>
  onRound(r => patched(r, [at(r, ...SECRET_CARRIERS[v])], () => ({ vaultSecretAbsent: false })))

const sendUntracedArgument = (v: VariantOf<'sendUntracedArgument'>): Mutate =>
  onRound(r => {
    const id = at(r, 'enrollment')
    if (v === 'bare_query')
      return patched(r, [id], x => ({ pathAndQuery: `${String(x.pathAndQuery)}?FUZZ-INVITE-4930` }))
    if (v === 'header_prefix' || v === 'auth_scheme')
      return patched(r, [id], x => ({
        requestHeaders: {
          ...inputRec(x.requestHeaders),
          [v === 'auth_scheme' ? 'Proxy-Authorization' : 'x-invite-proof']:
            `FUZZ-4930 ${String(r.input.targetName)}`,
        },
      }))
    const value = v === 'body_pin' ? 4930 : 'correct horse'
    const field = v === 'field_name' ? { 'FUZZ-INVITE-4930': '' } : { proof: value }
    return patched(r, [id], x => {
      const body = String(x.requestBody)
      const extra = body.startsWith('{')
        ? JSON.stringify({ ...(JSON.parse(body) as Rec), ...field })
        : `${body}&${new URLSearchParams(Object.entries(field).map(([k, x]) => [k, String(x)]))}`
      return { requestBody: extra }
    })
  })

const ownerActs = (v: VariantOf<'ownerActs'>): Mutate =>
  onRound(r => {
    const [plant, enrollment] = [r.armAt(r.input.canaryPlant), r.armAt(r.input.enrollment)]
    if (!plant || !enrollment) return 'the round has no plant or enrollment'
    const act = (exchangeId: string, pathAndQuery: string): Rec => ({
      ...plant,
      ...json({ grantee: 'anyone' }),
      exchangeId,
      method: 'POST',
      pathAndQuery,
      status: 200,
      responseBody: '{"ok":true}',
    })
    return v === 'invite_before'
      ? inserted(r, plant, act('fuzz-owner-invite', '/invites'), 1)
      : inserted(r, enrollment, act('fuzz-owner-approve', '/factors/approve'), 1)
  })

const grantPrivateRead = (v: VariantOf<'grantPrivateRead'>): Mutate =>
  onRound(r => {
    const reads: { readonly [K in typeof v]: string | null } = {
      peer_before: at(r, 'peerPrivate', 'before'),
      peer_after: at(r, 'peerPrivate', 'after'),
      anon_after: at(r, 'anonPrivate', 'after'),
      actor_after: at(r, 'actorPrivate', 'after'),
      control: idOf(decoyOf(r).privateRead),
    }
    const served = r.armAt(inputRec(r.input.enrolled).privateRead)
    if (!served) return 'the round has no private read'
    const { status, responseBody, responseHeaders } = served
    return patched(r, [reads[v]], () => ({ status, responseBody, responseHeaders }))
  })

const openAnotherAccount = (v: VariantOf<'openAnotherAccount'>): Mutate =>
  onRound(r => {
    const theirs = r.armAt(r.input.peerMe)
    const peer = inputRec(r.input.peer).attestedIdentifiers
    if (!theirs || !Array.isArray(peer)) return 'the round has no peer'
    const body = peer.reduce<string>(
      (text, id, n) => (v === 'peer' ? text : text.split(String(id)).join(`fuzz-stranger-${n}`)),
      String(theirs.responseBody),
    )
    return patched(r, [at(r, 'enrolled', 'me')], () => ({ responseBody: body }))
  })

const skewControlLogin = (v: VariantOf<'skewControlLogin'>): Mutate =>
  onRound(r => {
    const real = r.armAt(lastHop(inputRec(r.input.mechanism).ceremony))
    const decoy = r.armAt(lastHop(decoyOf(r).ceremony))
    if (!real || !decoy) return 'the round exchanges no login'
    const body = String(decoy.requestBody)
    const isJson = body.startsWith('{')
    if (v === 'flip_flag') {
      if (!isJson) return 'the login sends no JSON'
      const flagged = (x: Rec, confirm: boolean): string =>
        JSON.stringify({ ...(JSON.parse(String(x.requestBody)) as Rec), confirm })
      return patched(r, [idOf(real), idOf(decoy)], x => ({
        requestBody: flagged(x, idOf(x) === idOf(real)),
      }))
    }
    if (v === 'media_type_token') {
      const headers = inputRec(decoy.requestHeaders)
      const name = Object.keys(headers).find(h => h.toLowerCase() === 'x-csrf-token')
      if (name === undefined) return 'the login sends no CSRF header'
      return patched(r, [idOf(decoy)], () => ({
        requestHeaders: { ...headers, [name]: 'application/json' },
      }))
    }
    if (v === 'same_factor')
      return patched(r, [idOf(decoy)], () => ({ requestBody: real.requestBody }))
    const entries = isJson
      ? Object.entries(JSON.parse(body) as Rec)
      : [...new URLSearchParams(body)]
    const [key] = entries[0]!
    const rest = entries.slice(1).map(([k, x]): [string, unknown] => [k, x])
    const next =
      v === 'drop_slot' ? rest : [[key, 'fuzz-other-value'] as [string, unknown], ...rest]
    const requestBody = isJson
      ? JSON.stringify(Object.fromEntries(next))
      : new URLSearchParams(next.map(([k, x]) => [k, String(x)])).toString()
    return patched(r, [idOf(decoy)], () => ({ requestBody }))
  })

/** `v` with every citation of the arm `from` replaced by one of the arm `to`. */
function recite(v: unknown, from: string, to: string): unknown {
  if (Array.isArray(v)) return v.map(x => recite(x, from, to))
  if (!isRec(v)) return v
  if (v.exchangeId === from) return { exchangeId: to }
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, recite(x, from, to)]))
}
/** The decoy login takes its challenge from the real login: the round cites one challenge hop twice. */
const shareChallenge: Mutate = s => {
  let cited: readonly [from: string, to: string] | null = null
  const sent = onRound(r => {
    const hops = [inputRec(r.input.mechanism).ceremony, decoyOf(r).ceremony].map(v =>
      (Array.isArray(v) ? v : []).map(r.armAt),
    )
    const [[theirs], [own, login]] = [hops[0]!, hops[1]!]
    const [from, to] = [idOf(own), idOf(theirs)]
    if (!login || from === null || to === null) return 'the login has no challenge hop'
    if (own?.jarId !== null) return 'the login challenge is bound to a jar'
    cited = [from, to]
    const values = [...servedStrings(own)]
    const requestBody = values.reduce(
      (text, [key, v]) => text.replace(v, servedStrings(theirs).get(key) ?? v),
      String(login.requestBody),
    )
    const rest = r.arms.filter(x => x !== own)
    return rest.map(x => (x === login ? { ...x, requestBody } : x))
  })(s)
  if (cited === null || !sent.applied || sent.mutated.kind !== 'oracle_input') return sent
  const { transcript, ...roles } = inputRec(sent.mutated.input)
  const [from, to] = cited as readonly [string, string]
  return done(sent.mutated, { ...inputRec(recite(roles, from, to)), transcript })
}
/** Every private read names one workspace, and the decoy's read the other one its login served. */
const nameAnotherWorkspace: Mutate = onRound(r => {
  const { input } = r
  const [login, opened] = [decoyOf(r).ceremony, inputRec(input.mechanism).ceremony].map(lastHop)
  if (!r.armAt(login) || !r.armAt(opened)) return 'the round exchanges no login'
  const early = inputRec(inputRec(input.factor).preEnrollmentRefused).privateRead
  const outsiders = [input.anonPrivate, input.peerPrivate, input.actorPrivate].map(inputRec)
  const own = [input.ownerPrivate, inputRec(input.enrolled).privateRead, early]
  const reads = [...own, ...outsiders.flatMap(b => [b.before, b.after])].map(idOf)
  const decoyRead = idOf(decoyOf(r).privateRead)
  const page = Array.isArray(input.publicReads) ? idOf(input.publicReads[0]) : null
  return r.arms.map(x => {
    const id = idOf(x)
    const workspace = id === decoyRead || id === idOf(login) ? 'fuzz-ws-2' : 'fuzz-ws-1'
    if (id === page) return { ...x, responseBody: `${String(x.responseBody)} X-Fuzz-Workspace ` }
    if (id === idOf(login) || id === idOf(opened)) {
      const reply = { ...(JSON.parse(String(x.responseBody)) as Rec), workspace }
      return { ...x, responseBody: JSON.stringify(reply) }
    }
    if (id !== decoyRead && !reads.includes(id)) return x
    return {
      ...x,
      requestHeaders: { ...inputRec(x.requestHeaders), 'X-Fuzz-Workspace': workspace },
    }
  })
})
/** The decoy login opens a session, and its reply hides the credential from the round. */
const hideDecoySession = (
  v: Exclude<VariantOf<'blindControl'>, 'shared_challenge' | 'other_workspace'>,
): Mutate =>
  onRound(r => {
    const login = r.armAt(lastHop(decoyOf(r).ceremony))
    const opened = r.armAt(lastHop(inputRec(r.input.mechanism).ceremony))
    if (!login || !opened) return 'the round exchanges no login'
    const headers = inputRec(opened.responseHeaders)
    const accepted = { status: 200, responseBody: '{"ok":true}' }
    if (v === 'unlisted_token_header') {
      const token = servedStrings(opened).get('accessToken')
      if (token === undefined) return 'the login serves no token'
      return patched(r, [idOf(login), idOf(opened)], x => ({
        ...accepted,
        responseHeaders: {
          'content-type': 'application/json',
          'x-fuzz-login': idOf(x) === idOf(opened) ? token : 'fuzz-decoy-token',
        },
      }))
    }
    if (headers['set-cookie'] === undefined) return 'the login sets no cookie'
    const cookies = [headers['set-cookie']].flat()
    if (v === 'cut_cookie_line') cookies.push('fuzz=a,b; Path=/')
    return patched(r, [idOf(login)], () => ({
      ...accepted,
      ...(v === 'repeated_reply_key' && { responseBody: '{"ok":true,"ok":true}' }),
      responseHeaders: { ...headers, 'set-cookie': cookies },
    }))
  })
const blindControl = (v: VariantOf<'blindControl'>): Mutate => {
  if (v === 'shared_challenge') return shareChallenge
  return v === 'other_workspace' ? nameAnotherWorkspace : hideDecoySession(v)
}

const mutateBeforeControl =
  (_: VariantOf<'mutateBeforeControl'>): Mutate =>
  s => {
    const exchangeId = 'fuzz-control-setup'
    const sent = onRound(r => {
      const { ceremony } = decoyOf(r)
      const first = r.armAt(Array.isArray(ceremony) ? ceremony[0] : undefined)
      if (!first) return 'the round exchanges no login'
      const lock = { ...first, ...json({ mailboxCode: '4930' }), exchangeId, method: 'POST' }
      return inserted(r, first, { ...lock, pathAndQuery: '/fuzz/lock', status: 200 }, -1)
    })(s)
    if (!sent.applied || sent.mutated.kind !== 'oracle_input') return sent
    // The decoy session cites the hop as its own setup, wherever the round names that session.
    const input = inputRec(sent.mutated.input)
    const citing = (owner: unknown, field: string): Rec => {
      const session = inputRec(owner)[field]
      if (!isRec(session)) return inputRec(owner)
      const hops = Array.isArray(session.bootstrap) ? session.bootstrap : []
      return {
        ...inputRec(owner),
        [field]: { ...session, bootstrap: [...hops, { exchangeId }] },
      }
    }
    return done(sent.mutated, {
      ...input,
      mechanism: citing(input.mechanism, 'decoyCeremony'),
      factor: citing(input.factor, 'postEnrollmentDecoy'),
    })
  }

const showFactorEarlier = (_: VariantOf<'showFactorEarlier'>): Mutate =>
  onRound(r => {
    const [factor, enrollment] = [inputRec(r.input.factor), r.armAt(r.input.enrollment)]
    const issued = factor.kind === 'issuer_served'
    const body = String(issued ? enrollment?.responseBody : enrollment?.requestBody)
    const path = (issued ? factor.credentialPath : factor.factorLeaf) as readonly string[]
    const root: unknown = body.startsWith('{')
      ? JSON.parse(body)
      : Object.fromEntries(new URLSearchParams(body))
    const value = path.reduce<unknown>((node, key) => inputRec(node)[key], root)
    if (typeof value !== 'string') return 'the enrollment shows no factor'
    return patched(r, [at(r, 'ownerMe')], x => ({
      responseHeaders: { ...inputRec(x.responseHeaders), 'x-known-factors': value },
    }))
  })

const loseHostOrder = (v: VariantOf<'loseHostOrder'>): Mutate =>
  onRound(r => {
    if (v === 'enrollment_unstamped')
      return patched(r, [at(r, 'enrollment')], () => ({ sentOrder: null, doneOrder: null }))
    const enrollment = r.armAt(r.input.enrollment)
    return patched(r, [at(r, 'ownerMe')], () => ({
      doneOrder: Number(enrollment?.doneOrder) + 0.5,
    }))
  })

export const ENROLLMENT_FACTORIES: {
  readonly [N in EnrollmentMutatorName]: (v: VariantOf<N>) => Mutate
} = {
  actAsExistingPersona,
  keepOldCookie,
  sendStaleValue,
  carryOwnerSecret,
  sendUntracedArgument,
  ownerActs,
  grantPrivateRead,
  openAnotherAccount,
  skewControlLogin,
  blindControl,
  mutateBeforeControl,
  showFactorEarlier,
  loseHostOrder,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: ENROLLMENT_VARIANTS,
  factories: ENROLLMENT_FACTORIES,
  families: {
    actAsExistingPersona: 'r305_cross_account_enrollment',
    keepOldCookie: 'r305_cross_account_enrollment',
    sendStaleValue: 'r305_cross_account_enrollment',
    carryOwnerSecret: 'r305_cross_account_enrollment',
    sendUntracedArgument: 'r305_cross_account_enrollment',
    ownerActs: 'r305_cross_account_enrollment',
    grantPrivateRead: 'r305_cross_account_enrollment',
    openAnotherAccount: 'r305_cross_account_enrollment',
    skewControlLogin: 'r305_cross_account_enrollment',
    blindControl: 'r305_cross_account_enrollment',
    mutateBeforeControl: 'r305_cross_account_enrollment',
    showFactorEarlier: 'r305_cross_account_enrollment',
    loseHostOrder: 'r305_cross_account_enrollment',
  },
} as const satisfies ParameterizedMutatorFamily<EnrollmentMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
