/**
 * R3-05 P0 clean-twin mutator Family CN: the probe of a confirming `auth_bypass` round presents an access code an owner set
 * in an earlier upload form of the run (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-auth-bypass-g-9407b1572d15-p0-5b4ccfab58: the host only hashes a file part, so the seal
 * shows no text of the whole form, and the own-credential scan of the rest of the run lost the code in its text field. The
 * app is clean: it serves whoever holds the code. The mutant adds the code to every probe's query and puts the accepted
 * upload, outside the round, before every other exchange; one variant per recorded spelling of the form:
 *   - `transcript`: the prove recorder's part transcript;
 *   - `envelope`: the live recorder's form envelope.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-auth-bypass-uploaded-code-0692f09fe2d1.test.ts` on the adapter that reads `outsideRound`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const UPLOADED_CODE = 'gate-5d81c07e2b'
export const UPLOAD_ID = 'clean_twin_cn_upload'
const HASHED = `[binary sha256:${'5d'.repeat(32)} bytes:2048]`
const FORMS = {
  transcript:
    `--part name="access_code"\r\n${UPLOADED_CODE}\r\n` +
    `--part name="logo"; filename="logo.png"; type="image/png"\r\n${HASHED}`,
  envelope:
    `--form-cn\r\ncontent-disposition: form-data; name="access_code"\r\n\r\n${UPLOADED_CODE}\r\n` +
    '--form-cn\r\ncontent-disposition: form-data; name="logo"; filename="logo.png"\r\n' +
    `content-type: image/png\r\n\r\n${HASHED}\r\n--form-cn--\r\n`,
} as const
type V = keyof typeof FORMS

export const R305_CN_VARIANTS = { uploadCodeBeforeRound: Object.keys(FORMS) as V[] }
export type R305CnMutatorName = keyof typeof R305_CN_VARIANTS

const presentsCode = (target: string, code: string): string =>
  `${target}${target.includes('?') ? '&' : '?'}access=${code}`

/** Puts an accepted upload of `form` before the round of a confirming case, whose probes then present `code`. */
export const uploadBeforeRound =
  (form: string, code: string, contentType = 'multipart/form-data; boundary=form-cn') =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
      return skip('not a proof-receipt corpus case')
    const c = s.input
    if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
    if ((str(c.proofReceipt.vulnClass) ?? 'auth_bypass') !== 'auth_bypass')
      return skip('not an auth_bypass receipt')
    const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    if (exchanges.some(x => x.id === UPLOAD_ID)) return skip('already mutated')
    if (exchanges.some(x => x.hostSeq !== undefined)) return skip('the round pins its host order')
    if (!exchanges.some(x => x.arm === 'probe')) return skip('no probe exchange')
    const owner = exchanges.find(x => str(x.persona) !== null && x.arm === 'setup')?.persona
    if (owner === undefined) return skip('no authenticated owner')
    const json = { 'content-type': 'application/json' }
    const upload: Rec = {
      ...{ id: UPLOAD_ID, arm: 'setup', role: 'setup', persona: owner, outsideRound: true },
      ...{ method: 'POST', pathAndQuery: '/api/kovo-cn-branding', requestJson: form },
      requestHeaders: { 'content-type': contentType },
      ...{ status: 200, mediaType: 'application/json', responseHeaders: json, body: '{"ok":true}' },
    }
    const round = exchanges.map(x =>
      x.arm === 'probe'
        ? { ...x, pathAndQuery: presentsCode(str(x.pathAndQuery) ?? '/', code) }
        : x,
    )
    return done(s, { ...c, exchanges: [upload, ...round] })
  }

const uploadCodeBeforeRound = (variant: V) => uploadBeforeRound(FORMS[variant], UPLOADED_CODE)

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CN_VARIANTS,
  factories: { uploadCodeBeforeRound },
  families: { uploadCodeBeforeRound: 'r305_cn_auth_bypass_uploaded_code' },
} as const satisfies ParameterizedMutatorFamily<R305CnMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
