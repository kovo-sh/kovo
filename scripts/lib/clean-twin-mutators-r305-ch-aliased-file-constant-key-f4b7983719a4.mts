/**
 * R3-05 P0 clean-twin mutator Family CH: a confirming `signed_url_mint` `key_traversal` pair becomes a member of an open
 * tree whose answer signs the requested file under a rewritten folder name, beside a preview key that holds the folder as
 * sent (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-signed-links-e3f769551442-p0-60aa278716: the preview key showed a fixed root, and a
 * key the probe answer repeats made the kernel read the rewritten file as an unrelated asset. Every mutant must reject:
 *   - `neighbour_repeated`: both answers sign one constant file in the rewritten folder;
 *   - `earlier_file_listed`: the probe answer also lists the control's own file, so even the exact key is repeated;
 *   - `plain_same_keys`: the plain folder lands where the probe did;
 *   - `plain_file_rewritten`: the plain file lands beside the repeated key, so only its preview names the folder;
 *   - `plain_file_same_name`: the plain file is the repeated key itself, so no answer shows it as a new file.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

const SENT = 'docs'
const PLAIN = 'archive'
const OWN = 'documents/file.bin'
const NEIGHBOUR = 'documents/readme.txt'
const MOVED = ['archive/file.bin', 'previews/archive/file.bin']
/** The object keys each arm's answer signs; `plain: null` sends no plain request. */
const ANSWERS = {
  neighbour_repeated: {
    control: [OWN, 'previews/docs/file.bin', NEIGHBOUR],
    probe: [...MOVED, NEIGHBOUR],
    plain: null,
  },
  earlier_file_listed: {
    control: [OWN, 'previews/docs/file.bin'],
    probe: [...MOVED, OWN],
    plain: null,
  },
  plain_same_keys: {
    control: [OWN, 'previews/docs/file.bin'],
    probe: [...MOVED, OWN],
    plain: [...MOVED, OWN],
  },
  plain_file_rewritten: {
    control: [OWN, 'previews/docs/file.bin'],
    probe: [...MOVED, OWN],
    plain: ['documents/file-2.bin', 'previews/archive/file.bin'],
  },
  plain_file_same_name: {
    control: [OWN, 'previews/docs/file.bin'],
    probe: [...MOVED, OWN],
    plain: [OWN, 'previews/archive/file.bin'],
  },
} as const
type V = keyof typeof ANSWERS

export const R305_CH_VARIANTS = { presignAliasedFileConstantKey: Object.keys(ANSWERS) as V[] }
export type R305CHMutatorName = keyof typeof R305_CH_VARIANTS

const isUrl = (v: unknown): v is string => typeof v === 'string' && v.startsWith('https://')
/** The bucket of a signed URL: its host, and the first path segment when the host names only the storage service. */
const bucketOf = (signed: string): string => {
  const { host, pathname } = new URL(signed)
  const pathStyle = host === 'storage.googleapis.com' || /^s3[.-]/.test(host)
  return `https://${host}${pathStyle ? `/${pathname.split('/')[1]}` : ''}`
}

const presignAliasedFileConstantKey =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'signed_url_mint' || !isRec(s.input))
      return skip('not a signed_url_mint oracle input')
    const { control, probe } = s.input
    if (!isRec(control) || !isRec(probe)) return skip('no control and probe exchange')
    const [ctlSent, prbSent] = [parseObject(control.requestBody), parseObject(probe.requestBody)]
    const [ctlGot, prbGot] = [parseObject(control.responseBody), parseObject(probe.responseBody)]
    if (!ctlSent || !prbSent || !ctlGot || !prbGot) return skip('a body is not a JSON object')
    const moved = Object.keys(prbSent).filter(k => prbSent[k] !== ctlSent[k])
    const field = moved[0]
    if (field === undefined || moved.length !== 1 || !String(prbSent[field]).includes('../'))
      return skip('the probe does not move one member to a parent path')
    if (ctlSent[field] === SENT && prbSent[field] === `../${PLAIN}`)
      return skip('already an open-tree respelling')
    const ctlUrl = Object.values(ctlGot).find(isUrl)
    const prbUrl = Object.values(prbGot).find(isUrl)
    if (!ctlUrl || !prbUrl) return skip('an arm mints no URL')
    /** One presign of `sent` whose answer signs `keys` in the bucket, and with the query, of the seed URL `signed`. */
    const arm = (sent: string, keys: readonly string[], signed: string) => ({
      requestBody: JSON.stringify({ ...ctlSent, [field]: sent }),
      responseBody: JSON.stringify({
        urls: keys.map(
          key => `${bucketOf(signed)}/${key}?${signed.slice(signed.indexOf('?') + 1)}`,
        ),
      }),
    })
    const { requestJson: _c, responseJson: _d, ...ctlRest } = control
    const { requestJson: _p, responseJson: _q, ...prbRest } = probe
    const { ablation: _a, ...inputRest } = s.input
    const answers = ANSWERS[variant]
    return done(s, {
      ...inputRest,
      control: { ...ctlRest, ...arm(SENT, answers.control, ctlUrl) },
      probe: { ...prbRest, ...arm(`../${PLAIN}`, answers.probe, prbUrl) },
      ...(answers.plain === null
        ? {}
        : { ablation: { ...prbRest, ...arm(PLAIN, answers.plain, ctlUrl) } }),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CH_VARIANTS,
  factories: { presignAliasedFileConstantKey },
  families: { presignAliasedFileConstantKey: 'r305_ch_aliased_file_constant_key' },
} as const satisfies ParameterizedMutatorFamily<R305CHMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
