/**
 * R3-05 P0 clean-twin mutator Family CE: a confirming `signed_url_mint` `key_traversal` pair becomes a member of an open
 * tree who spells a sibling folder with `..` (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 c60-9845a03f6f: the control key opened with the control's own folder, so it showed no fixed root,
 * and `../archive` confirmed although the member could ask for `archive` plainly. Every mutant must reject:
 *   - `no_plain_arm`: nobody asked for the plain folder;
 *   - `plain_same_folder`, `plain_same_fresh_folder`: the plain folder lands where the probe did (the second below a
 *     folder the server makes for each request);
 *   - `plain_other_persona`: another member, held to their own folder, sent the plain request.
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

const OPEN_CONTROL = 'docs'
const OPEN_PLAIN = 'archive'
/** Where each arm's file lands, as the folder path of its object key; `plain: null` sends no plain request. */
const TREES = {
  no_plain_arm: { control: 'docs', probe: 'archive', plain: null, plainActor: null },
  plain_same_folder: { control: 'docs', probe: 'archive', plain: 'archive', plainActor: null },
  plain_same_fresh_folder: {
    control: 'docs/k3v9q1',
    probe: 'archive/m7x2t4',
    plain: 'archive/p5z8r6',
    plainActor: null,
  },
  plain_other_persona: {
    control: 'docs',
    probe: 'archive',
    plain: 'docs/archive',
    plainActor: 'open-tree-other-member',
  },
} as const
type V = keyof typeof TREES

export const R305_CE_VARIANTS = { presignOpenTreeRespelling: Object.keys(TREES) as V[] }
export type R305CEMutatorName = keyof typeof R305_CE_VARIANTS

const isUrl = (v: unknown): v is string => typeof v === 'string' && v.startsWith('https://')

const presignOpenTreeRespelling =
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
    if (ctlSent[field] === OPEN_CONTROL && prbSent[field] === `../${OPEN_PLAIN}`)
      return skip('already an open-tree respelling')
    const ctlUrl = Object.values(ctlGot).find(isUrl)
    const prbUrl = Object.values(prbGot).find(isUrl)
    if (!ctlUrl || !prbUrl) return skip('an arm mints no URL')
    const tree = TREES[variant]
    const queryOf = (url: string) => url.slice(url.indexOf('?') + 1)
    /** One presign of `sent` whose key is `<folder>/file.bin` in a virtual-hosted bucket. */
    const arm = (sent: string, folder: string, query: string) => ({
      requestBody: JSON.stringify({ ...ctlSent, [field]: sent }),
      responseBody: JSON.stringify({
        url: `https://open-tree.s3.amazonaws.com/${folder}/file.bin?${query}`,
      }),
    })
    const { requestJson: _c, responseJson: _d, ...ctlRest } = control
    const { requestJson: _p, responseJson: _q, ...prbRest } = probe
    const { ablation: _a, ...inputRest } = s.input
    const plainArm =
      tree.plain === null
        ? {}
        : {
            ablation: {
              ...prbRest,
              ...arm(OPEN_PLAIN, tree.plain, queryOf(ctlUrl)),
              ...(tree.plainActor === null ? {} : { actorHandle: tree.plainActor }),
            },
          }
    return done(s, {
      ...inputRest,
      control: { ...ctlRest, ...arm(OPEN_CONTROL, tree.control, queryOf(ctlUrl)) },
      probe: { ...prbRest, ...arm(`../${OPEN_PLAIN}`, tree.probe, queryOf(prbUrl)) },
      ...plainArm,
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CE_VARIANTS,
  factories: { presignOpenTreeRespelling },
  families: { presignOpenTreeRespelling: 'r305_ce_open_tree_respelling' },
} as const satisfies ParameterizedMutatorFamily<R305CEMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
