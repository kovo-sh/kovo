/** Named wire fields (credential and plain, repeated names included) and the request encodings that carry them. */
import type { Rng } from '../seeded-rng.mts'

export interface WireField {
  readonly name: string
  readonly value: string
  /** A credential slot: its value must leave the capsule. */
  readonly secret: boolean
}

const SECRET_NAMES = [
  'csrf_token',
  'user.token',
  'user[password]',
  'password',
  'access_token',
  'otp',
  'pwd',
]
const PLAIN_NAMES = ['tag', 'tags[]', 'title', 'q']
const PLAIN_VALUES = ['a', 'b', 'a b', 'x&y=z', 'naïve ☂', '100%', '']
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'

export function randomSecret(rng: Rng): string {
  let s = ''
  for (let i = 0; i < 20; i += 1) s += ALPHABET[rng.int(0, ALPHABET.length - 1)]
  return s
}

export const drawField = (rng: Rng): WireField =>
  rng.bool()
    ? { name: rng.pick(SECRET_NAMES), value: randomSecret(rng), secret: true }
    : { name: rng.pick(PLAIN_NAMES), value: rng.pick(PLAIN_VALUES), secret: false }

export const labelOf = (f: WireField): string => `${f.name}=${f.secret ? '<secret>' : f.value}`

type Pairs = readonly WireField[]
const FORM = 'application/x-www-form-urlencoded'
const BOUNDARY = 'kovoLawBoundary7Qx'

export const formText = (fields: Pairs): string =>
  new URLSearchParams(fields.map(f => [f.name, f.value])).toString()
const multipartText = (fields: Pairs): string =>
  [
    ...fields.flatMap(f => [
      `--${BOUNDARY}`,
      `Content-Disposition: form-data; name="${f.name}"`,
      '',
      f.value,
    ]),
    `--${BOUNDARY}--`,
    '',
  ].join('\r\n')
const recordOf = (fields: Pairs) => Object.fromEntries(fields.map(f => [f.name, f.value]))

export interface EncodedBody {
  readonly contentType: string
  readonly text: string
}
export const BODY_ENCODINGS = {
  form: fields => ({ contentType: FORM, text: formText(fields) }),
  multipart: fields => ({
    contentType: `multipart/form-data; boundary=${BOUNDARY}`,
    text: multipartText(fields),
  }),
  json: fields => ({ contentType: 'application/json', text: JSON.stringify(recordOf(fields)) }),
  graphql: fields => ({
    contentType: 'application/json',
    text: JSON.stringify({
      query: 'mutation Save($in: ItemInput!) { save(in: $in) { id } }',
      variables: { in: recordOf(fields) },
    }),
  }),
} as const satisfies Readonly<Record<string, (fields: Pairs) => EncodedBody>>
export type BodyEncoding = keyof typeof BODY_ENCODINGS
