/**
 * What a signed-out request changed by presenting something: one that left a carrier out was refused, and one that sent it
 * was served, in the same universe. Raw host facts: they name the carrier, and never say where its value comes from.
 */
import { answersByUniverse } from '../../core/coverage/run-surface-ledger.ts'
import {
  isServedAnswer,
  presentsFewerCarriers,
  type AnonymousCarrierFootprint,
  type SurfaceAnswer,
} from '../../core/coverage/surface-ledger-types.ts'

/** One side of a split: the carriers sent, and the status they drew. */
export interface CarrierAnswer {
  readonly carriers: AnonymousCarrierFootprint
  readonly status: number
}

/** A refused signed-out request beside a served one that sent every carrier it did, and more. */
export interface AnonymousCarrierSplit {
  readonly refused: CarrierAnswer
  readonly served: CarrierAnswer
}

/** Whether an answer refused its request on who sent it. */
const isAccessRefusal = ({ status }: SurfaceAnswer): boolean => status === 401 || status === 403

/** Every split `answers` hold with the served answer it rests on, first-seen order. An unknown footprint shows none. */
export function anonymousCarrierSplitsOf(
  answers: readonly SurfaceAnswer[],
): readonly { readonly split: AnonymousCarrierSplit; readonly servedBy: SurfaceAnswer }[] {
  const anonymous = answers.filter(a => !a.authenticated)
  return [...answersByUniverse(anonymous).values()].flatMap(drawn =>
    drawn.flatMap(servedBy => {
      const { anonymousCarriers: sent, status } = servedBy
      if (sent === undefined || !isServedAnswer(servedBy)) return []
      return drawn.flatMap(less => {
        const { anonymousCarriers: fewer } = less
        if (fewer === undefined || !isAccessRefusal(less) || !presentsFewerCarriers(fewer, sent))
          return []
        const refused = { carriers: fewer, status: less.status }
        return [{ split: { refused, served: { carriers: sent, status } }, servedBy }]
      })
    }),
  )
}
