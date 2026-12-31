/**
 * Where one persona hop stands on the broker's own order, beside every stretch in which nobody can say that the persona's
 * session lived. Every hop of that login answered inside one may have been served to nobody signed in.
 */
export interface PersonaSessionStamp {
  /** The login the hop rode, on its origin: gaps void the hops of that one alone. */
  readonly login: string
  /** Broker counter when the hop was answered. */
  readonly answeredAt: number
  readonly gaps: readonly SessionGap[]
  /** The session was over when the hop was answered, or the hop is a served read that cleared the session cookie. */
  readonly isOver: boolean
}

/** From the last request that showed the session alive to the last serve nothing vouches for. */
export interface SessionGap {
  readonly after: number
  readonly until: number
}

export const isInSessionGap = (answeredAt: number, { after, until }: SessionGap): boolean =>
  answeredAt > after && answeredAt <= until
