export interface PagePlace {
  readonly origins: readonly string[]
  readonly methods: string
  readonly headers: string
  readonly credentials: boolean
}
interface Asked {
  readonly method: string
  readonly origin: string | undefined
}
export function crossOriginHeaders(place: PagePlace, asked: Asked): Record<string, string>
export function isPreflight(asked: Asked): boolean
