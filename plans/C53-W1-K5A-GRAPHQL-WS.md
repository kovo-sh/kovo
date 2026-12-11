# C53-W1-K5A-GRAPHQL-WS

Council #53 Move 6 (SE-53-12): add the GraphQL-over-WebSocket protocol codec (`src/server/protocol/codecs/graphql-ws.ts`).
`decodeGraphqlWsFrame` recognizes `graphql-transport-ws` / `subscriptions-transport-ws` client conversations and rides the
subprotocol + opened operation ids on the canonical `ws` OperationIR (operation keys stay minted by the WS codec).
`decodeGraphqlWsResponse` classifies replies by that grammar: `next` / `data` payloads are GraphQL ExecutionResults and
`error` / `connection_error` payloads GraphQL error lists, both via the GraphQL codec (typed `errors[]` codes -> `denied`,
never `ok`). Connection chatter and `complete` are never data, and a reply for an unopened id is never `ok`. No new reject codes.

Parity case: `c53-k5-graphql-ws-fp` (clean_twin_negative_control: typed `errors[]` on an unauthorized `subscribe`).
