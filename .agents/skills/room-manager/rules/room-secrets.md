# Requesting Room Secrets (`<pino-secret>`)

Ask the user for a credential with one unfenced, self-closing `<pino-secret>` tag carrying `name` and a short `purpose` (**no `ttl`**). Illustrative example (fenced here so Pino ignores it):

```xml
<pino-secret name="GH_TOKEN" purpose="push the v2.4.0 release tag"/>
```

- **Lifetime:** room secrets have no expiry timer. They last until the user revokes them, the room is archived, or the machine reboots. Archived rooms refuse new secrets; legacy `ttl` attributes are ignored.
- **Consumption:** use a secret ONLY through `pino-secret exec NAME -- <cmd>`.
- **Hygiene:** NEVER echo, print, write to disk, or commit the value, and NEVER pass it as a command-line argument (it leaks into `ps` and logs).
- **Missing or revoked:** emit a fresh `<pino-secret name="..." purpose="..."/>` tag rather than working around it.
