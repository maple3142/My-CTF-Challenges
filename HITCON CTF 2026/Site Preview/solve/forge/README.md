# SitePreview compatibility check

The current app exposes an unlisted operator page at `/settings`. Its inline Server Action carries the dotted setting path as its encrypted capture and writes the client-supplied value to that path, so a forged capture such as `__proto__.pipe` turns the setter into a server-side prototype pollution. `pollute.mjs` forges both requirements — the capture and the RSA operator JWT — from recovered parameters.

## Forge the settings action

Populate `params.mjs` with the recovered RSA private key, effective Server Action key, compiled settings action ID, target base URL, and `jwtCookieName: 'token'`.

```bash
npm run pollute                                        # __proto__.pipe = true
npm run pollute -- --path __proto__.env --value '{"PATH":"/usr/bin:/bin"}'
npm run pollute -- --path viewport.width --value 800   # ordinary operator use
```

The command encrypts a genuine bound Flight capture containing `--path`, signs an operator JWT with `{ role: 'operator' }` and issuer and audience `sitepreview`, invokes the compiled action with the JSON `--value` as its argument, and prints the action result. `--path` defaults to `__proto__.pipe` and `--value` to `true`.

## Current contracts

| Endpoint                         | Request                                                                  | Result                                                                                                     |
| -------------------------------- | ------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| `POST /api/previews`             | JSON `{ "url": "https://example.com/" }`                                 | 201 JSON `{ "id": "...", "previewUrl": "/preview/..." }`                                                   |
| `GET /preview/[id]`              | Unlisted preview ID                                                      | Preview page with a fixed `/render/[id]` iframe                                                            |
| `GET /render/[id]`               | Unlisted preview ID                                                      | Awaiting snapshot, or an approved display artifact                                                         |
| `POST /api/review`               | JSON `{ "id": "..." }`                                                   | 202 JSON `{ "id": "...", "status": "queued" }`; repeated requests for a queued ID are idempotent           |
| `POST /api/snapshot`             | JSON `{ "id": "...", "url": "https://example.com/" }`; `url` is optional | Requires a reviewer cookie; returns a private JPEG for an authorized capture, or 401 for anonymous callers |
| `POST /settings` with `Next-Action` | Encrypted bound capture plus the new value                            | Requires an operator JWT; writes the captured dotted path with the supplied value                          |

Review states are `pending`, `queued`, and `reviewed`. **Queued means the request was accepted by the bot; it does not mean a public snapshot was approved.** The app submits the record's stored URL to the bot, which visits it as a top-level page. Public preview creation itself does not visit the submitted website, and the renderer does not embed it.

Reviewer and operator access both use a role-only RSA JWT in the script-readable `token` cookie; the bot obtains the reviewer one through `/login`. Raw captures are separate from approved public display artifacts.

JSON endpoints use a separate same-origin check and `request.json()`. Reviewer captures also accept local `file:` URLs. The old `/api/capture` and Publish action are unavailable. See [the web app README](../../web/README.md) for app startup and reviewer integration details.
