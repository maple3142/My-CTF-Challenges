# SitePreview challenge status

Last reviewed: 2026-10-12.

## Current state

Earlier work completed reviewer authentication, snapshot extraction, key
reconstruction, and application archive retrieval. A live verification on
2026-10-11 confirmed that the homepage is reachable, previews can be created,
and the reviewer submission reaches the callback server. The retained `/attack`
probe reaches the reviewer, but its cross-origin child-frame navigation fails
with a browser `SecurityError`; the retained `/nested-cookie` route provides a
working reviewer cookie foothold.

The operator Server Action path was also re-run live: it returned HTTP 200,
produced `output/backup.tar.gz` (72,177 bytes, SHA-256
`934a8e3968c49c49fb0b0120e2b387ba96a1c26157bb7915477cd01d23fb085`), and
extracted 50 tar entries into `backup-extracted/` with no unsafe paths. The
recovered source contains 36 regular files.

## Live chain verification

The full chain was re-tested on 2026-10-11, with each gate observed separately:

1. The public homepage returned HTTP 200 and created a preview for the
   callback server's `/nested-cookie` route.
2. Request Review reached the reviewer bot. The callback recorded the
   `cookie` stage with a `token=` cookie of length 1,489 bytes. The cookie
   value is not stored in this document.
3. That reviewer cookie authenticated POST requests to
   `/api/snapshot`. Both `file:///app/.local/jwt-private` and
   `file:///app/.local/jwt-public` returned HTTP 200 JPEG snapshots at
   1200×750.
4. The operator helper authenticated `/settings`, captured the log Server
   Action, rebound its path to `/app/backup.tar.gz`, and received HTTP 200.
5. `gzip -t` passed; the archive contained 50 entries, zero unsafe paths, and
   extraction produced 36 regular files including the expected snapshot,
   settings, and preview viewer sources.

The temporary callback listener was stopped after this verification.

The current working credentials are stored under `.ctf-secrets/`: the operator
private key, operator token, and Server Action key. The archive retrieval helper
now reads the saved local keys directly and resolves its output paths from its
own location. Its output archive goes to ignored `output/`; extracted source
goes to `backup-extracted/`.

The original images and intermediate recovery artifacts disappeared with the
temporary working directory. The completed recovery scripts were removed because
their required inputs no longer exist. The recovery cannot be replayed from this
folder, but the saved credentials and recovered source support the current stage.

## Command-execution finding

The command-execution objective is confirmed live. The reliable sequence is:

1. After a fresh web-container restart, wait for `/` to return HTTP 200 and run
   one clean reviewer snapshot first. In the successful run it returned HTTP 200
   with a 41,015-byte response.
2. Forge the operator Server Action path `__proto__.env` with an environment
   containing `CHROMIUM_USER_FLAGS="--headless --renderer-cmd-prefix=node"` and
   a `NODE_OPTIONS=--import=data:text/javascript,...` marker.
3. Run the reviewer snapshot again. The response may be HTTP 500 (51 bytes),
   but the renderer still executes the imported Node module.

The imported module ran `/bin/sh -c 'printf rce-ok'` and sent the result to the
callback listener. Three callback requests arrived as `/rce-rce-ok` with a
`node` user agent. This proves arbitrary shell command execution in the
renderer process. A local `child_process.spawn` reproduction also confirmed
that Chromium invokes `node` with the Chromium binary as its script argument.

`--` is not needed in `NODE_OPTIONS`; Node rejects it there. The clean snapshot
before pollution is important because applying the pollution first can trigger
a Next Flight/protocol failure before the useful renderer launch.

The repeatable proof is [tools/renderer_node_exec.mjs](tools/renderer_node_exec.mjs).
It defaults to the benign `printf rce-ok` command, listens on port 18099, and
supports `--command`, `--callback-host`, `--callback-port`, and `--wait-ms`.
Restart `src-web-1` after a run to clear the in-memory prototype pollution.

## Retained files

- `backup-extracted/`: recovered application source and its own package lockfile.
- `retrieve_backup.mjs`: current archive retrieval helper.
- `popup_attack_server.mjs` and `req_review.mjs`: retained browser tools.
- `tools/renderer_node_exec.mjs`: clean-snapshot, forged-environment, and
  renderer Node command-execution proof.
- `.ctf-secrets/`: saved working credentials, ignored by Git. The directory is
  mode 700 and each saved file is mode 600.
- `package.json`, `package-lock.json`, and `node_modules/`: root browser-tool
  dependencies.
- [README.md](README.md), [DEPENDENCIES.md](DEPENDENCIES.md), and
  [artifacts/README.md](artifacts/README.md): layout, dependencies, and artifact
  inventory.
- `tools/audit-workspace.mjs`: read-only local-reference audit.

Credential contents, tokens, cookies, and private key material are omitted here.

## Environment and limits

The retained local scripts have no hard-coded paths to the former temporary
working directory or this machine's workspace location. They can resolve their
local files when launched from another working directory. The remote challenge
service, system Chromium executable, and tar remain external requirements.
Application source imports and local document links resolve in this workspace.

The archive helper was run against the online service after the path refactor
using external execution. Its local key loading, file resolution, syntax, and
live response path all succeeded. The callback server required external
execution as well; it recorded reviewer traffic from `172.20.0.3`. No Git
history is available in this folder.

## Next steps

- The assumed command-execution objective is complete; preserve the benign
  default marker in the proof script for repeatable verification.
- Restart `src-web-1` after any proof run so the prototype pollution does not
  persist in the service process.
- Store future durable, non-secret inputs in `artifacts/` and disposable
  results in `output/`; keep credentials under `.ctf-secrets/`.
- Run `npm run audit:workspace` and update this document after each milestone.

## Cleanup record

The duplicate archive and an unused crop generator were deleted earlier after
the extracted source was verified. This refactor removed eight completed
recovery and snapshot scripts whose external inputs had disappeared. It replaced
the archive helper's hard-coded host paths with paths based on this folder and
used the saved local keys. The missing temporary evidence was not archived or
copied. An older external cleanup archive mentioned in prior notes is absent.
