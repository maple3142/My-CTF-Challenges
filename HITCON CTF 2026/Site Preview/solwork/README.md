# SitePreview workspace

[Current status](status.md) records progress and remaining work. The recovered
application source lives in `backup-extracted/`. The active helper scripts are
at the workspace root and resolve local files from their own directory.

| Location | Purpose |
| --- | --- |
| `backup-extracted/` | Recovered application source and package manifests |
| `tools/` | Workspace maintenance utilities |
| [artifacts/](artifacts/README.md) | Durable, non-secret input evidence |
| `output/` | Disposable generated results; ignored |
| `.ctf-secrets/` | Saved credentials; ignored |
| [DEPENDENCIES.md](DEPENDENCIES.md) | Runtime and system requirements |

The original recovery images and intermediate files no longer exist. The
completed recovery scripts that needed them were deleted. The current stage
uses the saved credentials and recovered source in this folder.

For new work, resolve paths relative to the script location. Store durable
non-secret inputs under `artifacts/`, generated results under `output/`, and
credentials under `.ctf-secrets/` with restrictive permissions. Record
retained evidence in the artifact inventory. Delete redundant or failed
experiments after recording any useful finding.

Run `npm run audit:workspace` to check local imports, document links, common
hard-coded host paths, and external symlinks. The audit is read-only and does
not run challenge code. It can be invoked by absolute path from another
working directory. A passing static audit verifies only these path checks;
it does not verify the online service, system programs, or dynamic references.
