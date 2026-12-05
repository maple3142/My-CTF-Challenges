# Dependency inventory

| Area | Requirement |
| --- | --- |
| Workspace audit | Node.js standard library |
| Root browser tools | Node.js and root `puppeteer-core` dependency |
| Recovered application | Separate Node dependencies in `backup-extracted/` |
| System tools | Chromium and tar |
| Online stage | Reachable challenge service |

`puppeteer-core` does not include Chromium. The retained browser scripts use
a system executable path. The archive retrieval helper uses the saved files in
`.ctf-secrets/` and writes generated archive bytes under `output/`.

The removed recovery scripts used Python, OCR tools, screenshots, and
intermediate key data from a temporary working directory that no longer
exists. They are not current runtime dependencies.

Generated application keys under `backup-extracted/.local/` and Next.js build
files are separate from the saved challenge credentials. They are not required
by the workspace audit. No application setup or online workflow was run as
part of this refactor.
