# tools/ — optional local binaries folder

Drop the pinned scanner binaries here and both local runners find them
automatically (no PATH editing needed):

- `gitleaks` — pinned 8.28.0 — https://github.com/gitleaks/gitleaks/releases
- `trivy`    — pinned 0.77.0  — https://github.com/aquasecurity/trivy/releases

`gate.ps1` prepends this folder to `$env:PATH` and `gate.sh` to `PATH`, so
`./gate.sh check` / `.\gate.ps1 check` picks them up first. semgrep is not a
single binary — install it with pip (see README.md).

Binaries in this folder are machine-local and NEVER committed: `.gitignore`
excludes everything except this README.
