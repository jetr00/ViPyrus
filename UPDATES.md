# ViPyrus Updates

Shared log for work done across machines. Pull before editing, add a new entry
at the top of the work log, then commit and push so the other machines see it.

## How to use

1. `git pull`
2. Add a dated entry under **Work log** (newest first) with the machine name.
3. Tick off or remove finished items under **Pending work**.
4. Commit with a short, relevant message, e.g. `docs: update cross-machine log`.

## Pending work

- [x] **MalwareBazaar authentication** — completed 2026-12-04. `threat_intel.py`
      reads `ABUSE_CH_API_KEY`, sends the `Auth-Key` header, and reports
      auth/API failures separately from "not found". Validated live with a
      known hash and with a missing key.
- [x] **PyPI name collision** — completed 2026-12-04. Renamed the distribution
      and native module to `vipyrus` (available on PyPI). The existing `pyrus`
      package installs a top-level `pyrus.py`, so the import name was renamed
      too.
- [x] **Sync BM25 profiles with Rust API list** — completed 2026-12-04 via
      Option A: `src/lib.rs` now collects all 15 APIs referenced by
      `MALWARE_PROFILES`. Verified on Windows with signed binaries; the
      ransomware and stealer profiles can now match. Option B (return every
      import and filter in Python, normalizing A/W variants) is deferred.
- [x] **Package the Python app** — completed 2026-12-04. Python modules now live
      in `python/vipyrus/`, the native extension is `vipyrus._native`, and the
      wheel provides `vipyrus` and `vipyrus-gui` console scripts.
- [ ] **Docs and metadata** — add README and project description. The MIT
      license is in place.
- [ ] **Tests and CI checks** — add pytest, ruff, `cargo fmt --check`, and
      clippy; CI currently only builds wheels.
- [ ] **GUI robustness** — wait for a running `QThread` on window close, delete
      finished workers, and consider `py.allow_threads` for large-file parsing.

## Work log

### 2026-12-04 — add MIT license

- Added `LICENSE` (MIT, 2026 ViPyrus contributors).
- Declared the license in `pyproject.toml` and verified the wheel metadata.

### 2026-12-04 — package the Python app (WSL/Windows)

- Moved `orchestrator.py`, `threat_intel.py`, `bm25_engine.py`, and `gui.py`
  into `python/vipyrus/`.
- Exposed the Rust extension as `vipyrus._native` and re-exported
  `inspect_file` from the package.
- Added `vipyrus` and `vipyrus-gui` console scripts and raised
  `requires-python` to 3.10.
- Enabled pyo3 `abi3-py310`, so one wheel supports Python 3.10 and newer.
- Built and installed the wheel in both environments; verified the CLI, GUI
  imports, and wheel contents.

### 2026-12-04 — rename to ViPyrus (WSL/Windows)

- Renamed the distribution and native extension from `PyRus`/`pyrus` to
  `vipyrus`, avoiding the PyPI `pyrus` package (which installs `pyrus.py`).
- Updated `Cargo.toml`, `src/lib.rs` (`#[pymodule]`), `pyproject.toml`,
  `orchestrator.py`, and the GUI/CLI branding.
- Rebuilt both environments and verified `import vipyrus` and PE inspection.

### 2026-12-04 — BM25/Rust API sync (WSL/Windows)

- Expanded `dangerous_apis` in `src/lib.rs` from 5 to 15 names so every token
  in `bm25_engine.py`'s `MALWARE_PROFILES` can reach the BM25 matcher.
- Rebuilt and verified the Windows extension: signed binaries now report the
  previously unreachable APIs (e.g. `certutil.exe` returns the full ransomware
  profile).
- Confirmed all three profiles score; a perfect match normalizes to 0.51.
- Checked 19 signed System32 binaries: all remain `CLEAN`. API matches alone do
  not flip the verdict, which is intentional because several profile APIs are
  generic (`FindFirstFileW`, `DeleteFileW`, `VirtualAlloc`).
- Option B (return every import and filter in Python, normalize A/W variants)
  is deferred.

### 2026-12-04 — cloud error verdicts (WSL)

- `calculate_threat_score` now tracks `cloud_state` as `hit`, `not_found`, or
  `error`.
- A cloud lookup failure produces `UNKNOWN` instead of `CLEAN` when the
  static/BM25 evidence is weak.
- The GUI shows the cloud status and error details; the CLI prints the cloud
  intelligence result.
- Fixed the GUI fallback so a missing cloud state cannot crash the result view.

### 2026-12-04 — MalwareBazaar authentication (WSL)

- `threat_intel.py` now reads `ABUSE_CH_API_KEY` from the environment and sends
  it as the `Auth-Key` header.
- Fixed the endpoint redirect (`/api/v1/`), enabled redirect following, and
  added handling for timeouts, HTTP errors, invalid JSON, API errors, empty
  results, `hash_not_found`, and rejected keys.
- Added `.env.example` with a placeholder; the real `.env` is gitignored.
- Validated live with a known hash (returned `AgentTesla`) and confirmed the
  missing-key path returns a clear configuration error instead of a false
  "No threat match".

### 2026-12-01 — repo hygiene (WSL)

- Added this cross-machine updates log.
- Expanded `.gitignore` to cover Linux/Windows virtualenvs, Rust/maturin and
  Python build output, test/lint/type caches, IDE/OS files, sample binaries,
  and secret files.
- Ran a sensitive-data scan across tracked files and full git history:
  no API keys, tokens, passwords, private keys, or credential files found.
  The only credential reference is `${{ secrets.PYPI_API_TOKEN }}` in
  `.github/workflows/CI.yml`, which is a GitHub Actions secret reference, not
  a value.
- Committed the existing local edits that removed comments/docstrings from
  `bm25_engine.py`, `gui.py`, `orchestrator.py`, and `threat_intel.py`.
- Confirmed the Windows environment (`.venv-win`, Python 3.12.10) is built and
  now ignored by git.
