# ViPyrus Updates

Shared log for work done across machines. Pull before editing, add a new entry
at the top of the work log, then commit and push so the other machines see it.

## How to use

1. `git pull`
2. Add a dated entry under **Work log** (newest first) with the machine name.
3. Tick off or remove finished items under **Pending work**.
4. Commit with a short, relevant message, e.g. `docs: update cross-machine log`.

## Pending work

### Next session

- [ ] **Publish `v0.1.0`** — local release prep and the privacy audit are
      complete. Review the rebuilt artifacts, tag `v0.1.0`, create the GitHub
      Release, and upload the five artifacts plus `SHA256SUMS.txt`. GitHub
      Releases only; do not upload to PyPI.
- [ ] **Repo polish** — split `requirements.txt` into runtime/dev, add GitHub
      description/topics/screenshots, and optionally rename the local `pyrus`
      folder (requires recreating both venvs).

### Later

- [ ] **Optional result cache** — a SQLite cache was deliberately deferred; add
      it only if repeated MalwareBazaar lookups become a workflow problem.

### Completed

- [x] **Release privacy audit** — completed 2026-12-17. Audited tracked files,
      18 commits, and release artifacts; rewrote commit emails to GitHub
      noreply; recreated the private GitHub repository to drop legacy PR refs;
      disabled maturin SBOM generation; rebuilt wheels and Windows bundles with
      remapped build paths; regenerated `dist/SHA256SUMS.txt`.
- [x] **v0.1.0 local release prep** — completed 2026-12-17. Verified version and
      metadata, built the sdist and Linux/Windows wheels with `--locked`, built
      Windows CLI/GUI PyInstaller bundles, tested clean wheel installs and
      offline CLI scans on Linux and Windows, smoke-tested the Windows CLI and
      GUI bundles, and generated `dist/SHA256SUMS.txt`.

- [x] **Lean release cleanup** — completed 2026-12-17. Removed GitHub Actions
      workflows and Dependabot configuration so the repository cannot trigger
      billed Actions runs. Kept the product code, local tests, Ruff, coverage,
      and security documentation.

- [x] **Code quality and PE test coverage** — completed 2026-12-17. Added
      Ruff lint/format checks, pytest coverage reporting with CI artifacts,
      and synthetic PE32 fixtures covering sections, imports, capability
      mapping, and packed-section anomalies on Linux and Windows.

- [x] **Security baseline** — completed 2026-12-17. Added the Security workflow
      (gitleaks, cargo audit, pip-audit), Dependabot configuration,
      `SECURITY.md`, `--locked` Cargo/maturin builds, and SHA-256 checksum
      manifests for release artifacts.

- [x] **Static-analysis v2** — completed 2026-12-15. Removed BM25 entirely,
      added per-section entropy/anomalies, API capability mapping with MITRE
      tags, bundled YARA-X rules with optional user rules, and an explainable
      evidence-based verdict. Added 24 Rust tests and rewrote the Python suite;
      added Windows executable and Linux/Windows CI jobs; rewrote the README.

- [x] **Python progress and cancellation integration** — completed 2026-12-11.
      `analyze_target(file_path, progress=None)` forwards `ScanProgress` into
      `inspect_file`, checks cancellation before native scanning, between static
      and cloud phases, and after the cloud lookup; the CLI maps `ScanCancelled`
      to exit 130 and `OSError` to exit 2. The GUI owns one progress object per
      worker, shows determinate progress via a 100 ms `QTimer`, handles
      cancellation separately from errors, stops the timer and schedules
      `deleteLater()` on finished workers, and cancels/waits up to 15 seconds on
      close. Added three orchestrator tests.
- [x] **Native Rust core rewrite and Python API restoration** — completed
      2026-12-10. Streamed SHA-256/entropy, added bounded PE prefix parsing and a
      capped import walk, released the GIL, restored `inspect_file`,
      `ScanProgress`, and `ScanCancelled`, and split the crate into six modules.
      11 Rust tests pass; `cargo fmt --check` and
      `cargo clippy --all-targets -- -D warnings` pass.
- [x] **README and project metadata** — completed 2026-12-10. Replaced the stub
      README with install, usage, architecture, scoring, safety, and testing
      documentation; added description/readme/authors/keywords/URLs to
      `pyproject.toml`; removed the PyPy classifier.
- [x] **Rust/Python tests and Windows CI gate** — completed 2026-12-10. Added
      11 Rust tests and 12 pytest tests covering native reports, progress,
      cancellation, BM25 profiles, scoring verdicts, and mocked MalwareBazaar
      responses. Added `.github/workflows/tests.yml` to run `cargo fmt --check`,
      clippy, Rust tests, wheel build, and pytest on Windows.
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
      ransomware and stealer profiles can now match. Option B is tracked under
      Later.
- [x] **Package the Python app** — completed 2026-12-04. Python modules now live
      in `python/vipyrus/`, the native extension is `vipyrus._native`, and the
      wheel provides `vipyrus` and `vipyrus-gui` console scripts.
- [x] **MIT license** — completed 2026-12-04. `LICENSE` contains the MIT text;
      `pyproject.toml` declares `license = "MIT"` and includes the license file
      in the wheel metadata.

## Work log

### 2026-12-17 — release privacy audit and artifact rebuild (WSL/Windows)

- Audited all 33 tracked files, all 18 commits, commit metadata, `.env.example`,
  historical workflows, and release archives for secrets and personal data.
  Gitleaks found no leaks in history, tracked files, or extracted artifacts;
  the local `.env` key value did not appear in any Git object, tracked file, or
  release artifact. Only the placeholder `.env.example` and historical workflow
  secret references contained key-like names.
- Rewrote all 18 commit author/committer emails from the personal Gmail address
  to `206045602+jetr00@users.noreply.github.com` and force-pushed `main`.
  Old Dependabot PR refs still exposed the pre-rewrite commits, so the private
  GitHub repository was deleted and recreated before pushing the clean history.
- Added `[tool.maturin.sbom]` with `rust = false` and `auditwheel = false` so
  generated wheels do not embed absolute build-machine paths.
- Rebuilt the sdist, Linux/Windows wheels, and Windows CLI/GUI bundles from
  clean source copies with `--remap-path-prefix` for Cargo registry, toolchain,
  and project paths; regenerated `dist/SHA256SUMS.txt`; re-audited every
  artifact and verified fresh installs, offline scans, and bundle smoke tests.

### 2026-12-15 — static-analysis v2 and BM25 removal (WSL)

- Removed `rank_bm25`, `bm25_engine.py`, BM25 scoring, imports, GUI rows, tests,
  and documentation.
- Rust: streamed SHA-256/entropy in 1 MiB chunks; bounded PE prefix parsing;
  per-section entropy and anomaly flags; deduplicated anomalies; API capability
  table with A/W normalization, severity weights, descriptions, and MITRE tags;
  YARA-X 1.25 with bundled starter rules and optional user rules.
- Report now includes `capabilities`, `sections`, `anomalies`, `packed`,
  `import_count`, `yara_matches`, `yara_rules`, and `yara_error` while keeping
  the legacy fields.
- Python: `.env` loading from `VIPYRUS_ENV_FILE`, the data directory, or the
  working directory; MalwareBazaar retries/timeouts/rate limits/offline mode;
  explainable evidence scoring with per-source caps and a cloud-hit floor.
- GUI: threat-intel reputation, whole-file/section entropy, API capabilities,
  YARA-X matches, evidence breakdown, and optional rules selection.
- CI: Linux + Windows Rust tests, Linux/Windows wheel + pytest matrix, and a
  PyInstaller Windows executable workflow.
- Added 24 Rust tests and rewrote the Python suite for scoring, orchestration,
  configuration, and mocked threat-intel responses.
- Local verification: `cargo fmt --check`, clippy with `-D warnings`, 24 Rust
  tests, wheel build, and pytest all pass. The local Linux linker needed a
  temporary `libpython3.12.so` symlink because the distro package lacks the
  unversioned dev symlink; CI Python distributions provide it.

### 2026-12-11 — Python progress, cancel, and GUI lifecycle (WSL)

- Wired `ScanProgress` through `analyze_target`: cancellation is checked before
  native scanning, after the static report, and after the cloud lookup. The CLI
  now exits with 130 on cancellation and 2 on file I/O errors.
- Added a determinate GUI progress bar, a Cancel button, and a 100 ms timer that
  polls `progress.percent`. `ScanCancelled` shows "Analysis cancelled" instead
  of an error dialog; closing the window cancels the scan and waits up to 15
  seconds for the worker.
- Fixed the GUI timer setup during verification: `_progress_timer` was started
  and stopped but never constructed, which would have raised `AttributeError` on
  the first analysis.
- Added `tests/test_orchestrator.py` covering progress forwarding, pre-cancelled
  scans, and cancellation between the static and cloud phases.
- Verified in WSL: `cargo fmt --check`, clippy, and 10 Linux Rust tests pass
  (11 on Windows); pytest reports 14 passed and 1 Windows-only skip; the CLI
  completes a scan; and an offscreen Qt smoke test completed a scan and
  cancelled a 2 GB sparse-file scan without leaving a running worker.
- Verified on Windows: rebuilt and reinstalled the wheel, `pip check` passes,
  all 15 pytest tests pass, and the CLI scan completes. CI will rerun the suite
  on push.
- README now documents the GUI progress and cancellation behavior.

### 2026-12-11 — fix Windows CI dependency install (WSL/Windows)

- The first Windows 3.12/3.13 CI run failed during pytest collection because the
  workflow installed the wheel with `--no-deps`; `httpx` and `rank_bm25` were
  missing even though the wheel metadata declared them.
- Updated `.github/workflows/tests.yml` to install the wheel with its declared
  dependencies and run `python -m pip check` before pytest.
- No application code changed; the local Windows and Linux test suites already
  passed because those environments had the runtime dependencies installed.

### 2026-12-10 — native core rewrite and release prep (WSL/Windows)

- Replaced the old whole-file Rust inspector with a streaming implementation:
  SHA-256 and Shannon entropy are computed in 1 MiB chunks through `BufReader`;
  multi-GB files are never read into memory.
- Split `src/lib.rs` into `error.rs`, `hash.rs`, `pe.rs`, `progress.rs`,
  `scan.rs`, and a small PyO3 boundary in `lib.rs`.
- Added bounded PE parsing: a 64 MiB prefix, header/section validation, import
  directory mapping through goblin, 256-descriptor and 4096-thunk caps per DLL,
  512-byte import-name cap, warning cap, and panic containment with
  `catch_unwind`.
- Fixed import-name extraction: goblin's `try_name` starts at the hint field, so
  the parser now skips the 2-byte hint and reads a bounded NUL-terminated string.
  This eliminated bogus invalid-UTF-8 warnings on real binaries.
- Restored the Python API: `inspect_file(file_path, progress=None)`,
  `ScanProgress`, and `ScanCancelled`. Scans run under `Python::detach`, so the
  GIL is released.
- Added Rust tests for entropy, known SHA-256, progress, cancellation, bounded
  reads, non-PE input, and parsing the test executable as a real PE.
- Verified on Windows: 11 Rust tests pass; `cargo fmt --check` and
  `cargo clippy --all-targets -- -D warnings` pass.
- Built `vipyrus-0.1.0-cp310-abi3-win_amd64.whl`, force-installed it into
  `.venv-win`, and verified `import vipyrus`, non-PE handling, progress reaching
  100%, `python.exe` PE parsing, and `certutil.exe` matching the ransomware
  profile APIs (`CryptAcquireContextW`, `CryptEncrypt`, `FindFirstFileW`,
  `FindNextFileW`, `DeleteFileW`, plus `VirtualAlloc`).
- Secret audit before push: `.env` is untracked and has never existed in git
  history; the local key value was searched across all commits and the working
  tree and was not found outside `.env`; only `.env.example` is tracked. No key
  or token value was printed.
- Removed the unused `memmap2` dependency, removed the stale
  `src/old_lib.rs` backup, and deleted stale native `.so`/`.pyd` artifacts before
  rebuilding.
- Expanded `README.md` with install, usage, architecture, scoring, safety, and
  testing details; added Python package description, readme, authors, keywords,
  and project URLs; removed the PyPy classifier.
- Added 12 pytest tests for native reports/progress, BM25 profiles, scoring
  verdicts, and mocked MalwareBazaar responses; added a Windows `tests.yml`
  workflow that runs formatting, clippy, Rust tests, a wheel build, and pytest.
- Remaining before a tagged release: Python progress/cancel wiring, GUI thread
  lifecycle, `.env` loading and `%LOCALAPPDATA%` cache, retries/offline behavior,
  PyInstaller `.exe`, ruff, Defender/SmartScreen guidance, and the PyPI publish
  step.
- Known scoring behavior remains: BM25 normalization tops out near `0.51`, so
  static-only scores max around `44/100`; `MALICIOUS` effectively requires a
  cloud hit or exceptionally strong static evidence.

### 2026-12-04 — session wrap-up (WSL)

- Updated the pending work list and recorded the next-session priorities.
- Current state: `main` synced at `2d8ba25`; WSL and Windows builds pass;
  `vipyrus` wheels include the CLI, GUI modules, and MIT license.
- Next up: README/metadata, tests/CI, GUI robustness, then the first PyPI
  release.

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
