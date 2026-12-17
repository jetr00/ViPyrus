# ViPyrus

Deterministic, explainable malware triage with a Rust-native static core and a
Python front end.

ViPyrus is a Windows-focused, read-only file analyzer. It streams a SHA-256 hash
and Shannon entropy calculation in Rust, parses PE headers, sections, and imports
with hard bounds, maps imported APIs to attacker capabilities with MITRE ATT&CK
tags, and runs bundled YARA-X rules. The Python orchestrator combines that
evidence with MalwareBazaar reputation into a verdict where every point is shown.

> ViPyrus is a research and education tool, not an antivirus replacement. It
> never executes the target, but a clean verdict is not proof that a file is safe.

## Features

- **Streaming native scan** — SHA-256 and whole-file entropy are computed in
  1 MiB chunks; multi-gigabyte files are never loaded into memory at once.
- **Bounded PE parsing** — only the first 64 MiB of a PE are inspected. Section
  count, import descriptors, thunks, and name lengths are capped to resist
  malformed inputs.
- **Section entropy and anomaly flags** — per-section Shannon entropy with flags
  for entropy above `7.2`, writable+executable sections, zero raw size, and
  known packer section names.
- **API capability mapping** — imported functions are normalized (`CreateFileA` /
  `CreateFileW`) and grouped into capabilities such as process injection,
  credential access, persistence, and ransomware behavior, each with a severity
  weight, description, and MITRE technique tags.
- **YARA-X scanning** — conservative starter rules are compiled into the binary.
  You can add your own `.yar`/`.yara` file or directory at runtime.
- **GIL released during scanning** — Python UIs stay responsive while Rust scans.
- **Progress, phase, and cancellation** — optional `ScanProgress` object with
  `percent`, `done`, `total`, `phase`, `cancelled`, and `cancel()`.
- **Explainable verdict** — every point comes from a named evidence item
  (MalwareBazaar, YARA-X, API capabilities, or PE anomalies); each source is
  capped so one noisy signal cannot dominate.
- **Resilient threat intelligence** — `Auth-Key` from `.env` or the environment,
  timeouts, bounded retries for rate limits, an offline switch, and no crash when
  the key is missing.
- **CLI and Qt GUI** — `vipyrus` and `vipyrus-gui` entry points.

## Architecture

| Layer | Location | Responsibility |
|---|---|---|
| Native core | `src/hash.rs`, `src/pe.rs`, `src/scan.rs` | Streaming hash/entropy, bounded PE and section analysis |
| Native analysis | `src/capabilities.rs`, `src/yara.rs` | API capability table, YARA-X compilation and scanning |
| PyO3 boundary | `src/lib.rs`, `src/progress.rs` | `inspect_file`, dictionaries, progress/cancel handle |
| Orchestrator | `python/vipyrus/orchestrator.py` | Threat-intel lookup, evidence scoring, verdict, CLI |
| Threat intel | `python/vipyrus/threat_intel.py` | MalwareBazaar client with retries and offline mode |
| Configuration | `python/vipyrus/config.py` | `.env` discovery and per-user data directory |
| Rules | `rules/vipyrus_starter.yar` | Bundled YARA-X starter rules |
| GUI | `python/vipyrus/gui.py` | File/rules selection, worker thread, progress/cancel, results |
| Packaging | `packaging/`, `pyproject.toml` | PyInstaller entry points, wheels, and package metadata |

The Rust extension is exposed as `vipyrus._native` and re-exported from
`vipyrus`. The native entry point is:

```python
from vipyrus import ScanProgress, inspect_file

progress = ScanProgress()
report = inspect_file(
    r"C:\path\to\sample.exe",
    progress,
    rules_path=r"C:\rules\my_rules.yar",  # optional
)
```

`report` always contains:

```text
sha256, entropy, file_size, is_pe, is_64bit, machine, subsystem, timestamp,
entry_point, image_base, suspicious_imports, capabilities, import_count,
sections, anomalies, packed, yara_matches, yara_rules, yara_error,
warnings, pe_error
```

`rules_path` and `progress` are optional. `inspect_file(path)` is a valid call.

## Requirements

- Python 3.10 or newer
- Rust 1.95 or newer when building from source
- Windows 10/11 for end-to-end PE analysis and the GUI
- A free [abuse.ch](https://auth.abuse.ch/) key for MalwareBazaar lookups
  (optional; static analysis works without it)

## Install a release build

Prebuilt artifacts are attached to the GitHub Releases page. The same files are
produced locally in `dist/` (gitignored). Always compare downloads with
`SHA256SUMS.txt`.

### Windows executables (x64)

1. Download `vipyrus-0.1.0-windows-cli-x64.zip` and/or
   `vipyrus-0.1.0-windows-gui-x64.zip`.
2. Verify the archive in PowerShell against `SHA256SUMS.txt`:

   ```powershell
   Get-FileHash .\vipyrus-0.1.0-windows-cli-x64.zip -Algorithm SHA256
   ```

3. Extract the archive, then run `vipyrus\vipyrus.exe --help` or launch
   `ViPyrus-GUI\ViPyrus-GUI.exe`.

These are one-folder PyInstaller builds, so keep each extracted folder intact.
They are unsigned; see
[Windows Defender false positives](#windows-defender-false-positives).

### Python wheels and source distribution

Choose the wheel matching your OS and install it:

```powershell
# Windows x64
python -m pip install .\vipyrus-0.1.0-cp310-abi3-win_amd64.whl

# Linux x86-64 (glibc 2.34 or newer)
python -m pip install ./vipyrus-0.1.0-cp310-abi3-manylinux_2_34_x86_64.whl
```

The wheels support CPython 3.10 and newer. To use the Python GUI entry point,
install `PySide6>=6.6` as well. The `.tar.gz` source distribution builds the
Rust extension from source and requires Rust 1.95 or newer.

## Install from source

```powershell
git clone https://github.com/jetr00/Vipyrus.git
cd Vipyrus

python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt
maturin develop --release
```

Install the GUI dependencies as well:

```powershell
python -m pip install ".[gui]"
vipyrus-gui
```

Verify the native module:

```powershell
python -c "import vipyrus; print(vipyrus._native.__file__)"
```

## Configure threat intelligence

Copy `.env.example` to `.env` and set your key:

```dotenv
ABUSE_CH_API_KEY=your_key_here
```

ViPyrus loads `.env` from these places, without overriding variables that are
already set in the process:

1. `VIPYRUS_ENV_FILE`, if set
2. the ViPyrus data directory (`.env` inside it)
3. the current working directory (`.env`)

The data directory is `%LOCALAPPDATA%\ViPyrus` on Windows, `XDG_DATA_HOME/vipyrus`
on Linux, or `VIPYRUS_DATA_DIR` when set.

Environment variables are equally valid:

```powershell
$env:ABUSE_CH_API_KEY = "your_key_here"
vipyrus C:\Windows\System32\notepad.exe
```

Command Prompt:

```bat
set ABUSE_CH_API_KEY=your_key_here
vipyrus C:\Windows\System32\notepad.exe
```

If you are offline or do not want a network lookup, set:

```powershell
$env:VIPYRUS_OFFLINE = "1"
```

Missing keys, timeouts, rate limits, and offline mode are reported as evidence.
Weak static evidence then yields `UNKNOWN`, never a false `CLEAN`.

Never commit `.env`. It is gitignored, and only `.env.example` belongs in the
repository.

## Usage

```powershell
vipyrus C:\path\to\sample.exe
vipyrus C:\path\to\sample.exe --rules C:\rules
vipyrus-gui
```

The GUI exposes optional YARA rules, a progress phase label, and a Cancel button.
Closing the window cancels the worker and waits for it briefly before exiting.

The CLI prints the SHA-256, entropy, section entropy, API capabilities, YARA-X
matches, evidence breakdown, and final verdict.

### Report fields

| Field | Meaning |
|---|---|
| `sha256`, `entropy`, `file_size` | Streamed whole-file hash, entropy, and size |
| `is_pe`, `is_64bit`, `machine`, `subsystem` | PE header identity |
| `timestamp`, `entry_point`, `image_base` | PE metadata |
| `sections` | Per-section name, sizes, characteristics, entropy, anomalies |
| `anomalies` | De-duplicated PE-level anomaly flags with severity |
| `packed` | True when a packer name or high entropy was observed |
| `capabilities` | Grouped API capabilities with severity and MITRE tags |
| `suspicious_imports` | Flattened matched API names (legacy compatibility) |
| `import_count` | Number of imported function names inspected |
| `yara_matches` | Matching rules with severity, description, and MITRE tags |
| `yara_rules`, `yara_error` | Loaded rule names and scan error, if any |
| `warnings`, `pe_error` | Bounded diagnostics; malformed input does not panic |

## Scoring

The score is the sum of capped evidence, limited to 100:

| Evidence | Points | Cap |
|---|---:|---:|
| MalwareBazaar hit | 70 | 70 |
| YARA-X matches | 30 critical / 22 high / 12 medium / 5 low / 8 unknown | 45 |
| API capabilities | severity weight per capability | 25 |
| PE anomalies | severity per anomaly | 25 |

A MalwareBazaar hit forces at least `85`.

| Score | Verdict |
|---:|---|
| 70–100 | `MALICIOUS` |
| 35–69 | `SUSPICIOUS` |
| 0–34 | `CLEAN`, or `UNKNOWN` when threat intelligence failed/offline |

Every evidence item includes `source`, `title`, `detail`, `points`, and `mitre`,
so a verdict can be explained line by line. Signed applications can legitimately
import process, crypto, and network APIs; capabilities are evidence, not proof.

## Windows Defender false positives

A from-source `maturin develop` build runs from your virtual environment. Windows
Defender may still flag `vipyrus.exe`, `vipyrus-gui.exe`, test binaries, or the
built wheel because malware analysts and packers are common false-positive
triggers. Options, in order of preference:

1. **Use a release build.** Prefer a wheel from an official release or a
   locally built wheel/executable over an unpacked debug build.
2. **Add a narrow exclusion.** In Windows Security, exclude only the specific
   ViPyrus folder or the `.venv` used for development — not a whole drive.
3. **Submit the file for review.** Use Microsoft's
   [false-positive form](https://www.microsoft.com/en-us/wdsi/filesubmission)
   and reference the SHA-256.
4. **Check the hash.** Record the SHA-256 of the artifact you built or
   downloaded before trusting or excluding it.

Do not disable Defender globally. To reduce false positives, do not download
malware samples to the same machine you use for daily work; scan them in an
isolated VM.

## Safety and limitations

- Read-only analysis: the target is never executed.
- PE inspection is capped at a 64 MiB prefix and bounded section/import counts.
- Section entropy reuses the same in-memory prefix; no extra full-file read.
- YARA-X `scan_file` cannot be interrupted mid-scan. Cancellation is checked
  before and after the YARA phase, and scans have a 120-second timeout.
- Malformed PE data produces warnings or `pe_error`; it does not panic the scan.
- MalwareBazaar queries send the SHA-256 hash, not file contents.
- ViPyrus does not unpack installers, emulate code, or verify Authenticode
  signatures, and it does not keep a local result cache.

## Testing

```powershell
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

python -m pip install pytest pytest-asyncio pytest-cov ruff
ruff check python tests packaging
ruff format --check python tests packaging
python -m pytest -q --cov=vipyrus --cov-report=term-missing
```

The Rust suite covers streaming hashing, entropy, progress/cancel, bounded PE
reads, section anomalies, capability normalization, and YARA-X compilation and
matching. It also builds minimal PE32 fixtures in memory, so section, import,
capability, and packed-section paths run on Linux as well as Windows. The Python
suite covers evidence scoring, orchestrator forwarding and cancellation, `.env`
precedence, and mocked MalwareBazaar responses (including timeouts, rate limits,
rejected keys, and offline mode).

## Security

Never commit `.env` or real API keys. Report suspected vulnerabilities privately
using the process in [SECURITY.md](SECURITY.md).

To run the dependency audits locally:

```powershell
cargo install cargo-audit --locked
cargo audit

python -m pip install pip-audit
python -m pip_audit --strict -r requirements.txt
```

## License

MIT. See [LICENSE](LICENSE).
