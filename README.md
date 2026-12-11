# ViPyrus

Hybrid malware analysis with Rust-native static inspection and Python heuristics.

ViPyrus is a Windows-focused, read-only file analyzer. It streams a SHA-256 hash
and Shannon entropy calculation in Rust, parses PE headers and imports with hard
bounds, then combines that evidence with MalwareBazaar threat intelligence and a
small BM25 behavior-profile matcher.

> ViPyrus is a research and education tool, not an antivirus replacement. It
> never executes the target, but a clean verdict is not proof that a file is safe.

## Features

- **Streaming native scan** — SHA-256 and entropy are computed in 1 MiB chunks;
  multi-gigabyte files are never loaded into memory at once.
- **Bounded PE parsing** — only the first 64 MiB of a PE are inspected; import
  descriptors, thunks, and name lengths are capped to resist malformed inputs.
- **GIL released during scanning** — Python UIs stay responsive while Rust scans.
- **Progress and cancellation** — optional `ScanProgress` object with `percent`,
  `done`, `total`, `cancelled`, and `cancel()`.
- **Responsive GUI** — determinate progress, a Cancel button, and clean `QThread`
  shutdown when the window closes.
- **Cloud intelligence** — optional MalwareBazaar lookup by SHA-256.
- **Hybrid scoring** — deterministic static score plus BM25 profile similarity.
- **CLI and Qt GUI** — `vipyrus` and `vipyrus-gui` entry points.

## Architecture

| Layer | Location | Responsibility |
|---|---|---|
| Native core | `src/` | Streaming hash/entropy, bounded PE parsing, PyO3 boundary |
| Orchestrator | `python/vipyrus/orchestrator.py` | Cloud lookup, scoring, verdict, CLI |
| Threat intel | `python/vipyrus/threat_intel.py` | MalwareBazaar API client |
| BM25 profiles | `python/vipyrus/bm25_engine.py` | Behavior-profile similarity |
| GUI | `python/vipyrus/gui.py` | File selection, analysis worker, progress/cancel, results |

The Rust extension is exposed as `vipyrus._native` and re-exported from
`vipyrus`. The only native entry point is:

```python
from vipyrus import inspect_file, ScanProgress

progress = ScanProgress()
report = inspect_file(r"C:\path\to\sample.exe", progress)
```

`report` always contains:

```text
sha256, entropy, file_size, is_pe, is_64bit,
suspicious_imports, warnings, pe_error
```

`inspect_file(path)` without a progress object is also supported.

## Requirements

- Windows 10/11 for end-to-end PE analysis and the GUI
- Python 3.10 or newer
- Rust 1.85 or newer (building from source)
- A free [abuse.ch](https://auth.abuse.ch/) key for MalwareBazaar lookups

## Install from source

```powershell
git clone https://github.com/jetr00/Vipyrus.git
cd Vipyrus

python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt
maturin develop --release
```

Verify the native module:

```powershell
python -c "import vipyrus; print(vipyrus._native.__file__)"
```

## Configure MalwareBazaar

`ABUSE_CH_API_KEY` is read from the process environment. The repository contains
`.env.example` only; `.env` is gitignored and is **not** auto-loaded by the
current code.

PowerShell:

```powershell
$env:ABUSE_CH_API_KEY = "your_key_here"
vipyrus C:\Windows\System32\notepad.exe
```

Command Prompt:

```bat
set ABUSE_CH_API_KEY=your_key_here
vipyrus C:\Windows\System32\notepad.exe
```

Without a key, the static scan still runs and the cloud result is reported as a
configuration error rather than a false `CLEAN`.

## Usage

```powershell
vipyrus C:\path\to\sample.exe
vipyrus-gui
```

The CLI prints the SHA-256, entropy, deterministic score, BM25 score, cloud
status, and final verdict. The GUI shows determinate scan progress; **Cancel**
stops the native scan and skips the remaining phases when possible, and closing
the window cancels and waits briefly for the worker thread before exiting.

## Scoring

The deterministic component is capped at 100:

- `+70` when MalwareBazaar has a hit
- `+20` for entropy above 7.2, `+10` for entropy above 6.8
- up to `+20` from suspicious imports

The BM25 component compares extracted API names against three profiles:
process injection, ransomware/file crypto, and stealer/HTTP exfiltration.

The final score is `60% deterministic + 40% BM25`. A cloud hit forces at least
`85`. Verdict thresholds are:

| Score | Verdict |
|---:|---|
| 70–100 | `MALICIOUS` |
| 35–69 | `SUSPICIOUS / PACKED` |
| 0–34 | `CLEAN`, or `UNKNOWN` if the cloud lookup failed |

Because BM25 normalization caps out near `0.51`, static-only scores top out
around `44/100`. In practice, `MALICIOUS` requires a cloud hit or a very strong
combination of static evidence. This behavior is intentional and should be
covered by tests before changing thresholds.

## Safety and limitations

- Read-only analysis: the target is never executed.
- PE inspection is capped at a 64 MiB prefix and bounded import counts.
- Only 15 API names referenced by the built-in BM25 profiles are collected.
- Malformed PE data produces warnings or `pe_error`; it does not panic the scan.
- MalwareBazaar queries send the SHA-256 hash, not the file contents.
- Signed Windows binaries can legitimately import profile APIs; API matches alone
  do not flip the verdict.
- The current release does not persist a local cache, verify Authenticode
  signatures, unpack installers, or emulate code.

## Testing

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The Rust suite covers entropy, streaming SHA-256, progress, cancellation,
bounded reads, non-PE input, and parsing the test executable as a real PE.

## License

MIT. See [LICENSE](LICENSE).
