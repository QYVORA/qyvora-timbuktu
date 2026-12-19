# Getting Started with TIMBUKTU

Offline incident response and digital forensics. TIMBUKTU is a **one-shot CLI** — run one command in your terminal and it prints results and exits.

## 5-Step Quick Start

1. **Install `timbuktu`** using the repository installer (`./install.sh` on Linux/macOS or `./install.ps1` on Windows), or build with Go (`go build ./cmd/timbuktu` / `go build .`).
2. **Verify the binary** by running `timbuktu version`.
3. **Check available commands** with `timbuktu --help`.
4. **Run your first command (safe example):**
   ```sh
   timbuktu recon assess --sim --profile quick
   ```
5. **Save machine-readable output** for reports or QYVORA AI using `-o json` (or `--format json`) and `--events stderr`.

## Real `--help` Output (excerpt)

```text
__  _           __          __   __
  / /_(_)___ ___  / /_  __  __/ /__/ /___  __
 / __/ / __ `__ \/ __ \/ / / / //_/ __/ / / /
/ /_/ / / / / / / /_/ / /_/ / ,< / /_/ /_/ /
\__/_/_/ /_/ /_/_.___/\__,_/_/|_|\__/\__,_/



  Incident response & digital forensics framework — QYVORA OffSec
  https://qyvora.org
  Built in Tamale, Ghana

timbuktu analyzes offline forensic cases and deterministic simulations for evidence integrity, artifact, filesystem, memory, timeline, log, indicator and investigation risk. Live host acquisition is not implemented and is refused honestly.

Commands follow the shared tier grammar
timbuktu <tier> <module> [<action>] [target] [flags], where the tier is one of
recon, exploit, or report. Run it with no arguments to print this help;
assessment is one-shot.

Usage:
  timbuktu [flags]
  timbuktu [command]

Examples:
  timbuktu recon assess --sim
```

## Example Output (excerpt)

```text
```
