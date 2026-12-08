# VulnGen

VulnGen generates **intentionally vulnerable** code with verified ground truth, then scores traditional
scanners and an AI reviewer against it.

```
Generate (Gemini)  →  Verify (Docker sandbox)  →  Scan (Semgrep / Bandit / Cppcheck / Gemini)  →  Score
```

- **Generate:** Gemini writes a small program with one chosen vulnerability, a minimally patched twin,
  and a trigger that demonstrates the flaw.
- **Verify:** the trigger must work on the vulnerable version and fail on the patched twin, inside an
  offline Docker container. Python triggers must print `TRIGGERED`. C programs are built with
  AddressSanitizer, and the trigger must crash only the vulnerable build.
- **Score:** each detector is scored on detection rate, exact-CWE matches, false alarms on the patched
  twin, and other findings.

> ⚠️ Everything VulnGen generates is deliberately vulnerable. Never deploy, publish, or reuse it.

## Requirements

| What | Why | Required? |
|---|---|---|
| Python 3.10 or newer | Runs VulnGen | Yes |
| Docker Desktop (or Docker Engine), running | Verifies cases in a sandbox | Needed to verify (only verified cases are scored) |
| A Gemini API key ([Google AI Studio](https://aistudio.google.com/)) | Generates cases, AI reviewer | Needed to generate (the built-in samples work without one) |
| Cppcheck | C scanner | Optional |

**Windows:** run VulnGen inside WSL (Ubuntu), with Docker Desktop's WSL integration turned on. Semgrep
doesn't run natively on Windows. Keep your files in the Linux home folder (`~`), not under `/mnt/c`,
which is much slower.

## Install

Inside the zip file there is a file named `vulngen-0.3.0-py3-none-any.whl`.

**Option A: pipx (recommended).** This installs the `vulngen` command in its own isolated environment.

```bash
python3 -m pip install --user pipx && python3 -m pipx ensurepath   # once; then open a new terminal
pipx install "./vulngen-0.3.0-py3-none-any.whl[scanners]"
```

**Option B: a virtual environment**

```bash
python3 -m venv ~/vulngen-env
source ~/vulngen-env/bin/activate        # Windows PowerShell: ~\vulngen-env\Scripts\Activate.ps1
python -m pip install "./vulngen-0.3.0-py3-none-any.whl[scanners]"
```

`[scanners]` also installs Semgrep and Bandit. Leave it off for a lighter install without them.
Cppcheck is installed separately: `brew install cppcheck`, `sudo apt install cppcheck`, or `choco install cppcheck`.

## First run

```bash
vulngen init            # creates ~/.vulngen/.env; open it and set GEMINI_API_KEY
vulngen build-sandbox   # builds the Docker image used for verification (once)
vulngen doctor          # checks Docker, the image, the API key, and scanners
vulngen ui              # opens the web UI at http://localhost:8501
```

In the UI, start with **Generate → Load built-in sample cases**. That works offline and shows the
whole flow. Then try **Generate with Gemini and verify**, and finally **Scan & score**.

## Difficulty levels

Each case is generated at a chosen difficulty, which sets how hard the vulnerability is to find:

| Level | Size | What changes |
|---|---|---|
| Easy | 40–80 lines | Input flows straight to the dangerous call inside one function. The flaw uses the API's most recognizable form, with no validation. |
| Medium (default) | 80–150 lines | Input passes through one or two helpers, and the dangerous value is built in steps. The same API is also used safely elsewhere. |
| Hard | 150–250 lines | Data travels through at least three functions and a stored structure (dict, list, field, or struct). A plausible but flawed check is applied. Safe uses of the same API act as decoys, and the flaw is only reachable under a specific condition. |
| Expert | 200–300 lines | Everything in Hard. The flaw also comes from the interaction of two pieces of code that each look correct, so no single line looks wrong. |

- **Choosing a level:**
  - In the web UI, use the **Difficulty** menu. "What this difficulty asks Gemini to do" shows the exact instructions sent.
  - On the command line, use `--difficulty easy|medium|hard|expert`, or `--difficulty all` to generate every level.
- **What's recorded:** each case stores its requested level and its measured size (non-blank lines and
  number of functions), so you can check that the setting actually changed the code.
- **Scores by level:** the scoreboard includes a **Detection by difficulty** table. If the levels
  work, detection rates should fall from Easy to Expert.
- **Trade-off:** harder cases take longer to generate and fail verification more often, because the
  trigger must reach a deeper, conditional path.
- **Older cases:** cases created before version 0.3 show as "unrated".

## Progress and logs

Generating a case usually takes 30 seconds to 2 minutes, mostly spent waiting for Gemini. To make
it clear whether things are moving, VulnGen reports each step as it happens:

- **Web UI:** each long action opens a status panel with:
  - a progress bar
  - the current step and how long it has been running
  - a log of recent steps

  If one step runs longer than 30 seconds, a note explains that it is still waiting, not frozen.
  Retries (for example when Gemini is busy) and the switch to a fallback model appear in the log.
  An **Activity log** at the bottom of the page keeps every run from the current session.
- **Command line:** the same messages are printed with timestamps. A "...still working" line appears
  every 15 seconds while a step is waiting.
- **Log file:** everything is also written to `~/.vulngen/vulngen.log`. Run `vulngen log` to see the
  end of it, or `vulngen log -f` in a second terminal to watch it live while the web UI runs.

Each Gemini request is abandoned after `GEMINI_TIMEOUT_SECONDS` (default 180) and retried, so a
request can't hang indefinitely.

## Command reference

| Command | What it does |
|---|---|
| `vulngen ui [--port 8501] [--headless]` | Open the web UI (also what plain `vulngen` does) |
| `vulngen init [--force]` | Create the settings file `~/.vulngen/.env` |
| `vulngen doctor` | Check the setup and show what's missing |
| `vulngen build-sandbox` | Build the Docker sandbox image |
| `vulngen load-samples` | Load and verify the two built-in sample cases |
| `vulngen generate --language python --cwe CWE-89 CWE-22 --difficulty hard --n 5` | Generate cases in bulk (`--cwe all` for every CWE, `--difficulty all` for every level) |
| `vulngen list` | List stored cases |
| `vulngen scan [--tools semgrep gemini]` | Run detectors on all verified cases |
| `vulngen score [--csv results.csv]` | Print the scoreboard, optionally exporting per-case results |
| `vulngen log [-n 40] [-f]` | Show the end of the log file, or follow it live with `-f` |

Supported CWEs:
- **Python:** CWE-89 (SQL injection), CWE-22 (path traversal), CWE-78 (command injection), CWE-502 (deserialization)
- **C:** CWE-121 (stack overflow), CWE-122 (heap overflow), CWE-416 (use after free), CWE-190 (integer overflow)

## Where things are stored

- Settings: `~/.vulngen/.env`. A `.env` in the current folder, or real environment variables, take priority.
- Log file: `~/.vulngen/vulngen.log` (change with `VULNGEN_LOG_FILE`).
- Cases and database: `~/.vulngen/data/`. Change this with `VULNGEN_DATA_DIR`, or move everything with `VULNGEN_HOME`.

Each case folder contains `vulnerable/`, `patched/`, the trigger, and an `INTENTIONALLY_VULNERABLE.txt` label.
To start over, delete `~/.vulngen/data/`.

## Settings

All settings live in `~/.vulngen/.env`, and the file has comments explaining each one. The main settings are:

- `GEMINI_API_KEY`: your API key.
- `GEMINI_GEN_MODEL` and `GEMINI_REVIEW_MODEL`: the models used for generation and review. Use exact
  model IDs your key can access (check the models page in AI Studio).
- `GEMINI_FALLBACK_MODELS`: models to try when the main one is overloaded.
- `GEMINI_TIMEOUT_SECONDS`: how long a single Gemini request may take before it is retried.
- `LINE_TOLERANCE`: how close (in lines) a finding must be to the ground truth to count as a hit.

## Troubleshooting

| Problem | Fix |
|---|---|
| Generation seems stuck | Check the status panel's step timer and log, or run `vulngen log -f` in a terminal. Long waits on Gemini are normal; each request times out and retries on its own |
| `vulngen: command not found` | Open a new terminal after `pipx ensurepath`, or activate the virtual environment |
| `503 UNAVAILABLE ... high demand` | Google's servers are busy. VulnGen retries and falls back automatically. If it still fails, wait, pick a less busy model, or use a paid key |
| `Gemini returned no text: finish_reason=SAFETY` | Gemini's filter blocked that request. Retry, or try a different CWE |
| `finish_reason=MAX_TOKENS` | Raise `GEMINI_MAX_OUTPUT_TOKENS` or use a model that thinks less |
| `No module named 'dateutil'` | `python -m pip install python-dateutil` in the same environment |
| Docker shows as not running | Start Docker Desktop. On WSL, enable WSL integration in Docker Desktop's settings |
| Semgrep errors on the first scan | The first scan downloads rulesets, so check your internet connection |

## Safety

- Verification runs in a fresh container with no network, a read-only filesystem, no Linux
  capabilities, an unprivileged user, and CPU, memory, and time limits.
- Scanners only read the target file. They never see the trigger or the ground truth.
- Keep generated cases private, and don't publish them to code hosts or package registries.
- Gemini's free tier may use prompts to improve Google's products. Use a paid key for anything sensitive.

## Uninstall

```bash
pipx uninstall vulngen          # or: pip uninstall vulngen
docker image rm vulngen-sandbox:latest
rm -rf ~/.vulngen               # deletes your settings and generated cases
```

## Building the package from source

```bash
python -m pip install build
python -m build                 # writes dist/vulngen-0.3.0-py3-none-any.whl and a .tar.gz
```

## AI usage
This project was made with the help of Claude (Opus 5.5), which generated almost all of the code. 
Claude also helped plan out how this project would be implemented.
