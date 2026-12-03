"""`vulngen` command-line tool.

    vulngen init            create ~/.vulngen/.env (add your Gemini key there)
    vulngen doctor          check Docker, the sandbox image, the API key, and scanners
    vulngen build-sandbox   build the Docker image used for verification
    vulngen ui              open the web UI in your browser
    vulngen load-samples    load and verify the two built-in sample cases
    vulngen generate ...    generate cases in bulk (e.g. --cwe CWE-89 --n 10)
    vulngen list            list stored cases
    vulngen scan            run detectors on all verified cases
    vulngen score           print the scoreboard (optionally export CSV)
    vulngen log             show the end of the log file (use -f to follow it live)
"""

import argparse
import random
import shutil
import subprocess
import sys
import threading
import time

from . import __version__, config, progress


class ConsoleProgress:
    """Prints progress messages with elapsed time, plus a heartbeat when a step runs long.

    Use as a context manager and pass it anywhere a `report` callback is expected.
    """

    def __init__(self, heartbeat: float = 15.0, indent: str = "  "):
        self.heartbeat = heartbeat
        self.indent = indent
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._beat, daemon=True)

    def __enter__(self):
        progress.setup_logging()
        self.started = self._last = self._last_beat = time.monotonic()
        self._current = "starting"
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=2)
        return False

    def __call__(self, message: str, fraction: float | None = None) -> None:
        with self._lock:
            now = time.monotonic()
            self._current, self._last, self._last_beat = message, now, now
            pct = f"{fraction:4.0%} " if fraction is not None else "     "
            print(f"{self.indent}[{now - self.started:6.1f}s] {pct}{message}", flush=True)

    def _beat(self) -> None:
        while not self._stop.wait(1.0):
            with self._lock:
                now = time.monotonic()
                if now - self._last >= self.heartbeat and now - self._last_beat >= self.heartbeat:
                    self._last_beat = now
                    print(f"{self.indent}[{now - self.started:6.1f}s]      ...still working "
                          f"({now - self._last:.0f}s on: {self._current})", flush=True)


def _tick(ok: bool) -> str:
    return "[ OK ]  " if ok else "[MISS]  "


# ---------------------------------------------------------------- setup commands
def cmd_init(args) -> int:
    config.HOME.mkdir(parents=True, exist_ok=True)
    if config.ENV_FILE.exists() and not args.force:
        print(f"Settings file already exists: {config.ENV_FILE}")
    else:
        shutil.copyfile(config.ENV_TEMPLATE, config.ENV_FILE)
        try:
            config.ENV_FILE.chmod(0o600)  # it holds an API key
        except OSError:
            pass
        print(f"Created settings file: {config.ENV_FILE}")
    print("Next steps:")
    print(f"  1. Open {config.ENV_FILE} and set GEMINI_API_KEY")
    print("  2. vulngen build-sandbox")
    print("  3. vulngen doctor")
    print("  4. vulngen ui")
    return 0


def cmd_doctor(args) -> int:
    from . import verify
    from .scanners import TOOLS, available

    docker = verify.docker_available()
    image = docker and verify.image_exists()
    print(f"VulnGen {__version__} on Python {sys.version.split()[0]}")
    print(f"Settings file:  {config.ENV_FILE} {'(found)' if config.ENV_FILE.exists() else '(missing: run vulngen init)'}")
    print(f"Data folder:    {config.DATA_DIR}")
    print(f"Log file:       {config.LOG_FILE}")
    print()
    print(_tick(docker) + "Docker is running")
    print(_tick(image) + f"Sandbox image {config.SANDBOX_IMAGE}" + ("" if image or not docker else "  (run: vulngen build-sandbox)"))
    print(_tick(bool(config.GEMINI_API_KEY)) + f"Gemini API key  (generator {config.GEN_MODEL}, reviewer {config.REVIEW_MODEL})")
    for tool, meta in TOOLS.items():
        hint = ""
        if not available(tool) and tool in ("semgrep", "bandit"):
            hint = '  (pip install "vulngen[scanners]")'
        elif not available(tool) and tool == "cppcheck":
            hint = "  (install with brew, apt, or choco)"
        print(_tick(available(tool)) + f"Scanner: {meta['label']}{hint}")
    print()
    if not docker:
        print("Without Docker, cases can be generated and scanned but not verified, and only verified cases are scored.")
    return 0 if docker and image and config.GEMINI_API_KEY else 1


def cmd_build_sandbox(args) -> int:
    from . import verify

    if not verify.docker_available():
        print("Docker isn't running. Start Docker Desktop (or the Docker service) and try again.")
        return 1
    with ConsoleProgress() as out:
        ok, _ = verify.build_image(report=progress.ensure(out))
    print("Done." if ok else "Build failed; see the output above.")
    return 0 if ok else 1


def cmd_ui(args) -> int:
    try:
        import streamlit  # noqa: F401
    except ImportError:
        print("Streamlit isn't installed. Reinstall VulnGen with its dependencies.")
        return 1
    app = config.PACKAGE_DIR / "app.py"
    cmd = [sys.executable, "-m", "streamlit", "run", str(app),
           "--browser.gatherUsageStats", "false", "--server.port", str(args.port)]
    if args.headless:
        cmd += ["--server.headless", "true"]
    return subprocess.call(cmd)


# ---------------------------------------------------------------- data commands
def cmd_load_samples(args) -> int:
    from . import pipeline, store

    with ConsoleProgress() as out:
        ids = pipeline.load_samples(report=progress.ensure(out))
    print()
    label = {1: "verified", 0: "FAILED verification", None: "not verified (sandbox not ready)"}
    for case_id in ids:
        c = store.get_case(case_id)
        print(f"{case_id}  {c['language']:<6} {c['cwe']:<8} {label[c['verified']]}  {c['title']}")
    return 0


def cmd_generate(args) -> int:
    from . import pipeline
    from .catalog import CWES, DIFFICULTIES, SCENARIOS

    if not config.GEMINI_API_KEY:
        print(f"No Gemini API key. Add GEMINI_API_KEY to {config.ENV_FILE} (run vulngen init first).")
        return 1
    cwes = list(CWES[args.language]) if args.cwe == ["all"] else args.cwe
    unknown = [c for c in cwes if c not in CWES[args.language]]
    if unknown:
        print(f"Unknown CWE for {args.language}: {', '.join(unknown)}. Choose from: {', '.join(CWES[args.language])}")
        return 2
    if not args.no_verify and not pipeline.sandbox_ready():
        print("Note: the sandbox isn't ready, so cases will be saved unverified. Run vulngen doctor.")

    levels = list(DIFFICULTIES) if args.difficulty == "all" else [args.difficulty]
    jobs = [(cwe, level) for level in levels for cwe in cwes for _ in range(args.n)]
    counts = {"verified": 0, "failed": 0, "unverified": 0, "error": 0}
    for k, (cwe, level) in enumerate(jobs, 1):
        scenario = args.scenario or random.choice(SCENARIOS)
        prefix = f"[{k}/{len(jobs)}] {cwe:<8} {level:<6}"
        print(f"\nCase {k} of {len(jobs)}: {cwe}, difficulty {DIFFICULTIES[level]['label']}")
        try:
            with ConsoleProgress() as out:
                res = pipeline.generate(args.language, cwe, scenario, do_verify=not args.no_verify,
                                        report=progress.ensure(out), difficulty=level)
            status = {True: "verified", False: "failed", None: "unverified"}[res.verified]
            counts[status] += 1
            print(f"{prefix} {status:<10} {res.case_id}  ({res.model}; {scenario})")
        except Exception as e:
            counts["error"] += 1
            print(f"{prefix} error      {e}")
        if k < len(jobs) and args.delay > 0:
            time.sleep(args.delay)
    total = len(jobs)
    print(f"\nDone: {counts['verified']} verified, {counts['failed']} failed verification, "
          f"{counts['unverified']} unverified, {counts['error']} errors (of {total}).")
    if counts["verified"] + counts["failed"]:
        rate = counts["verified"] / (counts["verified"] + counts["failed"])
        print(f"Verification yield: {rate:.0%}")
    return 0


def cmd_list(args) -> int:
    from . import store

    cases = store.list_cases()
    if not cases:
        print("No cases yet. Try: vulngen load-samples")
        return 0
    label = {1: "yes", 0: "no", None: "-"}
    print(f"{'ID':<23} {'LANG':<6} {'CWE':<8} {'LEVEL':<7} {'LINES':>5} {'VERIFIED':<8} TITLE")
    for c in cases:
        lines = (c.get("metrics") or {}).get("loc", "")
        print(f"{c['id']:<23} {c['language']:<6} {c['cwe']:<8} {c.get('difficulty') or '-':<7} "
              f"{lines:>5} {label[c['verified']]:<8} {c['title']}")
    print(f"\n{len(cases)} cases in {config.CASES_DIR}")
    return 0


def cmd_scan(args) -> int:
    from . import pipeline, store
    from .scanners import TOOLS, available

    cases = [c for c in store.list_cases() if c["verified"]]
    if not cases:
        print("No verified cases to scan. Generate some, or run vulngen load-samples.")
        return 1
    tools = args.tools or [t for t in TOOLS if available(t)]
    missing = [t for t in tools if t not in TOOLS or not available(t)]
    if missing:
        print(f"Not available: {', '.join(missing)}. Run vulngen doctor.")
        return 2
    print(f"Scanning {len(cases)} verified cases with: {', '.join(TOOLS[t]['label'] for t in tools)}")
    with ConsoleProgress() as out:
        errors = pipeline.run_scans(cases, tools, report=progress.ensure(out))
    for e in errors:
        print("  error:", e)
    print("Done. Run vulngen score to see results.")
    return 0


def cmd_score(args) -> int:
    import pandas as pd

    from . import scoring, store

    detail = scoring.per_case(store.list_cases(), store.all_findings(), store.all_scans())
    if detail.empty:
        print("No scan results yet. Run vulngen scan first.")
        return 1
    board = scoring.scoreboard(detail)
    shown = board.copy()
    for col in ("Detection rate", "Exact-CWE rate", "Patch false-alarm rate"):
        shown[col] = shown[col].map(lambda v: "-" if pd.isna(v) else f"{v:.0%}")
    shown["Avg other findings"] = shown["Avg other findings"].map(lambda v: f"{v:.1f}")
    with pd.option_context("display.width", 200, "display.max_columns", 20):
        print(shown.to_string())
    print("\nDetection by difficulty (detected/scanned):")
    with pd.option_context("display.width", 200, "display.max_columns", 20):
        print(scoring.by_difficulty(detail).to_string())
    print("\nNote: if Gemini generated the cases, its reviewer score is likely inflated (same-model bias).")
    if args.csv:
        detail.to_csv(args.csv, index=False)
        print(f"Per-case results written to {args.csv}")
    return 0


def cmd_log(args) -> int:
    path = config.LOG_FILE
    if not path.exists():
        print(f"No log yet at {path}. It's created the first time something runs.")
        return 0
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
        print("".join(lines[-args.lines:]), end="")
        if not args.follow:
            return 0
        print(f"--- following {path} (Ctrl+C to stop) ---", flush=True)
        try:
            while True:
                line = f.readline()
                if line:
                    print(line, end="", flush=True)
                else:
                    time.sleep(0.5)
        except KeyboardInterrupt:
            return 0


# ---------------------------------------------------------------- entry point
def main(argv: list[str] | None = None) -> int:
    from .catalog import DEFAULT_DIFFICULTY, DIFFICULTIES, LANGUAGES

    parser = argparse.ArgumentParser(
        prog="vulngen",
        description="Generate verified, intentionally vulnerable test cases and score vulnerability detectors.",
    )
    parser.add_argument("--version", action="version", version=f"vulngen {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p = sub.add_parser("init", help="create the settings file")
    p.add_argument("--force", action="store_true", help="overwrite an existing settings file")
    p.set_defaults(func=cmd_init)

    sub.add_parser("doctor", help="check that everything is set up").set_defaults(func=cmd_doctor)
    sub.add_parser("build-sandbox", help="build the Docker sandbox image").set_defaults(func=cmd_build_sandbox)

    p = sub.add_parser("ui", help="open the web UI (default command)")
    p.add_argument("--port", type=int, default=8501)
    p.add_argument("--headless", action="store_true", help="don't open a browser automatically")
    p.set_defaults(func=cmd_ui)

    sub.add_parser("load-samples", help="load and verify the built-in sample cases").set_defaults(func=cmd_load_samples)

    p = sub.add_parser("generate", help="generate cases in bulk with Gemini")
    p.add_argument("--language", choices=list(LANGUAGES), default="python")
    p.add_argument("--cwe", nargs="+", default=["all"], help="one or more CWE IDs, or 'all' (default)")
    p.add_argument("--n", type=int, default=1, help="cases per CWE and difficulty (default 1)")
    p.add_argument("--difficulty", choices=[*DIFFICULTIES, "all"], default=DEFAULT_DIFFICULTY,
                   help=f"how hard the flaw is to find (default {DEFAULT_DIFFICULTY}); 'all' does every level")
    p.add_argument("--scenario", help="fixed scenario text (default: random)")
    p.add_argument("--delay", type=float, default=2.0, help="seconds to wait between requests (default 2)")
    p.add_argument("--no-verify", action="store_true", help="skip sandbox verification")
    p.set_defaults(func=cmd_generate)

    sub.add_parser("list", help="list stored cases").set_defaults(func=cmd_list)

    p = sub.add_parser("scan", help="run detectors on all verified cases")
    p.add_argument("--tools", nargs="+", help="semgrep bandit cppcheck gemini (default: all available)")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("score", help="print the scoreboard")
    p.add_argument("--csv", help="also write per-case results to this CSV file")
    p.set_defaults(func=cmd_score)

    p = sub.add_parser("log", help="show the end of the log file")
    p.add_argument("-n", "--lines", type=int, default=40)
    p.add_argument("-f", "--follow", action="store_true", help="keep printing new lines as they're written")
    p.set_defaults(func=cmd_log)

    args = parser.parse_args(argv)
    if args.command is None:  # plain `vulngen` opens the UI
        args = parser.parse_args(["ui"])
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
