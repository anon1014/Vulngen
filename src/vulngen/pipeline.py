"""Shared workflow steps used by both the web UI and the command line.

Every step takes an optional `report(message, fraction)` callback (see progress.py) so the
caller can show what is happening. Messages are also written to the log file.
"""

from dataclasses import dataclass

from . import config, progress, store, verify
from .catalog import DEFAULT_DIFFICULTY, DIFFICULTIES
from .progress import Reporter
from .scanners import TOOLS, run_tool


@dataclass
class GenerateResult:
    case_id: str
    model: str
    verified: bool | None  # None when the sandbox wasn't available or verification was skipped


def sandbox_ready() -> bool:
    return verify.docker_available() and verify.image_exists()


def generate(language: str, cwe: str, scenario: str, do_verify: bool = True,
             report: Reporter | None = None, difficulty: str = DEFAULT_DIFFICULTY) -> GenerateResult:
    """Ask Gemini for one case, save it, and verify it in the sandbox if possible."""
    report = progress.ensure(report)
    level = DIFFICULTIES[difficulty]["label"]
    report(f"Starting: {cwe} in {language}, difficulty {level}, scenario: {scenario}", 0.0)

    report("Checking the Docker sandbox", 0.02)
    ready = do_verify and sandbox_ready()
    if do_verify and not ready:
        report("Sandbox isn't ready, so the case will be saved without verification", 0.03)

    from . import llm  # imported lazily so commands that don't need Gemini still work

    gc = llm.generate_case(language, cwe, scenario, difficulty=difficulty,
                           report=progress.scoped(report, 0.05, 0.6))
    model = llm.last_model_used or config.GEN_MODEL

    report(f"Saving case \"{gc.title}\"", 0.62)
    case_id = store.save_case(gc, language, cwe, source=f"gemini:{model}", difficulty=difficulty)
    m = store.get_case(case_id)["metrics"]
    fn = m.get("functions")
    report(f"Saved as {case_id} ({m.get('loc')} lines, {fn} function{'' if fn == 1 else 's'})", 0.65)

    verified = None
    if ready:
        verified, _ = verify.verify_case(case_id, report=progress.scoped(report, 0.65, 1.0))
    report("Done", 1.0)
    return GenerateResult(case_id, model, verified)


def load_samples(do_verify: bool = True, report: Reporter | None = None) -> list[str]:
    """Load the built-in sample cases and verify them if the sandbox is ready."""
    from .samples import load_samples as _load

    report = progress.ensure(report)
    report("Loading built-in sample cases", 0.0)
    ids = _load()
    report(f"Loaded {len(ids)} cases", 0.1)
    if do_verify and sandbox_ready():
        for i, case_id in enumerate(ids):
            title = store.get_case(case_id)["title"]
            report(f"Verifying sample {i + 1} of {len(ids)}: {title}")
            lo = 0.1 + 0.9 * i / len(ids)
            hi = 0.1 + 0.9 * (i + 1) / len(ids)
            verify.verify_case(case_id, report=progress.scoped(report, lo, hi))
    elif do_verify:
        report("Sandbox isn't ready, so the samples were loaded without verification")
    report("Done", 1.0)
    return ids


def verify_one(case_id: str, report: Reporter | None = None) -> bool:
    ok, _ = verify.verify_case(case_id, report=report)
    return ok


def build_sandbox(report: Reporter | None = None) -> tuple[bool, str]:
    return verify.build_image(report=report)


def run_scans(cases: list[dict], tools: list[str], report: Reporter | None = None) -> list[str]:
    """Run each tool on the vulnerable and patched version of each case. Returns error messages."""
    report = progress.ensure(report)
    jobs = [
        (c, t, v)
        for c in cases
        for t in tools
        if c["language"] in TOOLS[t]["languages"]
        for v in ("vulnerable", "patched")
    ]
    report(f"Starting {len(jobs)} scans ({len(cases)} cases, {len(tools)} detectors)", 0.0)
    errors = []
    for n, (case, tool, variant) in enumerate(jobs):
        label = TOOLS[tool]["label"]
        report(f"[{n + 1}/{len(jobs)}] {label} on \"{case['title']}\" ({variant} version)", n / len(jobs))
        path = store.paths(case["id"], case["language"])[variant]
        try:
            findings = run_tool(tool, path, case["language"],
                                report=progress.scoped(report, n / len(jobs), (n + 1) / len(jobs)))
            store.record_scan(case["id"], tool, variant, "ok", findings)
            report(f"[{n + 1}/{len(jobs)}] {label}: {len(findings)} finding(s)", (n + 1) / len(jobs))
        except Exception as e:
            store.record_scan(case["id"], tool, variant, f"error: {e}", [])
            errors.append(f"{tool} / {case['id']} / {variant}: {e}")
            report(f"[{n + 1}/{len(jobs)}] {label} failed: {e}", (n + 1) / len(jobs))
    report(f"Done: {len(jobs) - len(errors)} scans succeeded, {len(errors)} failed", 1.0)
    return errors
