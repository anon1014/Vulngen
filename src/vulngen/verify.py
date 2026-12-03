"""Prove each case is real: the trigger must work on the vulnerable version and fail on the patched one.

Everything runs in a throwaway Docker container with no network, a read-only root filesystem,
no Linux capabilities, an unprivileged user, and CPU/memory/process limits.
"""

import shutil
import subprocess
import uuid

from . import config, progress, store

DOCKER_BASE = [
    "docker", "run", "--rm",
    "--network", "none",
    "--read-only",
    "--tmpfs", "/tmp:rw,exec,size=64m",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--pids-limit", "128",
    "--memory", "512m",
    "--cpus", "1",
    "--user", "65534:65534",
]


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0
    except Exception:
        return False


def image_exists() -> bool:
    r = subprocess.run(["docker", "image", "inspect", config.SANDBOX_IMAGE], capture_output=True)
    return r.returncode == 0


def build_image(report: progress.Reporter | None = None) -> tuple[bool, str]:
    """Build the sandbox image, reporting Docker's output line by line as it arrives."""
    report = progress.ensure(report)
    report(f"Building Docker image {config.SANDBOX_IMAGE} (the first build downloads about 150 MB)", 0.0)
    base = ["docker", "build", "-t", config.SANDBOX_IMAGE, str(config.SANDBOX_DIR)]
    rc, lines = _stream(base[:2] + ["--progress=plain"] + base[2:], report)
    if rc != 0 and any("unknown flag" in line for line in lines):  # older Docker without BuildKit
        rc, lines = _stream(base, report)
    ok = rc == 0
    report("Image built" if ok else f"Image build failed (exit code {rc})", 1.0)
    return ok, "\n".join(lines)[-4000:]


def _stream(cmd: list[str], report) -> tuple[int, list[str]]:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    lines = []
    for line in proc.stdout:
        line = line.rstrip()
        if line:
            lines.append(line)
            report(f"docker: {line[:200]}")
    return proc.wait(), lines


def _run(variant_dir, trigger_path, language: str) -> tuple[int, str, str]:
    name = f"vulngen-{uuid.uuid4().hex[:10]}"
    cmd = DOCKER_BASE + [
        "--name", name,
        "-v", f"{variant_dir.resolve()}:/case:ro",
        "-v", f"{trigger_path.resolve()}:/trigger/{trigger_path.name}:ro",
    ]
    if language == "python":
        cmd += ["-e", "PYTHONPATH=/case", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "HOME=/tmp",
                config.SANDBOX_IMAGE, "timeout", "20", "python", "/trigger/trigger.py"]
    else:
        script = (
            "gcc -g -O0 -fsanitize=address -fno-omit-frame-pointer -o /tmp/target /case/target.c "
            "&& timeout 20 /tmp/target < /trigger/trigger.txt"
        )
        cmd += ["-e", "ASAN_OPTIONS=detect_leaks=0", config.SANDBOX_IMAGE, "sh", "-c", script]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True)
        return -1, "", "Timed out"


def _fired(lang: str, rc: int, out: str, err: str) -> bool:
    """Did the trigger demonstrate the flaw in this run?"""
    if lang == "python":
        return "TRIGGERED" in out.split()
    return rc != 0 and "AddressSanitizer" in err


def verify_case(case_id: str, report: progress.Reporter | None = None) -> tuple[bool, str]:
    report = progress.ensure(report)
    case = store.get_case(case_id)
    lang = case["language"]
    p = store.paths(case_id, lang)
    how = "compiling with AddressSanitizer and running the trigger" if lang == "c" else "running the trigger"

    report(f"Sandbox: {how} against the vulnerable version", 0.0)
    rc_v, out_v, err_v = _run(p["vulnerable"].parent, p["trigger"], lang)
    vuln_fires = _fired(lang, rc_v, out_v, err_v)
    report("Sandbox: vulnerable version " + ("showed the flaw (expected)" if vuln_fires
                                             else "did NOT show the flaw"), 0.5)

    report(f"Sandbox: {how} against the patched version", 0.5)
    rc_p, out_p, err_p = _run(p["patched"].parent, p["trigger"], lang)
    patch_fires = _fired(lang, rc_p, out_p, err_p)
    if lang == "python":
        patch_ok = not patch_fires
        ok = vuln_fires and patch_ok
        verdict = (f"Vulnerable version triggered: {vuln_fires}\n"
                   f"Patched version triggered: {patch_fires}")
    else:
        patch_ok = rc_p == 0 and "AddressSanitizer" not in err_p
        ok = vuln_fires and patch_ok
        verdict = (f"Vulnerable build hit AddressSanitizer: {vuln_fires}\n"
                   f"Patched build ran cleanly: {patch_ok}")
    report("Sandbox: patched version " + ("was safe (expected)" if patch_ok else "still misbehaved"), 0.9)

    log = (
        f"{'VERIFIED' if ok else 'NOT VERIFIED'}\n{verdict}\n\n"
        f"--- vulnerable (exit {rc_v}) ---\n{out_v[-1500:]}\n{err_v[-2500:]}\n\n"
        f"--- patched (exit {rc_p}) ---\n{out_p[-1500:]}\n{err_p[-2500:]}"
    )
    store.set_verified(case_id, ok, log)
    report("Verification passed" if ok else "Verification failed (case kept, but excluded from scoring)", 1.0)
    return ok, log
