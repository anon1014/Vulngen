"""VulnGen web UI.  Start it with:  vulngen ui"""

import datetime
import queue
import random
import threading
import time

import pandas as pd
import streamlit as st

from vulngen import config, pipeline, progress, scoring, store, verify
from vulngen.catalog import CWES, DEFAULT_DIFFICULTY, DIFFICULTIES, LANGUAGES, SCENARIOS
from vulngen.scanners import TOOLS, available

st.set_page_config(page_title="VulnGen demo", layout="wide")
progress.setup_logging()
st.session_state.setdefault("activity", [])

# A step that runs longer than this gets a "still working" note, so a slow step isn't mistaken for a hang.
SLOW_STEP_SECONDS = 30


def run_with_status(label: str, fn, *args, **kwargs):
    """Run fn(*args, report=..., **kwargs) in a worker thread while showing live progress.

    The worker only puts messages on a queue; this (main) thread draws them, because Streamlit
    elements can only be updated from the script's own thread. The page refreshes several times a
    second, so the timers keep moving even while a single call (like a Gemini request) is waiting.
    """
    events: queue.Queue = queue.Queue()
    outcome: dict = {}

    def report(message: str, fraction: float | None = None) -> None:
        events.put((time.monotonic(), message, fraction))

    def worker() -> None:
        try:
            outcome["value"] = fn(*args, report=progress.ensure(report), **kwargs)
        except Exception as e:  # shown in the status panel and re-raised below
            outcome["error"] = e
            progress.log.exception("%s failed", label)

    started = time.monotonic()
    current, step_started, fraction = "Starting...", started, 0.0
    lines: list[str] = []
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()

    with st.status(label, expanded=True) as status:
        bar = st.progress(0.0, text="0%")
        now_box = st.empty()
        hint_box = st.empty()
        log_box = st.empty()
        while True:
            alive = thread.is_alive()
            while not events.empty():
                ts, message, frac = events.get()
                lines.append(f"{ts - started:6.1f}s  {message}")
                current, step_started = message, ts
                if frac is not None:
                    fraction = max(fraction, min(frac, 1.0))  # never move the bar backwards
            now = time.monotonic()
            bar.progress(fraction, text=f"{fraction:.0%}")
            now_box.markdown(
                f"**Now:** {current}  \n"
                f"⏱ {now - step_started:.0f}s on this step · {now - started:.0f}s total"
            )
            if alive and now - step_started > SLOW_STEP_SECONDS:
                hint_box.info(
                    "Still working. This step is waiting on something slow, not frozen. Gemini "
                    f"requests often take a minute or more; each one is cut off after "
                    f"{config.REQUEST_TIMEOUT_SECONDS:.0f}s and retried automatically."
                )
            else:
                hint_box.empty()
            log_box.code("\n".join(lines[-14:]) or "(waiting for the first update)", language="text")
            if not alive:
                break
            time.sleep(0.3)
        thread.join()

        total = time.monotonic() - started
        if "error" in outcome:
            status.update(label=f"{label}: failed after {total:.0f}s", state="error", expanded=True)
        else:
            status.update(label=f"{label}: finished in {total:.0f}s", state="complete", expanded=False)

    stamp = datetime.datetime.now().strftime("%H:%M:%S")
    result = "failed" if "error" in outcome else "finished"
    st.session_state.activity.append(f"── {stamp}  {label} ({result} in {total:.0f}s)")
    st.session_state.activity.extend(lines)
    del st.session_state.activity[:-300]  # keep the session log a manageable size

    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("value")


# ---------------------------------------------------------------- header and sidebar
st.title("VulnGen: verified vulnerable test cases for scoring detectors")
st.caption("Everything generated here is intentionally vulnerable. It is verified only inside an "
           "offline Docker sandbox and must never be deployed or published.")

with st.sidebar:
    st.header("Environment")
    docker_ok = verify.docker_available()
    image_ok = docker_ok and verify.image_exists()
    st.write(("✅" if docker_ok else "❌") + " Docker running")
    st.write(("✅" if image_ok else "❌") + f" Sandbox image `{config.SANDBOX_IMAGE}`")
    if docker_ok and not image_ok and st.button("Build sandbox image"):
        try:
            ok, _ = run_with_status("Building sandbox image", pipeline.build_sandbox)
            (st.success if ok else st.error)("Built. Reloading..." if ok else "Build failed; see the log.")
            if ok:
                st.rerun()
        except Exception as e:
            st.error(f"Build failed: {e}")
    st.write(("✅" if config.GEMINI_API_KEY else "❌") + " Gemini API key")
    if not config.GEMINI_API_KEY:
        st.caption(f"Add your key to `{config.ENV_FILE}` (run `vulngen init` to create it), then restart.")
    st.caption(f"Generator: `{config.GEN_MODEL}`  \nReviewer: `{config.REVIEW_MODEL}`")
    st.subheader("Scanners")
    for tool, meta in TOOLS.items():
        st.write(("✅" if available(tool) else "❌") + f" {meta['label']}")


def show_case(case: dict) -> None:
    p = store.paths(case["id"], case["language"])
    status = {1: "✅ verified", 0: "❌ not verified", None: "⏳ not checked"}[case["verified"]]
    level = DIFFICULTIES.get(case.get("difficulty") or "", {}).get("label", "unrated")
    m = case.get("metrics") or {}
    size = f" · {m['loc']} lines, {m['functions']} function{'' if m['functions'] == 1 else 's'}" if m else ""
    st.markdown(f"**{case['title']}** · {case['language']} · {case['cwe']} · difficulty: {level}{size} · {status}")
    st.caption(f"Ground truth: lines {case['vuln_lines']} — {case['explanation']}")
    lang = "python" if case["language"] == "python" else "c"
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("Vulnerable")
        st.code(p["vulnerable"].read_text(), language=lang, line_numbers=True)
    with c2:
        st.markdown("Patched twin")
        st.code(p["patched"].read_text(), language=lang, line_numbers=True)
    with st.expander("Trigger (hidden from detectors)"):
        st.code(p["trigger"].read_text(), language="python" if lang == "python" else "text")
    if case["verify_log"]:
        with st.expander("Verification log"):
            st.code(case["verify_log"], language="text")


tab_gen, tab_cases, tab_score = st.tabs(["1. Generate", "2. Cases", "3. Scan & score"])

# ---------------------------------------------------------------- 1. generate
with tab_gen:
    c1, c2, c3, c4 = st.columns([1, 2, 1, 2])
    language = c1.selectbox("Language", list(LANGUAGES), format_func=lambda k: LANGUAGES[k]["label"])
    cwe = c2.selectbox("Vulnerability", list(CWES[language]), format_func=lambda k: f"{k}: {CWES[language][k]}")
    difficulty = c3.selectbox("Difficulty", list(DIFFICULTIES), index=list(DIFFICULTIES).index(DEFAULT_DIFFICULTY),
                              format_func=lambda k: DIFFICULTIES[k]["label"],
                              help="How hard the vulnerability is to find in the code.")
    scenario = c4.selectbox("Scenario", ["(random)"] + SCENARIOS)
    level = DIFFICULTIES[difficulty]
    st.caption(f"**{level['label']}** ({level['lines']} lines): {level['summary']}")
    with st.expander("What this difficulty asks Gemini to do"):
        st.markdown("\n".join(f"- {g}" for g in level["guidance"]))
        st.caption("Harder levels take longer to generate and fail verification more often, because the "
                   "trigger has to reach a deeper, conditional path.")
    st.caption("Generation usually takes 30 seconds to 2 minutes. Progress appears below; "
               "please don't click other buttons while it runs, as that restarts the page.")

    b1, b2 = st.columns([1, 1])
    if b1.button("Generate with Gemini and verify", type="primary", disabled=not config.GEMINI_API_KEY):
        chosen = random.choice(SCENARIOS) if scenario == "(random)" else scenario
        try:
            res = run_with_status(f"Generating {cwe} ({LANGUAGES[language]['label']}, {level['label']})",
                                  pipeline.generate, language, cwe, chosen, difficulty=difficulty)
            if res.model != config.GEN_MODEL:
                st.info(f"{config.GEN_MODEL} was busy, so this case was generated with {res.model}.")
            if res.verified is None:
                st.info("Saved, but not verified: the Docker sandbox isn't ready.")
            else:
                (st.success if res.verified else st.warning)(
                    "Verified: trigger works on the vulnerable version and fails on the patched one."
                    if res.verified else "Not verified. It is kept but excluded from scoring; see the log.")
            show_case(store.get_case(res.case_id))
        except Exception as e:
            st.error(f"Generation failed: {e}")

    if b2.button("Load built-in sample cases"):
        try:
            ids = run_with_status("Loading sample cases", pipeline.load_samples)
            st.success(f"Loaded {len(ids)} sample cases. See the Cases tab.")
        except Exception as e:
            st.error(f"Loading samples failed: {e}")

# ---------------------------------------------------------------- 2. cases
with tab_cases:
    cases = store.list_cases()
    if not cases:
        st.info("No cases yet. Generate one or load the samples.")
    else:
        df = pd.DataFrame(cases)
        df["difficulty"] = df["difficulty"].map(lambda d: DIFFICULTIES.get(d or "", {}).get("label", "unrated"))
        df["lines"] = df["metrics"].map(lambda m: (m or {}).get("loc"))
        df["functions"] = df["metrics"].map(lambda m: (m or {}).get("functions"))
        df["verified"] = df["verified"].map({1: "yes", 0: "no", None: "unchecked"})
        df = df[["id", "title", "language", "cwe", "difficulty", "lines", "functions", "verified", "source", "created"]]
        st.dataframe(df, hide_index=True, use_container_width=True)
        pick = st.selectbox("Inspect case", [c["id"] for c in cases],
                            format_func=lambda i: next(f"{c['title']} ({i})" for c in cases if c["id"] == i))
        a, b, _ = st.columns([1, 1, 4])
        if a.button("Re-verify", disabled=not image_ok):
            try:
                run_with_status("Re-verifying case", pipeline.verify_one, pick)
            except Exception as e:
                st.error(f"Verification failed: {e}")
        if b.button("Delete case"):
            store.delete_case(pick)
            st.rerun()
        show_case(store.get_case(pick))

# ---------------------------------------------------------------- 3. scan & score
with tab_score:
    verified = [c for c in store.list_cases() if c["verified"]]
    st.write(f"{len(verified)} verified cases are eligible for scoring.")
    usable = [t for t in TOOLS if available(t)]
    tools = st.multiselect("Detectors", usable, default=usable, format_func=lambda t: TOOLS[t]["label"])

    if st.button("Run detectors on all verified cases", type="primary", disabled=not (verified and tools)):
        try:
            errors = run_with_status("Running detectors", pipeline.run_scans, verified, tools)
            if errors:
                with st.expander(f"{len(errors)} scanner errors"):
                    st.code("\n".join(errors), language="text")
        except Exception as e:
            st.error(f"Scanning failed: {e}")

    detail = scoring.per_case(store.list_cases(), store.all_findings(), store.all_scans())
    if detail.empty:
        st.info("No scan results yet.")
    else:
        board = scoring.scoreboard(detail)
        st.subheader("Scoreboard")
        st.dataframe(
            board.style.format({
                "Detection rate": "{:.0%}", "Exact-CWE rate": "{:.0%}",
                "Patch false-alarm rate": "{:.0%}", "Avg other findings": "{:.1f}",
            }, na_rep="–"),
            use_container_width=True,
        )
        st.bar_chart(board[["Detection rate", "Patch false-alarm rate"]])
        st.subheader("Detection by difficulty")
        st.caption("Detected cases out of cases scanned at each level. If the difficulty setting works, "
                   "detection should drop from left to right.")
        st.dataframe(scoring.by_difficulty(detail), use_container_width=True)
        st.warning("Caveat: Gemini both generated these cases and reviewed them, which tends to inflate "
                   "its score (same-model bias). The full design generates with several model families.")
        with st.expander("Per-case results"):
            st.dataframe(detail, hide_index=True, use_container_width=True)
        with st.expander("Raw findings"):
            st.dataframe(pd.DataFrame(store.all_findings()), hide_index=True, use_container_width=True)

# ---------------------------------------------------------------- activity log
st.divider()
with st.expander(f"Activity log ({len(st.session_state.activity)} lines this session)"):
    if st.session_state.activity:
        st.code("\n".join(st.session_state.activity[-200:]), language="text")
    else:
        st.caption("Nothing yet. Progress from each run is kept here for this browser session.")
    st.caption(f"A full log, including earlier sessions, is written to `{config.LOG_FILE}`.")
