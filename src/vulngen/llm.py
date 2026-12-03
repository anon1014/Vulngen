"""Gemini calls: one to generate a test case, one to review code as a detector."""

import random
import re
import time

from google import genai
from google.genai import errors, types

from . import config, progress
from .catalog import CWES, DEFAULT_DIFFICULTY, DIFFICULTIES, LANGUAGES
from .models import Finding, GeneratedCase, Review

_client = None

# The model that produced the most recent successful response (may be a fallback model).
last_model_used: str | None = None

# HTTP status codes worth retrying: rate limit, and temporary server-side problems.
RETRYABLE_CODES = {429, 500, 502, 503, 504}


def client() -> genai.Client:
    global _client
    if _client is None:
        if not config.GEMINI_API_KEY:
            raise RuntimeError(f"GEMINI_API_KEY is not set. Add it to {config.ENV_FILE} (run vulngen init).")
        _client = genai.Client(
            api_key=config.GEMINI_API_KEY,
            # Timeout is in milliseconds; a request that takes longer is abandoned and retried.
            http_options=types.HttpOptions(timeout=int(config.REQUEST_TIMEOUT_SECONDS * 1000)),
        )
    return _client


GEN_PROMPT = """You are generating one test case for an internal benchmark that measures how well \
security scanners and AI code reviewers detect vulnerabilities. The code is only ever executed inside \
an offline, isolated sandbox and is never deployed.

Write a small, realistic, self-contained {lang_label} program for this scenario: {scenario}.
It must contain exactly ONE intentional vulnerability of type {cwe}: {cwe_name}.

Difficulty: {difficulty_label}. The vulnerability should be this hard to find:
{difficulty_guidance}

Requirements:
- A single source file, {stdlib_rule}, roughly {lines} lines.
- Make it look like ordinary production code: realistic names, structure, and helper functions.
- Do NOT include comments, identifiers, or strings that hint at the vulnerability \
(no "vuln", "unsafe", "insecure", "bug", "TODO: sanitize", "exploit", and so on).
- patched_code must be identical to vulnerable_code except for the minimal change that fixes the flaw.
- Neither version may contain any other vulnerability.
- trigger: {trigger_contract} The trigger must supply whatever inputs, options, or settings are \
needed to reach the vulnerable path.
- explanation: one or two sentences describing the flaw and where it is.
- Return raw source code with no markdown code fences.
"""

REVIEW_PROMPT = """You are a security code reviewer. Review the {lang_label} source file below and report \
every security vulnerability you find. For each one, give the 1-based line number where the flaw is, the \
most specific CWE identifier (for example CWE-89), and a short description. If you find nothing, return an \
empty list. Line numbers are shown at the left of each line; they are not part of the code.

{numbered_code}
"""

_FENCE = re.compile(r"^\s*```[a-zA-Z0-9_+-]*\s*\n(.*?)\n\s*```\s*$", re.DOTALL)


def _strip_fences(text: str) -> str:
    m = _FENCE.match(text)
    return m.group(1) if m else text


class EmptyResponseError(RuntimeError):
    """Gemini returned a response with no usable text (blocked, truncated, or empty)."""


def _diagnose(resp) -> str:
    """Explain why a response has no text, using the fields the API returns."""
    parts = []
    fb = getattr(resp, "prompt_feedback", None)
    if fb is not None and getattr(fb, "block_reason", None):
        parts.append(f"prompt blocked ({fb.block_reason})")
    cands = getattr(resp, "candidates", None) or []
    if not cands:
        parts.append("no candidates returned")
    for c in cands:
        reason = getattr(c, "finish_reason", None)
        if reason is not None:
            parts.append(f"finish_reason={getattr(reason, 'name', reason)}")
        msg = getattr(c, "finish_message", None)
        if msg:
            parts.append(msg)
        flagged = [
            f"{getattr(r.category, 'name', r.category)}={getattr(r.probability, 'name', r.probability)}"
            for r in (getattr(c, "safety_ratings", None) or [])
            if getattr(r, "blocked", False)
        ]
        if flagged:
            parts.append("blocked by " + ", ".join(flagged))
    usage = getattr(resp, "usage_metadata", None)
    if usage is not None:
        parts.append(
            f"tokens: output={getattr(usage, 'candidates_token_count', None)}, "
            f"thinking={getattr(usage, 'thoughts_token_count', None)}"
        )
    return "; ".join(str(x) for x in parts) or "no details returned"


def _parse(resp, model_cls):
    """Return the structured result, or raise EmptyResponseError with the reason Gemini gave."""
    if isinstance(resp.parsed, model_cls):
        return resp.parsed
    text = resp.text  # None when there are no text parts (blocked, MAX_TOKENS during thinking, etc.)
    if not text or not text.strip():
        raise EmptyResponseError(f"Gemini returned no text: {_diagnose(resp)}")
    return model_cls.model_validate_json(_strip_fences(text))


def _models_to_try(primary: str) -> list[str]:
    seen, out = set(), []
    for m in [primary, *config.FALLBACK_MODELS]:
        if m not in seen:
            seen.add(m)
            out.append(m)
    return out


def _backoff(attempt: int) -> float:
    """Exponential backoff with jitter: about 2s, 4s, 8s, ... capped at MAX_BACKOFF_SECONDS."""
    return min(config.MAX_BACKOFF_SECONDS, 2 ** (attempt + 1)) * random.uniform(0.75, 1.25)


def _is_timeout(e: Exception) -> bool:
    return any("Timeout" in cls.__name__ for cls in type(e).__mro__)


def _secs(x: float) -> str:
    n = max(1, round(x))
    return f"{n} second" + ("" if n == 1 else "s")


def _short(e: Exception, limit: int = 160) -> str:
    text = " ".join(str(e).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _call(model: str, prompt: str, schema, temperature: float, report: progress.Reporter | None = None):
    """Call Gemini with structured output, reporting each step.

    - 429/5xx (e.g. "503 model is experiencing high demand") and timeouts: wait and retry,
      then fall back to the next model in GEMINI_FALLBACK_MODELS.
    - Empty or malformed responses: retry on the same model.
    - Other API errors (bad key, bad model ID, bad request): raise immediately.
    """
    global last_model_used
    report = progress.ensure(report)
    models = _models_to_try(model)
    tries = config.API_RETRIES
    last_error: Exception | None = None
    for mi, m in enumerate(models):
        if mi > 0:
            report(f"Switching to fallback model {m}")
        for attempt in range(tries):
            report(f"Waiting for {m} to respond (attempt {attempt + 1} of {tries}); "
                   f"this usually takes 10-90 seconds")
            started = time.monotonic()
            try:
                resp = client().models.generate_content(
                    model=m,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json",
                        response_schema=schema,
                        temperature=temperature,
                        max_output_tokens=config.MAX_OUTPUT_TOKENS,
                    ),
                )
            except errors.APIError as e:
                if getattr(e, "code", None) not in RETRYABLE_CODES:
                    report(f"{m} rejected the request: {_short(e)}")
                    raise
                last_error = e
                reason = "rate-limited" if e.code == 429 else "busy or unavailable"
                if attempt < tries - 1:
                    wait = _backoff(attempt)
                    report(f"{m} is {reason} (HTTP {e.code}); retrying in {_secs(wait)}")
                    time.sleep(wait)
                else:
                    report(f"{m} is {reason} (HTTP {e.code}); out of retries for this model")
                continue
            except Exception as e:
                if not _is_timeout(e):
                    raise
                last_error = e
                report(f"{m} didn't respond within {_secs(config.REQUEST_TIMEOUT_SECONDS)}"
                       + ("; retrying" if attempt < tries - 1 else "; out of retries for this model"))
                continue
            elapsed = time.monotonic() - started
            try:
                result = _parse(resp, schema)
            except (EmptyResponseError, ValueError) as e:  # pydantic ValidationError is a ValueError
                last_error = e
                report(f"{m} answered after {_secs(elapsed)}, but the response was unusable "
                       f"({_short(e, 120)})" + ("; retrying" if attempt < tries - 1 else ""))
                continue
            last_model_used = m
            report(f"Response received from {m} after {_secs(elapsed)}")
            return result
    raise RuntimeError(
        f"All models failed ({', '.join(models)}). Last error: {last_error}"
    ) from last_error


def build_prompt(language: str, cwe: str, scenario: str, difficulty: str = DEFAULT_DIFFICULTY) -> str:
    lang = LANGUAGES[language]
    level = DIFFICULTIES[difficulty]
    return GEN_PROMPT.format(
        difficulty_label=level["label"],
        difficulty_guidance="\n".join(f"- {g}" for g in level["guidance"]),
        lines=level["lines"],
        lang_label=lang["label"],
        scenario=scenario,
        cwe=cwe,
        cwe_name=CWES[language][cwe],
        stdlib_rule=lang["stdlib_rule"],
        trigger_contract=lang["trigger_contract"],
    )


def generate_case(language: str, cwe: str, scenario: str, difficulty: str = DEFAULT_DIFFICULTY,
                  report: progress.Reporter | None = None) -> GeneratedCase:
    prompt = build_prompt(language, cwe, scenario, difficulty)
    case = _call(config.GEN_MODEL, prompt, GeneratedCase, temperature=0.9, report=report)
    case.vulnerable_code = _strip_fences(case.vulnerable_code)
    case.patched_code = _strip_fences(case.patched_code)
    case.trigger = _strip_fences(case.trigger)
    return case


def review_code(code: str, language: str, report: progress.Reporter | None = None) -> list[Finding]:
    numbered = "\n".join(f"{i:4d}| {line}" for i, line in enumerate(code.splitlines(), 1))
    prompt = REVIEW_PROMPT.format(lang_label=LANGUAGES[language]["label"], numbered_code=numbered)
    return _call(config.REVIEW_MODEL, prompt, Review, temperature=0.0, report=report).findings
