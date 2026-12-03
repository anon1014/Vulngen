"""Settings and paths.

Installed packages live in a read-only location, so everything the user owns
(settings, generated cases, the database) goes in a home folder instead:

    VULNGEN_HOME (default: ~/.vulngen)
        .env            settings and API key (created by `vulngen init`)
        data/           SQLite database and generated cases

Settings are read from, in order of priority:
    1. real environment variables
    2. a .env file in the current directory
    3. VULNGEN_HOME/.env
"""

import os
from importlib.resources import files
from pathlib import Path

from dotenv import load_dotenv

PACKAGE_DIR = Path(__file__).resolve().parent
RESOURCES = Path(str(files("vulngen") / "resources"))
SANDBOX_DIR = RESOURCES / "sandbox"
SAMPLES_DIR = RESOURCES / "samples"
ENV_TEMPLATE = RESOURCES / "env.example"

HOME = Path(os.getenv("VULNGEN_HOME", Path.home() / ".vulngen")).expanduser()
ENV_FILE = HOME / ".env"

# load_dotenv never overrides variables that are already set, so the first file wins.
load_dotenv(Path.cwd() / ".env")
load_dotenv(ENV_FILE)

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEN_MODEL = os.getenv("GEMINI_GEN_MODEL", "gemini-3.8-flash")
REVIEW_MODEL = os.getenv("GEMINI_REVIEW_MODEL", GEN_MODEL)
# Thinking models spend part of this budget on reasoning before writing the JSON.
MAX_OUTPUT_TOKENS = int(os.getenv("GEMINI_MAX_OUTPUT_TOKENS", "32768"))

# Models to try, in order, if the main model is overloaded (503) or rate-limited (429).
# Comma-separated; leave empty to disable fallback.
FALLBACK_MODELS = [m.strip() for m in os.getenv("GEMINI_FALLBACK_MODELS", "gemini-3.5-flash").split(",") if m.strip()]
# Attempts per model before moving to the next one (waits roughly 2s, 4s, 8s, ... between tries).
API_RETRIES = int(os.getenv("GEMINI_API_RETRIES", "4"))
MAX_BACKOFF_SECONDS = float(os.getenv("GEMINI_MAX_BACKOFF_SECONDS", "30"))
# Give up on a single Gemini request after this long (it is then retried), so a call can't hang forever.
REQUEST_TIMEOUT_SECONDS = float(os.getenv("GEMINI_TIMEOUT_SECONDS", "180"))

SANDBOX_IMAGE = os.getenv("SANDBOX_IMAGE", "vulngen-sandbox:latest")

LINE_TOLERANCE = int(os.getenv("LINE_TOLERANCE", "2"))

SEMGREP_CONFIG = {
    "python": os.getenv("SEMGREP_CONFIG_PYTHON", "p/python"),
    "c": os.getenv("SEMGREP_CONFIG_C", "p/c"),
}

DATA_DIR = Path(os.getenv("VULNGEN_DATA_DIR", HOME / "data")).expanduser()
CASES_DIR = DATA_DIR / "cases"
DB_PATH = DATA_DIR / "vulngen.db"
LOG_FILE = Path(os.getenv("VULNGEN_LOG_FILE", HOME / "vulngen.log")).expanduser()
