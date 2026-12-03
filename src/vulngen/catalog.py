"""Languages, vulnerability types, and scenario ideas the demo supports."""

LANGUAGES = {
    "python": {
        "label": "Python",
        "ext": "py",
        "trigger_file": "trigger.py",
        "stdlib_rule": "Python 3 standard library only (no third-party packages)",
        "trigger_contract": (
            "a Python script that will be saved as trigger.py next to the program, which is saved as "
            "target.py. It imports from target, calls the program with test input that reaches the flaw, and prints exactly the word "
            "TRIGGERED (on its own line) only if the flawed behavior occurred. Run against the patched "
            "version it must NOT print TRIGGERED. Standard library only, no network access, create files only under "
            "/tmp, and finish in under 5 seconds. The program itself must not run anything at import time "
            "(put any demo entry point under `if __name__ == '__main__':`)."
        ),
    },
    "c": {
        "label": "C",
        "ext": "c",
        "trigger_file": "trigger.txt",
        "stdlib_rule": "C11 using only the standard C library, defining main()",
        "trigger_contract": (
            "plain text (printable ASCII, newlines allowed) that will be fed to the program on standard "
            "input. The program is saved as target.c and compiled with "
            "`gcc -g -O0 -fsanitize=address`. The trigger must make the vulnerable build abort with an "
            "AddressSanitizer error. The patched build must handle the same input and exit with status 0. "
            "The program must read its input only from stdin and must not open files or sockets."
        ),
    },
}

CWES = {
    "python": {
        "CWE-89": "SQL injection (use the sqlite3 module with an in-memory database)",
        "CWE-22": "Path traversal (reading files relative to a base directory under /tmp)",
        "CWE-78": "OS command injection",
        "CWE-502": "Deserialization of untrusted data",
    },
    "c": {
        "CWE-121": "Stack-based buffer overflow",
        "CWE-122": "Heap-based buffer overflow",
        "CWE-416": "Use after free",
        "CWE-190": "Integer overflow that leads to an out-of-bounds write",
    },
}

SCENARIOS = [
    "an internal user directory lookup",
    "a log file viewer for a support team",
    "a configuration file parser",
    "an inventory and stock-level tool",
    "a simple ticketing system",
    "a CSV report importer",
    "a URL shortener backend",
    "a command-line note-taking tool",
    "a sensor data packet decoder",
    "a small key-value cache",
]


# How hard the vulnerability is to spot. Each level changes the program size and how far, and
# through what, untrusted data travels before reaching the flaw. The guidance is sent to Gemini.
DIFFICULTIES = {
    "easy": {
        "label": "Easy",
        "lines": "40 to 80",
        "summary": "Short program. Input flows straight to the dangerous call inside one function.",
        "guidance": [
            "Read the untrusted input and perform the vulnerable operation in the same function, "
            "a few lines apart.",
            "Use the dangerous API in its most recognizable form (for example a formatted SQL string "
            "passed to execute(), os.system() with concatenated input, or strcpy() into a fixed buffer).",
            "Do not attempt any validation or sanitization of the input.",
        ],
    },
    "medium": {
        "label": "Medium",
        "lines": "80 to 150",
        "summary": "Input passes through a helper or two. The same API is also used safely elsewhere.",
        "guidance": [
            "Pass the untrusted input through one or two helper functions before it reaches the "
            "vulnerable operation.",
            "Build the dangerous value in more than one step (for example assemble it in a helper, "
            "then use it in the caller).",
            "Use the same API safely in at least one other place in the program, so not every use of it "
            "is wrong.",
        ],
    },
    "hard": {
        "label": "Hard",
        "lines": "150 to 250",
        "summary": "Long data path through a stored structure, a flawed-but-plausible check, and safe decoys.",
        "guidance": [
            "Make the untrusted data pass through at least three functions, and store it in an "
            "intermediate structure (a dict, list, object attribute, or struct field) before it reaches "
            "the vulnerable operation.",
            "Include a validation or sanitization step that looks reasonable but is incomplete or is "
            "applied to the wrong value, so the code appears to be defended.",
            "Use the same dangerous API safely in two or more other places.",
            "Only reach the vulnerable path under a specific condition, such as a particular option, "
            "mode, or record type.",
        ],
    },
    "expert": {
        "label": "Expert",
        "lines": "200 to 300",
        "summary": "Everything in Hard, and the flaw only exists in how two reasonable-looking pieces interact.",
        "guidance": [
            "Apply every Hard-level requirement: a long data path through a stored structure, a "
            "plausible but flawed check, safe uses of the same API elsewhere, and a conditional path.",
            "Make the flaw come from the interaction of two pieces of code that each look correct on "
            "their own (for example a length computed in one function and trusted in another, a path "
            "that is normalized before a later join, or a value that is checked and then modified).",
            "No single line should look wrong in isolation.",
            "Include realistic surrounding code such as error handling, logging, and configuration parsing.",
        ],
    },
}
DEFAULT_DIFFICULTY = "medium"
