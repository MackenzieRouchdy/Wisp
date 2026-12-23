"""A stand-in for the ``wisp`` binary that replays protocol/examples/.

Unit tests run it in place of the real binary, so the SDK is checked against
the same golden outputs the Rust tests enforce, on any operating system.

Environment:
  FAKE_WISP_EXAMPLES  directory holding the protocol examples (required)
  FAKE_WISP_LOG       append each argv (as a JSON line) here
  FAKE_WISP_SCENARIO  old | newschema | usage | setup | importfail | oom | dead
"""

import json
import os
import sys

EXAMPLES = os.environ["FAKE_WISP_EXAMPLES"]
SCENARIO = os.environ.get("FAKE_WISP_SCENARIO", "")


def example(name):
    with open(os.path.join(EXAMPLES, name), encoding="utf-8") as f:
        return f.read().strip()


def flag(argv, name):
    return argv[argv.index(name) + 1] if name in argv else None


def emit(text):
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def version(argv):
    if SCENARIO == "old" or "--json" not in argv:
        if "--json" in argv:
            sys.stderr.write("wisp: --version must be used on its own\n")
            return 2
        emit("wisp 0.1.0")
        return 0
    doc = json.loads(example("version.json"))
    doc["version"] = "0.2.0"
    if SCENARIO == "newschema":
        doc["schemas"]["report"] = 2
    emit(json.dumps(doc, separators=(",", ":")))
    return 0


def session(argv):
    if SCENARIO == "usage":
        sys.stderr.write("wisp: unknown option --bogus\n")
        return 2
    result = json.loads(example("command-result.json"))
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except ValueError:
            emit(example("command-error.json"))
            continue
        if request.get("op") == "close":
            break
        if SCENARIO == "dead":
            break  # the sandbox died without answering
        reply = dict(result)
        # Echo the request so tests can check what the SDK sent.
        reply["stdout"] = json.dumps(request, sort_keys=True)
        if SCENARIO == "oom":
            reply.update(status="oom", exit_code=137, signal=9)
            emit(json.dumps(reply))
            break
        emit(json.dumps(reply))
    emit(example("session-summary.json"))
    return 0


def one_shot(argv):
    if SCENARIO == "usage":
        sys.stderr.write("wisp: --memory: invalid value\n")
        return 2
    report = flag(argv, "--report")
    doc = example("run-report.json")
    if SCENARIO == "setup":
        obj = json.loads(doc)
        obj.update(status="error", exit_code=125, error="cgroup v2 memory controller is not delegated")
        doc = json.dumps(obj)
    if report:
        with open(report, "w", encoding="utf-8") as f:
            f.write(doc + "\n")
    if SCENARIO == "setup":
        sys.stderr.write("wisp: cgroup v2 memory controller is not delegated\n")
        return 125
    data = sys.stdin.read()
    sys.stdout.write("hi\n" + data)
    sys.stderr.write("from the command\n")
    return 0


def do_import(argv):
    report = flag(argv, "--report")
    if SCENARIO == "importfail":
        if report:
            with open(report, "w", encoding="utf-8") as f:
                f.write(example("import-error.json") + "\n")
        sys.stderr.write("wisp: import: layer 2 does not match its digest\n")
        return 125
    doc = example("import-summary.json")
    if report:
        with open(report, "w", encoding="utf-8") as f:
            f.write(doc + "\n")
    emit(doc)
    return 0


def main():
    argv = sys.argv[1:]
    log = os.environ.get("FAKE_WISP_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps(argv) + "\n")
    if argv[:1] in (["--version"], ["-V"]):
        return version(argv)
    if argv[:1] == ["session"]:
        return session(argv)
    if argv[:1] == ["import"]:
        return do_import(argv)
    if argv[:1] == ["start"]:
        emit(f"id={flag(argv, '--id')} socket=/run/user/1000/wisp/sessions/{flag(argv, '--id')}.sock")
        return 0
    if argv[:1] == ["exec"]:
        emit(example("command-result.json"))
        return 0
    if argv[:1] == ["stop"]:
        emit(example("session-summary.json"))
        return 0
    if argv[:1] == ["--recover"]:
        emit("recovered=1 active=0 failed=0")
        return 0
    if "--" in argv:
        return one_shot(argv)
    sys.stderr.write(f"fake wisp: unhandled {argv}\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
