"""Grade one SWE-bench instance in Docker and in Wisp, through mini-swe-agent's own environments.

Each backend runs the official evaluation script twice, without and with the known fix. The
official swebench grader reads the logs. Exits 1 unless both backends give the expected verdicts
and the same outcome for every graded test.
"""
import base64, json, os, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from datasets import load_dataset
from swebench.harness.grading import get_eval_report
from swebench.harness.test_spec.test_spec import make_test_spec

from minisweagent.config import get_config_from_spec
from minisweagent.run.benchmarks.swebench import get_sb_environment
from minisweagent.utils.serialize import recursive_merge

iid, kinds = sys.argv[1], sys.argv[2].split(",")
out = Path(sys.argv[3]); out.mkdir(parents=True, exist_ok=True)
overrides = json.loads(os.getenv("ENV_OVERRIDES", "{}"))
row = next(r for r in load_dataset("princeton-nlp/SWE-bench_Verified", split="test") if r["instance_id"] == iid)
if image := os.getenv("IMAGE_OVERRIDE"):
    row["docker_image"] = image
spec = make_test_spec(row)


def run(env, command, timeout=60):
    result = env.execute({"command": command}, timeout=timeout)
    if result["returncode"] != 0:
        raise RuntimeError(f"{command[:80]!r}: {result}")
    return result["output"]


def put(env, path, text):
    data = base64.b64encode(text.encode()).decode()
    for i in range(0, max(len(data), 1), 60000):  # one argument may hold 128 KiB at most
        run(env, f"printf %s '{data[i:i + 60000]}' >> {path}.b64")
    run(env, f"base64 -d {path}.b64 > {path}")


def grade(kind, fixed):
    label = f"{kind}-{'fixed' if fixed else 'unfixed'}"
    config = recursive_merge(get_config_from_spec("swebench.yaml"),
                             {"environment": {"environment_class": kind, **(overrides if kind == "wisp" else {})}})
    if kind == "docker":
        config["environment"]["pull_timeout"] = 900
    start = time.time()
    env = get_sb_environment(config, row)
    ready = time.time() - start
    try:
        if fixed:
            put(env, "/tmp/fix.diff", row["patch"])
            run(env, "git apply /tmp/fix.diff")
        put(env, "/eval.sh", spec.eval_script)
        start = time.time()
        result = env.execute({"command": "bash /eval.sh > /eval.log 2>&1"}, timeout=1200)
        took = time.time() - start
        size = int(run(env, "wc -c < /eval.log"))
        log = "".join(run(env, f"tail -c +{i + 1} /eval.log | head -c 500000") for i in range(0, size, 500000))
    finally:
        env.cleanup()
    path = out / f"{label}.log"
    path.write_text(log)
    report = get_eval_report(spec, {"instance_id": iid, "model_name_or_path": label, "model_patch": "x"}, path, True)[iid]
    tests = {t: s for group in report.get("tests_status", {}).values() for s, ts in group.items() for t in ts}
    print(f"{label}: resolved={report['resolved']} tests passing {sum(s == 'success' for s in tests.values())}/{len(tests)} "
          f"start {ready:.1f}s eval {took:.1f}s {result['exception_info']}", flush=True)
    return report["resolved"], tests


# Backends one after the other so they do not compete for the machine.
results = {}
for kind in kinds:
    get = lambda fixed: grade(kind, fixed)
    results[kind] = dict(zip((False, True), ThreadPoolExecutor(2).map(get, (False, True))))
ok = True
for fixed in (False, True):
    verdicts = {k: r[fixed][0] for k, r in results.items()}
    base = results[kinds[0]][fixed][1]
    differ = sorted({t for r in results.values() for t in base.keys() | r[fixed][1].keys() if base.get(t) != r[fixed][1].get(t)})
    good = set(verdicts.values()) == {fixed} and not differ and base
    ok &= bool(good)
    line = f"| {iid} | {'with fix' if fixed else 'without fix'} | " + " | ".join(
        f"{k}: resolved={v}, {sum(s == 'success' for s in results[k][fixed][1].values())}/{len(results[k][fixed][1])}" for k, v in verdicts.items()
    ) + f" | {len(differ)} tests differ | {'OK' if good else 'MISMATCH'} |"
    print(line, *differ[:20], sep="\n")
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as f:
            f.write(line + "\n")
sys.exit(not ok)
