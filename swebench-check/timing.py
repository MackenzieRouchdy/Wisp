"""Start-up time, per-command time and disk use of mini-swe-agent environments on one SWE-bench image.

cold: nothing cached, includes the download. warm: image already cached. Each start includes a first command.
"""
import json, os, shutil, statistics, subprocess, sys, time
from pathlib import Path

from minisweagent.config import get_config_from_spec
from minisweagent.run.benchmarks.swebench import get_sb_environment

iid, order = sys.argv[1], int(sys.argv[2])
kinds = ["docker", "singularity", "wisp"]
kinds = kinds[order % 3:] + kinds[:order % 3]  # rotate, so no backend always downloads first
WARM = {"docker": 7, "singularity": 3, "wisp": 7}


def used():
    subprocess.run(["sync"], check=True)
    s = os.statvfs("/")
    return (s.f_blocks - s.f_bfree) * s.f_frsize


def start(kind):
    config = get_config_from_spec("swebench.yaml")
    config["environment"]["environment_class"] = kind
    if kind == "docker":
        config["environment"]["pull_timeout"] = 900
    t = time.perf_counter()
    env = get_sb_environment(config, {"instance_id": iid})
    result = env.execute({"command": "true"})
    took = time.perf_counter() - t
    assert result["returncode"] == 0, (kind, result)
    return env, took


def stop(kind, env):
    if kind == "docker":  # its cleanup() runs in the background and would disturb the next measurement
        subprocess.run(["docker", "rm", "-f", env.container_id], check=True, capture_output=True)
        env.container_id = None
    else:
        env.cleanup()


rows = {}
for kind in kinds:
    try:
        disk = used()
        first, cold = start(kind)
        one = used()
        second, extra = start(kind)
        two = used()
        calls = []
        for _ in range(30):
            t = time.perf_counter()
            second.execute({"command": "true"})
            calls.append(time.perf_counter() - t)
        stop(kind, first), stop(kind, second)
        warm = [extra]
        while len(warm) < WARM[kind]:
            env, took = start(kind)
            warm.append(took)
            stop(kind, env)
        rows[kind] = {"cold_s": cold, "warm_s": statistics.median(warm), "warm_all": warm, "command_ms": statistics.median(calls) * 1000,
                      "disk_first_mb": (one - disk) / 1e6, "disk_extra_mb": (two - one) / 1e6}
    except Exception as e:
        rows[kind] = {"error": f"{type(e).__name__}: {e} {getattr(e, 'stderr', '')}"[:600]}
    print("TIMING", json.dumps({"instance": iid, "order": kinds, "kind": kind, **rows[kind]}), flush=True)
    if kind == "singularity":  # make room; the other caches are reused for grading
        for d in Path("/tmp").glob("minisweagent-*"):
            shutil.rmtree(d, ignore_errors=True)
        subprocess.run(["singularity", "cache", "clean", "-f"], capture_output=True)
