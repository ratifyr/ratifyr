"""Asserts the wrapper selftest's Playwright JSON report: tag-filtered persona projects, both
passing, the wrapper as the config file, attachments under the REPO's test-results."""
import json
import sys

report_path, repo_dir = sys.argv[1], sys.argv[2]
r = json.load(open(report_path))
runs = sorted((s["title"], t["projectName"], t["results"][-1]["status"])
              for f in r["suites"] for s in f["specs"] for t in s["tests"])
assert runs == [("US-0001.1 admin is Ada", "ada-example-test", "passed"),
                ("US-0001.2 untagged runs as the no-role persona", "default", "passed"),
                ("US-0001.3 unknown persona tag runs as the no-role persona, not nowhere", "default", "passed")], runs
assert r["config"]["configFile"] == "/opt/aidw/playwright/aidw.config.mts", r["config"]["configFile"]
shots = [a["path"] for f in r["suites"] for s in f["specs"] for t in s["tests"] for a in t["results"][-1]["attachments"]]
assert shots and all(p.startswith(f"{repo_dir}/test-results/") for p in shots), shots
print("report ok")
