import json, subprocess, sys

HOST = "154.36.188.72"
import paramiko
c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect(HOST, username="root", password="7CUfG1JX0zFn", allow_agent=False, look_for_keys=False)

def sh(cmd, t=90):
    i, o, e = c.exec_command(cmd, timeout=t)
    out = o.read().decode("utf-8", "replace"); err = e.read().decode("utf-8", "replace")
    return o.channel.recv_exit_status(), out, err

print("=== workflow full ===")
_, out, _ = sh("cat /root/trx-ci/.github/workflows/build-ipa.yml")
print(out)

print("=== recent runs (api) ===")
TOK = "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"
_, out, err = sh(
    "curl -s -H 'Authorization: token %s' "
    "'https://api.github.com/repos/changjiang009/trx-ci/actions/runs?per_page=5'" % TOK)
try:
    d = json.loads(out)
    for r in d.get("workflow_runs", []):
        print(r["id"], r["status"], r.get("conclusion"), r["head_sha"][:8], r["created_at"], r["name"])
except Exception as ex:
    print("parse fail", ex); print(out[:800]); print(err[:400])
c.close()
