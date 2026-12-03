import subprocess, time, json
TOK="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"; REPO="changjiang009/trx-ci"
SHA="b4e0e199999"  # filled below from git
def sh(c,t=200):
    p=subprocess.run(["bash","-lc",c],cwd="/root/trx-ci",capture_output=True,text=True,timeout=t)
    return ((p.stdout or "")+(p.stderr or "")).strip()

SHA = sh("git rev-parse HEAD")
print("sha", SHA)

def api(u):
    o = sh("curl -s --max-time 25 -H 'Authorization: Bearer %s' '%s'" % (TOK,u))
    try: return json.loads(o)
    except Exception: return {}

for _ in range(24):
    d = api("https://api.github.com/repos/%s/actions/runs?head_sha=%s&per_page=3" % (REPO,SHA))
    rs = d.get("workflow_runs",[])
    if rs:
        r=rs[0]
        print("run",r["id"],r["status"],r.get("conclusion"))
        if r["status"]=="completed":
            a=api("https://api.github.com/repos/%s/actions/runs/%s/artifacts"%(REPO,r["id"]))
            for x in a.get("artifacts",[]):
                print("ARTIFACT", x["id"], x["name"], x["size_in_bytes"])
            break
    else:
        print("waiting for run...")
    time.sleep(20)
