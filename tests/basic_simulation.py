"""Independent stdio processes, synthetic identities and grants only."""
import concurrent.futures as cf
import contextlib, json, os, random, sqlite3, subprocess, sys, tempfile, time, threading
from pathlib import Path
from test_basic import Fixture
from ithz_mcp import basic as b, control as c, BUILD_ID
from ithz_mcp.verification import verify_archive

ROLES = ["director","ask"] + [f"research-{i}" for i in range(10)]
CLIENTS = ["codex","claude","gemini","cursor","vscode","mcp"]
seed = 1229

class Client:
    def __init__(self, path, env, host, memory=False):
        self.counter = 0
        mod = ["ithz_mcp.basic_stdio","--service"] if not memory else [
            "ithz_mcp","mcp-server","--storage-profile","native-archive","--mode","write-enabled"]
        self.p = subprocess.Popen([sys.executable,"-B","-m",*mod,"--project",str(path)],
                 cwd=path,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        init = self.send("initialize",dict(protocolVersion="2025-11-25",
            capabilities={},clientInfo={"name":"synthetic-"+host,"version":"1"}))
        assert init["serverInfo"]["_meta"]["ithz"]["build"]==BUILD_ID
        self.send("notifications/initialized",{},notice=True)
        methods = {v["name"] for v in self.send("tools/list",{})["tools"]}
        assert ("ithz_archive_append_event" if memory else "ithz_basic_transition") in methods

    def send(self, name, params, notice=False, lost=False):
        self.counter+=1
        doc=dict(jsonrpc="2.0",method=name,params=params)
        if not notice:doc["id"]=self.counter
        self.p.stdin.write((json.dumps(doc,ensure_ascii=False)+"\n").encode())
        self.p.stdin.flush()
        if notice or lost:return
        data = self.p.stdout.readline()
        if not data:raise RuntimeError(self.p.stderr.read()[-230:])
        ans=json.loads(data)
        assert ans["id"]==self.counter and "result" in ans,ans.get("error")
        return ans["result"]

    def call(self,name,params,deny=False,lost=False):
        for retry in range(5):
            out=self.send("tools/call",dict(name="ithz_"+name,arguments=params),lost=lost)
            if lost:return
            obj=out["structuredContent"]
            if not out.get("isError"):
                assert not deny, name
                if name.startswith("basic_"):
                    assert json.loads(out["content"][0]["text"])==obj
                    return obj["data"]
                return obj
            reason=obj.get("data",{}).get("reason") or obj.get("_ithz",{}).get("status")
            if deny:return reason
            if reason not in ("authority_invalid_or_unavailable","invalid_or_unavailable","conflict","retry_required"):
                raise RuntimeError((name,reason))
            time.sleep(.2*(retry+1))
        raise RuntimeError(("retry limit",name,reason))

    def close(self,crash=False):
        if self.p.poll() is None:
            if crash:self.p.kill()
            self.p.stdin.close()
            try:self.p.wait(12)
            except subprocess.TimeoutExpired:self.p.kill();self.p.wait();raise
        self.p.stdout.close();self.p.stderr.close()


def simulation(home):
    f=Fixture(home)
    h=f.h
    body=h.chain[-1]["body"]
    body["permissions"] += [{"actor":role,"scopes":["work","project"],"actions":["task","dispatch","restart","archive"]} for role in ROLES]
    h.chain[-1]=h.signed_item(body)
    h.flush()
    envs={role:{**os.environ,**h.environment(role)} for role in ROLES}
    report=dict(build=BUILD_ID,seed=seed,actors=len(ROLES),simulated=CLIENTS)
    def memory(pair):
        i,role=pair
        session=Client(f.p,envs[role],CLIENTS[i%6],True)
        try:
            event="shared case Θ ℏ "+str(i)
            val=session.call("archive_append_event",dict(kind="note",text=event,operation_id=f"example-{i}"))
            eid=val["event"]["event_id"]
            found=session.call("archive_get_evidence",dict(identifier=eid))
            assert found["found"]
            return eid
        finally:session.close()
    with cf.ThreadPoolExecutor(3) as pool:
        ids=list(pool.map(memory,enumerate(ROLES[:6])))
    assert len(set(ids))==6
    info=verify_archive(f.p)
    assert info["valid"]
    report["memory"]={"unique":len(ids),"generation":info["generation"]}
    f.ctx.update(generation=info["generation"],evidence=ids)
    tasks=[]
    for i,role in enumerate(ROLES):
        t="test-"+role
        steps=[f.req(step,j,t,role) for j,step in enumerate(["create","deliver","ack","reserve","start","checkpoint","complete"])]
        with h.actor("assigner"):
            for r in steps[:2]:
                f.grant(r)
                b.transition(f.p,r,f.ctx if r["action"]=="create" else None)
            assert b.transition(f.p,steps[1])["replayed"]
        with h.actor(role):
            f.grant(steps[4])
        tasks.append(steps)
    interrupted=set(random.Random(seed).sample(range(12),4))
    sessions=[]
    try:
        for i,role in enumerate(ROLES):
            sessions.append(Client(f.p,envs[role],CLIENTS[i%6]))
        assert all(session.p.poll() is None for session in sessions)
        barrier=threading.Barrier(12,timeout=20)
        def work(i):
            client=sessions[i]
            barrier.wait()
            for j in range(2,7):
                req=tasks[i][j]
                if j==3 and i in interrupted:
                    client.call("basic_transition",dict(request=req),lost=True)
                    time.sleep(random.Random(seed+i).uniform(.001,.08))
                    client.close(crash=True)
                    client=sessions[i]=Client(f.p,envs[ROLES[i]],CLIENTS[i%6])
                receipt=client.call("basic_transition",dict(request=req))
                assert receipt["revision"]==j+1
                if j==4:
                    dup=client.call("basic_transition",dict(request=req))
                    assert dup["replayed"] and dup["receipt_sha256"]==receipt["receipt_sha256"]
                if j==5 and i==0:
                    client.close(crash=True)
                    client=sessions[i]=Client(f.p,envs[ROLES[i]],"claude")
                    snapshot=client.call("basic_checkpoint",dict(task_id=req["task_id"],scope="work"))
                    assert snapshot["owner"]=="director" and snapshot["context"]==f.ctx
                    assert snapshot["receipt_sha256"]==receipt["receipt_sha256"]
                    assert client.call("basic_transition",dict(request={**tasks[i][6],"expected_revision":4}),deny=True)=="task_revision_conflict"
            assert receipt["state"]=="completed"
            return receipt["receipt_sha256"]
        with cf.ThreadPoolExecutor(12) as pool:receipts=list(pool.map(work,range(12)))
        assert len(set(receipts))==12
        h.advance("STOP")
        with h.actor("worker"):
            assert b.status(f.p)["state"]=="STOP"
        def refusal(i):
            return sessions[i].call("basic_transition",dict(request=tasks[i][4]),deny=True)
        with cf.ThreadPoolExecutor(4) as pool:denials=list(pool.map(refusal,range(12)))
        assert set(denials)=={"stale_mandate"},denials
        report.update(completed=12,duplicate_delivery=12,duplicate_start=12,interruptions=sorted(interrupted),
                      handoff="codex-to-claude simulated same owner",stop_denials=len(denials))
    finally:
        for client in sessions:client.close()
    with contextlib.closing(sqlite3.connect(h.state/"admission.sqlite")) as db:
        stats=dict(db.execute("SELECT rev,count(*) FROM transitions GROUP BY rev").fetchall())
        assert stats=={j:12 for j in range(1,8)},stats
        assert db.execute("PRAGMA integrity_check").fetchone()==("ok",)
        report["rows"]=sum(stats.values())
    with h.actor("worker"):
        assert b.status(f.p)["ledger_drained"]
        again=Client(f.p,dict(os.environ),"mcp")
        try:assert again.call("basic_status",{})["state"]=="STOP"
        finally:again.close()
    return report

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as home:
        print(json.dumps(simulation(Path(home)),sort_keys=True),flush=True)
