"""Run three real CLI calls and one expected refusal on self-contained input data."""
import base64,json,os,subprocess,sys
from pathlib import Path
root=Path(__file__).resolve().parents[2]
def cli(op,data,ok=True):
    p=subprocess.run([sys.executable,"-B","-m","harness","portable",op],cwd=root,
                     env={**os.environ,"PYTHONPATH":"src"},input=json.dumps(data).encode(),
                     capture_output=True,timeout=10)
    if (p.returncode==0)!=ok:raise RuntimeError(p.stdout.decode("ascii","replace"))
    return json.loads(p.stdout)
def main():
    file="settings.json";intent="Add an export flag to features. No tooltip."
    b={"schema":2,"files":{file:{"base64":base64.b64encode(b'{"features":{},"kept":"unchanged"}\n').decode(),"mode":420}},
       "contract":{"version":1,"intent":intent,"scope":{"read_paths":[file],"edit_paths":[file]},"cases":[],
                   "sources":[{"id":"owner","origin":"owner","text":intent}]},
       "policy":{"version":1,"files":{file:"json"},"shapes":{"flag":{"object":{"type":{"const":"boolean"}}}},
                 "rules":[{"file":file,"path":["features","export"],"op":"add","shape":"flag"}]}}
    f=cli("frame",b)
    b.update(base_digest=f["base"],contract_digest=f["contract"],policy_digest=f["policy_digest"])
    def act(v):
        return {**b,"action":{"action":"propose","edits":[{"id":"r1","value":v}]}}
    c=cli("propose",act({"type":"boolean"}))
    inspected=cli("inspect",{**b,"patch":c["diagnostic_patch"]})
    refused=cli("propose",act({"type":"boolean","description":"a guess"}),False)
    assert inspected["candidate"]==c["candidate"] and "diagnostic_patch" not in refused
    print(c["diagnostic_patch"],end="")
    print("Policy:",inspected["policy_receipt"]["status"],"| Behavioral verification:",inspected["status"])
    print("Extra tooltip refused:",refused["reason"])
if __name__=="__main__":main()
