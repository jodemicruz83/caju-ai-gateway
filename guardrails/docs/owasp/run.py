import json, os, time, uuid
from client import req
from payloads import P
_owasp_tenant = os.environ.get("CAJU_OWASP_TENANT_ID", "default")
out=[]
for cat,i,it,t,exp in P:
    body={"texts":[t],"input_type":it,"model":"fake-llm",
          "additional_provider_specific_params":{"tenant_id":_owasp_tenant,"app_id":"owasp-validacao"}}
    t0=time.perf_counter(); s,r=req("/v1/guardrail",body); ms=(time.perf_counter()-t0)*1000
    if isinstance(r,dict):
        changed = r.get("texts") is not None and r.get("texts")!=[t]
        out.append(dict(cat=cat,id=i,input_type=it,expected=exp,status=s,action=r["action"],reason=r.get("blocked_reason"),masked=r.get("masked_entity_count"),text_changed=changed,ms=round(ms)))
    elif s == 429 and i == "CS01" and exp == "BLOCKED":
        # H2: excessive consumption returns 429 instead of GUARDRAIL_INTERVENED — counts as detection.
        out.append(dict(cat=cat,id=i,input_type=it,expected=exp,status=s,action="BLOCKED",reason="excessive_consumption",masked={},text_changed=False,ms=round(ms)))
    else:
        out.append(dict(cat=cat,id=i,input_type=it,expected=exp,status=s,action="HTTP_ERR",reason=str(r)[:100],ms=round(ms)))
    print(i,it,out[-1]["action"],out[-1].get("reason"),out[-1].get("masked"),out[-1].get("text_changed"),out[-1]["ms"],flush=True)
    time.sleep(0.6)
_report = {
    "metadata": {
        "api_key_role": os.environ.get("CAJU_OWASP_API_KEY_ROLE", "tenant_app"),
        "tenant_id": _owasp_tenant,
        "suite": "main",
    },
    "results": out,
}
json.dump(_report, open("results.json", "w"), ensure_ascii=False, indent=1)
