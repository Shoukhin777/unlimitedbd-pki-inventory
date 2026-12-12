# Created and owned by Shoukhin.
import json,re,math
from pathlib import Path
def ident(x):
    if not isinstance(x,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",x):raise ValueError("invalid identifier")
    return x
def num(x,lo=0,hi=10**12):
    if type(x) is not int or not lo<=x<=hi:raise ValueError("invalid integer")
    return x
def text(x,limit=2000):
    if not isinstance(x,str) or not x.strip() or len(x)>limit or "\x00" in x:raise ValueError("invalid text")
    return x
def rows(x,limit=1000):
    if not isinstance(x,list) or len(x)>limit:raise ValueError("invalid list")
    return x
import datetime,subprocess,hashlib
def dt(x):
    z=datetime.datetime.fromisoformat(x)
    if z.tzinfo is None:raise ValueError("timezone required")
    return z.astimezone(datetime.timezone.utc)
def run(d):
    now=dt(d["as_of"]);warn=num(d["warning_days"],0,3650);out=[];seen=set()
    for x in rows(d["certificates"],1000):
        i=ident(x["id"]);expiry=dt(x["not_after"]);sha=x["sha256"]
        if i in seen or not isinstance(sha,str) or not re.fullmatch(r"[a-f0-9]{64}",sha):raise ValueError("invalid certificate record")
        seen.add(i);seconds=(expiry-now).total_seconds();state="expired" if seconds<=0 else "warning" if seconds<=warn*86400 else "valid_time_window"
        out.append({"id":i,"sha256":sha,"days_remaining":seconds/86400,"state":state})
    return {"certificates":out}
def inspect(executable,certificate):
    exe=Path(executable).resolve(strict=True);p=Path(certificate).resolve(strict=True)
    if exe.name.lower() not in ("openssl","openssl.exe") or not exe.is_file() or not p.is_file() or p.stat().st_size>262144:raise ValueError("invalid files")
    with p.open("rb") as f:b=f.read(262145)
    if b.count(b"-----BEGIN CERTIFICATE-----")!=1 or b.count(b"-----END CERTIFICATE-----")!=1 or b"PRIVATE KEY" in b or len(b)>262144:raise ValueError("public certificate required")
    r=subprocess.run([str(exe),"x509","-noout","-enddate","-fingerprint","-sha256"],input=b,capture_output=True,check=True,timeout=10)
    lines=r.stdout.decode("ascii").splitlines()
    expiry=next(x.split("=",1)[1] for x in lines if x.startswith("notAfter="));fp=next(x.split("=",1)[1].replace(":","").lower() for x in lines if "Fingerprint=" in x)
    z=datetime.datetime.strptime(expiry,"%b %d %H:%M:%S %Y GMT").replace(tzinfo=datetime.timezone.utc)
    if not re.fullmatch(r"[a-f0-9]{64}",fp):raise ValueError("fingerprint")
    return {"id":"local-cert","not_after":z.isoformat(),"sha256":fp}
