import os, secrets, hashlib, hmac, json, time
from urllib.parse import urlencode, quote
import httpx, jwt, psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Request, HTTPException, BackgroundTasks
from fastapi.responses import RedirectResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from scanner import scan

app=FastAPI()
FRONT=os.environ.get("FRONTEND_URL","http://localhost:5173").rstrip("/")
BACK=os.environ.get("BACKEND_URL","http://localhost:8000").rstrip("/")
app.add_middleware(CORSMiddleware,allow_origins=[FRONT],allow_credentials=True,allow_methods=["GET","POST"],allow_headers=["Content-Type"])
API="https://api.github.com"

def env(key):
    value=os.environ.get(key)
    if not value: raise RuntimeError("Missing configuration: "+key)
    return value

def db():
    return psycopg.connect(env("DATABASE_URL"),row_factory=dict_row)

@app.on_event("startup")
def init():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS sessions (id text PRIMARY KEY, token text NOT NULL, login text NOT NULL, expires bigint NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS reports (id bigserial PRIMARY KEY, repo_id bigint NOT NULL, repo text NOT NULL, sha text NOT NULL, findings jsonb NOT NULL, created_at timestamptz DEFAULT now(), UNIQUE(repo_id,sha))""")
        c.execute("""CREATE TABLE IF NOT EXISTS deliveries (id text PRIMARY KEY, created_at timestamptz DEFAULT now())""")

def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def gh(method,path,token,**kwargs):
    r=httpx.request(method,API+path,headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"},timeout=25,**kwargs)
    r.raise_for_status()
    return r.json() if r.content else {}

def cookie(response,key,value,max_age):
    secure=BACK.startswith("https://")
    response.set_cookie(key,value,max_age=max_age,httponly=True,secure=secure,samesite="none" if secure else "lax",path="/")

def session(request):
    sid=request.cookies.get("rb_session","")
    with db() as c:
        row=c.execute("SELECT * FROM sessions WHERE id=%s AND expires>%s",(digest(sid),int(time.time()))).fetchone()
    if not row: raise HTTPException(401,"Sign in required")
    return row

def check_origin(request):
    if request.headers.get("origin") != FRONT: raise HTTPException(403,"Invalid origin")

@app.get("/health")
def health(): return {"status":"ok"}

@app.get("/login")
def login():
    state=secrets.token_urlsafe(32)
    url="https://github.com/login/oauth/authorize?"+urlencode({"client_id":env("GITHUB_CLIENT_ID"),"redirect_uri":BACK+"/callback","state":state})
    r=RedirectResponse(url)
    cookie(r,"rb_state",state,600)
    return r

@app.get("/callback")
def callback(request:Request,code:str="",state:str=""):
    saved=request.cookies.get("rb_state","")
    if not code or not saved or not hmac.compare_digest(saved,state): raise HTTPException(400,"Invalid OAuth state")
    r=httpx.post("https://github.com/login/oauth/access_token",headers={"Accept":"application/json"},json={"client_id":env("GITHUB_CLIENT_ID"),"client_secret":env("GITHUB_CLIENT_SECRET"),"code":code,"redirect_uri":BACK+"/callback"},timeout=20)
    r.raise_for_status()
    token=r.json().get("access_token")
    if not token: raise HTTPException(401,"GitHub authorization failed")
    user=gh("GET","/user",token)
    sid=secrets.token_urlsafe(32)
    with db() as c:
        c.execute("DELETE FROM sessions WHERE expires < %s",(int(time.time()),))
        c.execute("INSERT INTO sessions VALUES (%s,%s,%s,%s)",(digest(sid),token,user["login"],int(time.time())+86400))
    out=RedirectResponse(FRONT)
    cookie(out,"rb_session",sid,86400)
    out.delete_cookie("rb_state",path="/")
    return out

@app.post("/logout")
def logout(request:Request):
    check_origin(request)
    with db() as c: c.execute("DELETE FROM sessions WHERE id=%s",(digest(request.cookies.get("rb_session","")),))
    r=JSONResponse({"ok":True})
    r.delete_cookie("rb_session",path="/",secure=BACK.startswith("https://"),samesite="none" if BACK.startswith("https://") else "lax")
    return r

def user_repos(token):
    # GitHub App user access token: only repositories accessible to both user and app.
    result=[]
    for page in range(1,101):
        data=gh("GET","/user/installations?per_page=100&page="+str(page),token)
        installations=data.get("installations",[])
        for inst in installations:
            for p in range(1,101):
                data2=gh("GET",f"/user/installations/{inst['id']}/repositories?per_page=100&page={p}",token)
                for repo in data2.get("repositories",[]):
                    result.append({"id":repo["id"],"full_name":repo["full_name"],"installation_id":inst["id"],"default_branch":repo["default_branch"]})
                if len(data2.get("repositories",[]))<100: break
        if len(installations)<100: break
    return result

@app.get("/me")
def me(request:Request):
    try: s=session(request)
    except HTTPException: return {"authenticated":False}
    return {"authenticated":True,"login":s["login"],"install_url":"https://github.com/apps/"+env("GITHUB_APP_SLUG")+"/installations/new"}

@app.get("/repos")
def repos(request:Request):
    return user_repos(session(request)["token"])

def installation_token(i):
    now=int(time.time())
    key=env("GITHUB_PRIVATE_KEY").replace("\\n","\n")
    appjwt=jwt.encode({"iat":now-60,"exp":now+540,"iss":env("GITHUB_APP_ID")},key,algorithm="RS256")
    return gh("POST",f"/app/installations/{int(i)}/access_tokens",appjwt)["token"]

def review(repo,sha):
    token=installation_token(repo["installation_id"])
    name=repo["full_name"]
    # GitHub tree + blobs: never execute repository code or build scripts.
    tree=gh("GET",f"/repos/{name}/git/trees/{quote(sha,safe='')}?recursive=1",token)
    if tree.get("truncated"): raise RuntimeError("Repository tree truncated; review incomplete")
    findings=[]
    count=0
    import base64
    for item in tree.get("tree",[]):
        path=item["path"]
        if item["type"]!="blob" or not path.endswith(".java") or any(x in {"target","build","node_modules",".git"} for x in path.split("/")): continue
        if item.get("size",0)>500000: raise RuntimeError("Java file exceeds size limit")
        count+=1
        if count>200: raise RuntimeError("Repository exceeds 200 Java files")
        blob=gh("GET",f"/repos/{name}/git/blobs/{item['sha']}",token)
        source=base64.b64decode(blob["content"]).decode("utf-8",errors="replace")
        findings.extend(scan(path,source))
    with db() as c:
        c.execute("INSERT INTO reports(repo_id,repo,sha,findings) VALUES (%s,%s,%s,%s::jsonb) ON CONFLICT(repo_id,sha) DO NOTHING",(repo["id"],name,sha,json.dumps(findings)))
    return findings

@app.post("/scan/{repo_id}")
def manual(repo_id:int,request:Request):
    check_origin(request)
    s=session(request)
    repo=next((r for r in user_repos(s["token"]) if r["id"]==repo_id),None)
    if not repo: raise HTTPException(403,"Repository not authorized")
    token=installation_token(repo["installation_id"])
    commit=gh("GET",f"/repos/{repo['full_name']}/commits/{quote(repo['default_branch'],safe='')}",token)
    review(repo,commit["sha"])
    return {"ok":True}

@app.get("/reports")
def reports(request:Request):
    ids=[r["id"] for r in user_repos(session(request)["token"])]
    if not ids: return []
    with db() as c:
        return c.execute("SELECT id,repo,sha,findings,created_at FROM reports WHERE repo_id=ANY(%s) ORDER BY created_at DESC LIMIT 100",(ids,)).fetchall()

def process(payload,event):
    repo=payload["repository"]
    inst=payload["installation"]["id"]
    sha=payload["pull_request"]["head"]["sha"] if event=="pull_request" else payload["after"]
    if not sha or set(sha)=={"0"}: return
    r={"id":repo["id"],"full_name":repo["full_name"],"installation_id":inst}
    findings=review(r,sha)
    if event=="pull_request":
        token=installation_token(inst)
        lines=["### ReviewBot Java review",f"Commit: `{sha[:12]}`",f"Potential findings: {len(findings)}"]
        for f in findings[:30]:
            lines.append(f"- **{f['severity']} — {f['issue']}** at `{f['file']}:{f['line']}`: {f['fix']}")
        gh("POST",f"/repos/{repo['full_name']}/issues/{payload['number']}/comments",token,json={"body":"\n".join(lines)})

@app.post("/webhook")
async def webhook(request:Request,background:BackgroundTasks):
    raw=await request.body()
    if len(raw)>2000000: raise HTTPException(413,"Payload too large")
    sig="sha256="+hmac.new(env("GITHUB_WEBHOOK_SECRET").encode(),raw,hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig,request.headers.get("x-hub-signature-256","")): raise HTTPException(403,"Invalid signature")
    event=request.headers.get("x-github-event","")
    payload=json.loads(raw)
    if event not in {"push","pull_request"}: return {"ignored":True}
    if event=="pull_request" and payload.get("action") not in {"opened","synchronize","reopened"}: return {"ignored":True}
    if event=="push" and payload.get("deleted"): return {"ignored":True}
    delivery=request.headers.get("x-github-delivery","")
    if not delivery: raise HTTPException(400,"Missing delivery ID")
    with db() as c:
        inserted=c.execute("INSERT INTO deliveries(id) VALUES (%s) ON CONFLICT DO NOTHING RETURNING id",(delivery,)).fetchone()
    if inserted: background.add_task(process,payload,event)
    return {"accepted":True}
