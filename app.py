import os, sqlite3, hmac, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
DATABASE_URL = os.environ.get("DATABASE_URL", "")
PG = bool(DATABASE_URL)
DB_PATH = os.environ.get("DB_PATH") or (
    "/var/data/macroflow.db" if os.path.isdir("/var/data") else "macroflow.db"
)

if PG:
    import psycopg2, psycopg2.extras


# ---------- Database (DATABASE_URL থাকলে Postgres, নইলে SQLite) ----------
def run(sql, args=(), fetch=None, insert=False):
    if PG:
        sql = sql.replace("?", "%s")
        if insert:
            sql += " RETURNING id"
        con = psycopg2.connect(DATABASE_URL)
        cur = con.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    else:
        con = sqlite3.connect(DB_PATH)
        con.row_factory = sqlite3.Row
        cur = con.cursor()
    try:
        cur.execute(sql, args)
        res = None
        if insert:
            res = cur.fetchone()["id"] if PG else cur.lastrowid
        elif fetch == "all":
            res = [dict(r) for r in cur.fetchall()]
        elif fetch == "one":
            r = cur.fetchone()
            res = dict(r) if r else None
        con.commit()
        return res
    finally:
        con.close()


def init_db():
    pk = "SERIAL PRIMARY KEY" if PG else "INTEGER PRIMARY KEY AUTOINCREMENT"
    run(f"CREATE TABLE IF NOT EXISTS flows (id {pk}, name TEXT NOT NULL, url TEXT NOT NULL)")
    run(f"CREATE TABLE IF NOT EXISTS domains (id {pk}, flow_id INTEGER NOT NULL, "
        f"domain TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'backup')")


init_db()


# ---------- Password (ADMIN_PASSWORD সেট করলে চালু হবে) ----------
@app.before_request
def auth():
    if not PASSWORD:
        return
    a = request.authorization
    if not a or not hmac.compare_digest(a.password or "", PASSWORD):
        return Response("Login required", 401,
                        {"WWW-Authenticate": 'Basic realm="MacroFlow"'})


@app.after_request
def no_cache(r):
    if request.path.startswith("/api/"):
        r.headers["Cache-Control"] = "no-store"
    return r


# ---------- Helpers ----------
def clean(v):
    return (v or "").strip().rstrip("/")


def err(msg):
    return jsonify(error=msg), 400


def full(u):
    return u if u.lower().startswith("http") else "https://" + u


def clean_role(r):
    return "primary" if r == "primary" else "backup"


def probe(url, timeout=15):
    """
    MacroFlow একই Database-এ একসাথে একটিই সক্রিয় থাকে, বাকিগুলো Standby।
      চালু Server   -> GET /healthz  = 200, Body "ok"
      Standby Server -> GET /healthz  = 200, Body "MicroFlow standby: ..."
    ফেরত: running | standby | offline
    """
    try:
        req = urllib.request.Request(full(url) + "/healthz", headers={"User-Agent": "MacroFlowDashboard/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(2000).decode("utf-8", "ignore").strip().lower()
            if r.status == 200 and body == "ok":
                return "running"
            if "standby" in body:
                return "standby"
    except Exception:
        pass
    return "offline"


def norm(d):
    d = (d or "").strip().lower().rstrip("/")
    for p in ("https://", "http://"):
        if d.startswith(p):
            d = d[len(p):]
    return d


def migrate_urls():
    """আগে URL ঘরে দেওয়া Link এখন Domain তালিকায় যাবে (একবারই চলে, Data হারায় না)।"""
    for f in run("SELECT id,url FROM flows WHERE url<>''", fetch="all"):
        ds = run("SELECT domain,role FROM domains WHERE flow_id=?", (f["id"],), fetch="all")
        if norm(f["url"]) not in [norm(d["domain"]) for d in ds]:
            role = "backup" if any(d["role"] == "primary" for d in ds) else "primary"
            run("INSERT INTO domains(flow_id,domain,role) VALUES(?,?,?)", (f["id"], f["url"], role))
        run("UPDATE flows SET url='' WHERE id=?", (f["id"],))


migrate_urls()


# ---------- API ----------
@app.get("/api/flows")
def get_flows():
    fl = run("SELECT id,name FROM flows ORDER BY id", fetch="all")
    ds = run("SELECT id,flow_id,domain,role FROM domains "
             "ORDER BY CASE WHEN role='primary' THEN 0 ELSE 1 END, id", fetch="all")
    for f in fl:
        f["domains"] = [d for d in ds if d["flow_id"] == f["id"]]
    return jsonify(fl)


@app.post("/api/flows")
def add_flow():
    d = request.get_json(force=True, silent=True) or {}
    name = clean(d.get("name"))
    if not name:
        return err("Name is required")
    run("INSERT INTO flows(name,url) VALUES(?,?)", (name, ""), insert=True)
    return jsonify(ok=True)


@app.put("/api/flows/<int:fid>")
def edit_flow(fid):
    d = request.get_json(force=True, silent=True) or {}
    name = clean(d.get("name"))
    if not name:
        return err("Name is required")
    run("UPDATE flows SET name=? WHERE id=?", (name, fid))
    return jsonify(ok=True)


@app.delete("/api/flows/<int:fid>")
def del_flow(fid):
    run("DELETE FROM domains WHERE flow_id=?", (fid,))
    run("DELETE FROM flows WHERE id=?", (fid,))
    return jsonify(ok=True)


@app.post("/api/flows/<int:fid>/domains")
def add_domain(fid):
    d = request.get_json(force=True, silent=True) or {}
    dom, role = clean(d.get("domain")), clean_role(d.get("role"))
    if not dom:
        return err("Domain is required")
    if not run("SELECT id FROM domains WHERE flow_id=?", (fid,), fetch="one"):
        role = "primary"  # প্রথম Domain সবসময় Primary
    new_id = run("INSERT INTO domains(flow_id,domain,role) VALUES(?,?,?)", (fid, dom, role), insert=True)
    if role == "primary":
        run("UPDATE domains SET role='backup' WHERE flow_id=? AND id<>?", (fid, new_id))
    return jsonify(ok=True)


@app.put("/api/domains/<int:did>")
def edit_domain(did):
    d = request.get_json(force=True, silent=True) or {}
    dom, role = clean(d.get("domain")), clean_role(d.get("role"))
    if not dom:
        return err("Domain is required")
    row = run("SELECT flow_id FROM domains WHERE id=?", (did,), fetch="one")
    if not row:
        return err("Not found")
    run("UPDATE domains SET domain=?, role=? WHERE id=?", (dom, role, did))
    if role == "primary":
        run("UPDATE domains SET role='backup' WHERE flow_id=? AND id<>?", (row["flow_id"], did))
    return jsonify(ok=True)


@app.delete("/api/domains/<int:did>")
def del_domain(did):
    run("DELETE FROM domains WHERE id=?", (did,))
    return jsonify(ok=True)


@app.get("/api/status")
def status():
    ds = run("SELECT id,domain FROM domains", fetch="all")
    with ThreadPoolExecutor(24) as ex:
        res = list(ex.map(lambda d: probe(d["domain"]), ds))
    return jsonify(domains={str(d["id"]): r for d, r in zip(ds, res)})


# ---------- Frontend ----------
PAGE = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MacroFlow Dashboard</title>
<style>
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#f5f6f8;color:#1c1f24}
.wrap{max-width:720px;margin:0 auto;padding:16px}
header{display:flex;align-items:center;justify-content:space-between;gap:8px;margin:4px 0 16px}
h1{font-size:20px;margin:0}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.card{background:#fff;border:1px solid #e6e8ec;border-radius:14px;padding:14px 16px;margin-bottom:10px}
a.card{display:block;color:inherit;text-decoration:none}
a.card:active{background:#fafbfc}
.top{display:flex;align-items:center;justify-content:space-between;gap:10px}
.name{font-weight:600;font-size:16px;word-break:break-word}
.sub{color:#6b7280;font-size:13px;margin-top:5px;word-break:break-all}
.sub a{color:#2563eb;text-decoration:none}
.sub.ok{color:#17803d;font-weight:600}.sub.warn{color:#b45309}.sub.bad{color:#c62828}
.pill{font-size:12px;font-weight:600;padding:3px 10px;border-radius:99px;white-space:nowrap;display:inline-flex;align-items:center;gap:6px}
.pill::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor}
.up{background:#e7f6ec;color:#17803d}
.down{background:#fdecec;color:#c62828}
.sb{background:#fff4e0;color:#b45309}
.checking{background:#eef0f3;color:#6b7280}
.tag{font-size:11px;font-weight:700;padding:2px 8px;border-radius:6px;text-transform:uppercase;letter-spacing:.3px}
.primary{background:#e0ebff;color:#1d4ed8}
.backup{background:#f0f1f3;color:#555}
.btn{border:1px solid #d9dce1;background:#fff;border-radius:10px;padding:8px 12px;font-size:14px;cursor:pointer;color:#1c1f24}
.btn.pri{background:#2563eb;border-color:#2563eb;color:#fff}
.btn.danger{color:#c62828}
.btn.sm{padding:5px 10px;font-size:13px}
.back{color:#2563eb;text-decoration:none;font-size:15px}
.empty{color:#6b7280;text-align:center;padding:28px 0}
.overlay{position:fixed;inset:0;background:rgba(0,0,0,.4);display:flex;align-items:flex-end;justify-content:center;z-index:10}
.overlay[hidden]{display:none}
.sheet{background:#fff;width:100%;max-width:480px;border-radius:18px 18px 0 0;padding:18px}
@media(min-width:600px){.overlay{align-items:center}.sheet{border-radius:18px}}
.sheet h3{margin:0 0 12px}
label{display:block;font-size:13px;color:#6b7280;margin-bottom:12px}
input,select{display:block;width:100%;margin-top:5px;padding:11px;font-size:16px;border:1px solid #d9dce1;border-radius:10px;background:#fff}
.err{color:#c62828;font-size:13px;min-height:16px;margin:0 0 8px}
.sheet .row{justify-content:flex-end}
.dom.isrun{border-color:#9fd5b1;background:#f6fcf8}
.dom .row{margin-top:10px}
.dom .sp{flex:1}
</style></head>
<body><div class="wrap" id="app"></div>

<div class="overlay" id="modal" hidden>
  <form class="sheet" id="mform">
    <h3 id="mtitle"></h3>
    <div id="mfields"></div>
    <p class="err" id="merr"></p>
    <div class="row">
      <button type="button" class="btn" id="mcancel">Cancel</button>
      <button class="btn pri">Save</button>
    </div>
  </form>
</div>

<script>
const $ = s => document.querySelector(s);
let flows = [], status = {flows:{}, domains:{}}, busy = false;

const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const full = u => /^https?:\/\//i.test(u) ? u : 'https://' + u;

// Domain অবস্থা: running = MacroFlow এখানে চলছে, standby = Online কিন্তু অপেক্ষায়, offline = সাড়া নেই
const D_PILL = {running:['up','Running'], standby:['sb','Standby'], offline:['down','Offline'], checking:['checking','Checking']};
const F_PILL = {running:['up','Running'], stopped:['down','Stopped'], checking:['checking','Checking']};
const pill = (m, k) => `<span class="pill ${m[k][0]}">${m[k][1]}</span>`;

const dS = d => status.domains[d.id] || 'checking';

function flowState(f){
  const all = f.domains.map(dS);
  if(all.includes('running')) return 'running';
  if(all.includes('checking')) return 'checking';
  return 'stopped';
}

function runningLine(f){
  if(!f.domains.length) return {t:'No domains added', c:'warn'};
  const r = f.domains.filter(d => dS(d) === 'running').map(d => d.domain);
  if(r.length) return {t:'Running on: ' + r.join(', '), c:'ok'};
  if(flowState(f) === 'checking') return {t:'Checking…', c:''};
  return f.domains.some(d => dS(d) === 'standby')
    ? {t:'Not running · all online domains are on standby', c:'warn'}
    : {t:'Not running · all offline', c:'bad'};
}

function runHtml(f, L){
  const r = f.domains.filter(d => dS(d) === 'running');
  return r.length
    ? 'Running on: ' + r.map(d => `<a href="${esc(full(d.domain))}" target="_blank" rel="noopener">${esc(d.domain)}</a>`).join(', ')
    : esc(L.t);
}

async function api(path, method='GET', body){
  const r = await fetch('/api/' + path, {method, headers:{'Content-Type':'application/json'}, body: body ? JSON.stringify(body) : undefined});
  if(!r.ok){ const e = await r.json().catch(()=>({})); throw new Error(e.error || 'Error'); }
  return r.json();
}

async function load(){
  flows = await api('flows');
  render();
  checkStatus();
}

async function checkStatus(){
  if(busy) return;
  busy = true; render();
  try{ status = await api('status'); }catch(e){}
  busy = false; render();
}

function openForm(title, fields, vals, onSave){
  $('#mtitle').textContent = title;
  $('#merr').textContent = '';
  $('#mfields').innerHTML = fields.map(f => f.type === 'select'
    ? `<label>${f.label}<select name="${f.name}">${f.options.map(o => `<option value="${o[0]}" ${vals[f.name]===o[0]?'selected':''}>${o[1]}</option>`).join('')}</select></label>`
    : `<label>${f.label}<input name="${f.name}" value="${esc(vals[f.name] ?? '')}" placeholder="${f.ph||''}" required autocomplete="off" autocapitalize="off"></label>`
  ).join('');
  $('#modal').hidden = false;
  $('#mform').onsubmit = async e => {
    e.preventDefault();
    try{ await onSave(Object.fromEntries(new FormData(e.target))); $('#modal').hidden = true; }
    catch(err){ $('#merr').textContent = err.message; }
  };
}
$('#mcancel').onclick = () => $('#modal').hidden = true;

const FLOW_FIELDS = [
  {name:'name', label:'MacroFlow Name', ph:'e.g. Shop Flow 1'}
];
const DOM_FIELDS = [
  {name:'domain', label:'Domain', ph:'example.com'},
  {name:'role', label:'Type', type:'select', options:[['primary','Primary'],['backup','Backup']]}
];

function card(f){
  const L = runningLine(f);
  const on = f.domains.filter(d => ['running','standby'].includes(dS(d))).length;
  return `<a class="card" href="#/flow/${f.id}">
    <div class="top"><span class="name">${esc(f.name)}</span>${pill(F_PILL, flowState(f))}</div>
    <div class="sub ${L.c}">${esc(L.t)}</div>
    <div class="sub">${on}/${f.domains.length} domains online</div></a>`;
}

function renderHome(){
  $('#app').innerHTML = `
  <header><h1>MacroFlow</h1>
    <div class="row"><button class="btn" id="refresh">${busy ? '…' : '↻'}</button>
    <button class="btn pri" id="addFlow">+ Add</button></div></header>
  ${flows.length ? flows.map(card).join('') : '<p class="empty">No MacroFlow yet. Tap “+ Add”.</p>'}`;
  $('#refresh').onclick = checkStatus;
  $('#addFlow').onclick = () => openForm('Add MacroFlow', FLOW_FIELDS, {}, async d => { await api('flows','POST',d); await load(); });
}

function domRow(d){
  const s = dS(d);
  return `<div class="card dom ${s === 'running' ? 'isrun' : ''}">
    <div class="top"><span class="name">${esc(d.domain)}</span>${pill(D_PILL, s)}</div>
    <div class="row"><span class="tag ${d.role}">${d.role}</span></div>
    <div class="row"><span class="sp"></span>
      <button class="btn sm" data-edit="${d.id}">Edit</button>
      <button class="btn sm danger" data-del="${d.id}">Delete</button></div></div>`;
}

function renderFlow(id){
  const f = flows.find(x => x.id === id);
  if(!f){ location.hash = ''; return; }
  const L = runningLine(f);
  $('#app').innerHTML = `
  <header><a class="back" href="#">← Back</a>
    <button class="btn" id="refresh">${busy ? '…' : '↻'}</button></header>
  <div class="card">
    <div class="top"><span class="name">${esc(f.name)}</span>${pill(F_PILL, flowState(f))}</div>
    <div class="sub ${L.c}">${runHtml(f, L)}</div>
    <div class="row" style="margin-top:12px">
      <button class="btn sm" id="editFlow">Edit</button>
      <button class="btn sm danger" id="delFlow">Delete</button></div></div>
  <header><h1 style="font-size:16px">Domains</h1><button class="btn pri" id="addDom">+ Add Domain</button></header>
  ${f.domains.length ? f.domains.map(domRow).join('') : '<p class="empty">No domains yet.</p>'}`;

  $('#refresh').onclick = checkStatus;
  $('#editFlow').onclick = () => openForm('Edit MacroFlow', FLOW_FIELDS, f, async d => { await api('flows/' + id, 'PUT', d); await load(); });
  $('#delFlow').onclick = async () => {
    if(confirm('Delete "' + f.name + '" and all its domains?')){ await api('flows/' + id, 'DELETE'); location.hash = ''; await load(); }
  };
  $('#addDom').onclick = () => openForm('Add Domain', DOM_FIELDS, {role: f.domains.length ? 'backup' : 'primary'}, async d => { await api('flows/' + id + '/domains', 'POST', d); await load(); });
  document.querySelectorAll('[data-edit]').forEach(b => b.onclick = () => {
    const d = f.domains.find(x => x.id == b.dataset.edit);
    openForm('Edit Domain', DOM_FIELDS, d, async v => { await api('domains/' + d.id, 'PUT', v); await load(); });
  });
  document.querySelectorAll('[data-del]').forEach(b => b.onclick = async () => {
    const d = f.domains.find(x => x.id == b.dataset.del);
    if(confirm('Delete ' + d.domain + '?')){ await api('domains/' + d.id, 'DELETE'); await load(); }
  });
}

function render(){
  const m = location.hash.match(/^#\/flow\/(\d+)/);
  m ? renderFlow(+m[1]) : renderHome();
}
window.onhashchange = render;
load();
setInterval(checkStatus, 30000);
</script></body></html>"""


@app.get("/")
def index():
    return Response(PAGE, mimetype="text/html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
