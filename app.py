import os, re, json, time, base64, sqlite3, hmac, hashlib, threading, urllib.request, urllib.error
from datetime import datetime, timezone
from urllib.parse import urlparse, quote
from concurrent.futures import ThreadPoolExecutor
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
DATABASE_URL = os.environ.get("DATABASE_URL", "")
DB_PATH = os.environ.get("DB_PATH") or (
    "/var/data/macroflow.db" if os.path.isdir("/var/data") else "macroflow.db"
)

# ---------- Backup সেটিং (সব Environment Variable দিয়ে বদলানো যায়) ----------
#   DATABASE_URL            -> মূল (Primary) Database
#   BACKUP_DATABASE_URLS    -> আরও Database, কমা/স্পেস/নতুন লাইন দিয়ে আলাদা
#   DATABASE_URL_2 .. _9    -> আরও Database (একটা করে Variable-এ একটা)
#   BACKUP_DIR              -> Backup Folder (এখানে macroflow-backup.db + snapshots/ থাকবে)
#   BACKUP_KEEP             -> কয়টা Snapshot রাখবে (ডিফল্ট 50)
#   BACKUP_EVERY_SECONDS    -> দুই Snapshot-এর মধ্যে সর্বনিম্ন সময় (ডিফল্ট 300)
#   DB_CHECK_SECONDS        -> কত সেকেন্ড পরপর সব Database চেক ও Sync (ডিফল্ট 30)
#   --- GitHub Repo Folder-এ Backup (সব না দিলে বন্ধ থাকে) ---
#   GITHUB_TOKEN            -> Fine-grained Token (শুধু এই Repo, Contents: Read and write)
#   GITHUB_REPO             -> owner/repo  (যেমন rafi/macroflow-Domain-manager-)
#   GITHUB_BRANCH           -> ডিফল্ট 'backup'  (main দিলে প্রতি Backup-এ Render Redeploy হতে পারে!)
#   GITHUB_BACKUP_PATH      -> ডিফল্ট backup/macroflow-backup.json
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BACKUP_DIR = os.environ.get("BACKUP_DIR") or (
    "/var/data/backup" if os.path.isdir("/var/data") else os.path.join(BASE_DIR, "backup")
)
SNAP_DIR = os.path.join(BACKUP_DIR, "snapshots")
SNAP_RE = re.compile(r"^macroflow-[0-9A-Za-z._-]+\.json$")


def _int_env(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


KEEP_SNAPSHOTS = _int_env("BACKUP_KEEP", 50)
SNAPSHOT_EVERY = _int_env("BACKUP_EVERY_SECONDS", 300)
CHECK_EVERY = _int_env("DB_CHECK_SECONDS", 30)
CONNECT_TIMEOUT = 5
GH_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
GH_REPO = os.environ.get("GITHUB_REPO", "").strip().strip("/")
GH_BRANCH = os.environ.get("GITHUB_BRANCH", "").strip() or "backup"
GH_PATH = (os.environ.get("GITHUB_BACKUP_PATH", "").strip().strip("/")) or "backup/macroflow-backup.json"
GH_ON = bool(GH_TOKEN and GH_REPO)
SEED_FILE = os.path.join(BASE_DIR, *GH_PATH.split("/"))  # Repo Folder-এর ফাইল (Deploy-এর সাথে আসে)

try:
    import psycopg2, psycopg2.extras, psycopg2.errors
except ImportError:  # Postgres ব্যবহার না করলে লাগবে না
    psycopg2 = None

_down = [sqlite3.OperationalError, OSError, RuntimeError]
if psycopg2:
    _down += [psycopg2.OperationalError, psycopg2.InterfaceError, psycopg2.errors.UndefinedTable]
DOWN = tuple(_down)


def is_down(e):
    return isinstance(e, DOWN)


def scrub(e):
    """Error লেখা থেকে Password সরিয়ে দেয়।"""
    s = re.sub(r"://[^/\s@]*@", "://***@", str(e))
    if GH_TOKEN:
        s = s.replace(GH_TOKEN, "***")
    return s[:200]


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------- Database তালিকা ----------
class Target:
    def __init__(self, label, kind, dsn):
        self.label, self.kind, self.dsn = label, kind, dsn
        self.ok = None          # True = চালু, False = বন্ধ, None = এখনো দেখা হয়নি
        self.version = None
        self.error = ""
        self.synced = None
        self.last_sync = None

    def where(self):
        if self.kind == "github":
            return "GitHub repo · %s · %s/%s" % (GH_REPO, GH_BRANCH, GH_PATH)
        if self.kind == "pg":
            u = urlparse(self.dsn)
            return "Postgres · %s%s" % (u.hostname or "?", u.path or "")
        return "SQLite file · " + self.dsn


def _split(s):
    return [x for x in re.split(r"[,\s]+", s or "") if x]


def build_targets():
    ts = []

    def add(label, spec):
        spec = (spec or "").strip()
        if not spec:
            return
        if spec.lower().startswith(("postgres://", "postgresql://")):
            kind, dsn = "pg", spec
        else:
            kind = "sqlite"
            dsn = spec[len("sqlite:///"):] if spec.lower().startswith("sqlite:///") else spec
        if any(t.dsn == dsn for t in ts):
            return
        ts.append(Target(label, kind, dsn))

    add("Primary", DATABASE_URL or DB_PATH)
    n = 1
    for u in _split(os.environ.get("BACKUP_DATABASE_URLS", "")):
        add("Backup %d" % n, u)
        n += 1
    for i in range(2, 10):
        add("Backup %d" % n, os.environ.get("DATABASE_URL_%d" % i, ""))
        n += 1
    add("Folder", os.path.join(BACKUP_DIR, "macroflow-backup.db"))
    if GH_ON:
        ts.append(Target("GitHub", "github", GH_REPO + "/" + GH_PATH))
    return ts


TARGETS = build_targets()
LOCK = threading.RLock()
KICK = threading.Event()
S = {"active": None, "snap_sig": None, "snap_time": 0, "checked": None}


def connect(t):
    if t.kind == "pg":
        if psycopg2 is None:
            raise RuntimeError("psycopg2 is not installed")
        con = psycopg2.connect(t.dsn, connect_timeout=CONNECT_TIMEOUT)
        return con, con.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    d = os.path.dirname(t.dsn)
    if d:
        os.makedirs(d, exist_ok=True)
    con = sqlite3.connect(t.dsn, timeout=CONNECT_TIMEOUT)
    con.row_factory = sqlite3.Row
    return con, con.cursor()


def ensure_schema(t):
    if t.kind == "github":
        gh_ensure_branch()
        return
    pk = "SERIAL PRIMARY KEY" if t.kind == "pg" else "INTEGER PRIMARY KEY AUTOINCREMENT"
    con, cur = connect(t)
    try:
        cur.execute(f"CREATE TABLE IF NOT EXISTS flows (id {pk}, name TEXT NOT NULL, url TEXT NOT NULL)")
        cur.execute(f"CREATE TABLE IF NOT EXISTS domains (id {pk}, flow_id INTEGER NOT NULL, "
                    f"domain TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'backup')")
        # version: প্রতি লেখায় ১ বাড়ে; সবচেয়ে নতুন Database কোনটা তা এ দিয়েই বোঝা যায়
        cur.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BIGINT NOT NULL)")
        cur.execute("INSERT INTO meta(key,value) VALUES('version',0) ON CONFLICT(key) DO NOTHING")
        con.commit()
    finally:
        con.close()


def read_state(t):
    if t.kind == "github":
        st = gh_get()[0]
        return st or {"version": 0, "flows": [], "domains": []}
    con, cur = connect(t)
    try:
        cur.execute("SELECT id,name,url FROM flows ORDER BY id")
        flows = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT id,flow_id,domain,role FROM domains ORDER BY id")
        domains = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT value FROM meta WHERE key='version'")
        r = cur.fetchone()
        return {"version": int(r["value"]) if r else 0, "flows": flows, "domains": domains}
    finally:
        con.close()


def write_state(t, st):
    if t.kind == "github":
        gh_write(st)
        return
    """একটা Database-এর পুরো Data বদলে st বসায় (এক Transaction-এ)। Table ছোট, তাই সহজ ও নিরাপদ।"""
    q = (lambda s: s.replace("?", "%s")) if t.kind == "pg" else (lambda s: s)
    con, cur = connect(t)
    try:
        cur.execute("DELETE FROM domains")
        cur.execute("DELETE FROM flows")
        for f in st["flows"]:
            cur.execute(q("INSERT INTO flows(id,name,url) VALUES(?,?,?)"), (f["id"], f["name"], f.get("url", "")))
        for d in st["domains"]:
            cur.execute(q("INSERT INTO domains(id,flow_id,domain,role) VALUES(?,?,?,?)"),
                        (d["id"], d["flow_id"], d["domain"], d["role"]))
        cur.execute(q("UPDATE meta SET value=? WHERE key='version'"), (st["version"],))
        if t.kind == "pg":
            for tb in ("flows", "domains"):
                cur.execute("SELECT setval(pg_get_serial_sequence('%s','id'), "
                            "(SELECT COALESCE(MAX(id),0)+1 FROM %s), false)" % (tb, tb))
        con.commit()
    except Exception:
        try:
            con.rollback()
        except Exception:
            pass
        raise
    finally:
        con.close()


def content_sig(st):
    return hashlib.sha1(json.dumps([st["flows"], st["domains"]], sort_keys=True, default=str).encode()).hexdigest()


def full_sig(st):
    return (st["version"], content_sig(st))


# ---------- কোন Database চালু/সবচেয়ে নতুন তা বের করা ----------
def _probe(t):
    try:
        ensure_schema(t)
        return t, read_state(t), None
    except Exception as e:
        return t, None, e


def probe_all(targets):
    """সবগুলো একসাথে চেক করে; ফেরত: [(target, state)] শুধু চালুগুলো।"""
    if not targets:
        return []
    with ThreadPoolExecutor(len(targets)) as ex:
        out = list(ex.map(_probe, targets))
    healthy = []
    for t, st, e in out:
        if e is None:
            t.ok, t.version, t.error = True, st["version"], ""
            healthy.append((t, st))
        else:
            t.ok, t.error, t.synced = False, scrub(e), False
    return healthy


def best_of(healthy):
    # সবচেয়ে বেশি version জেতে; সমান হলে তালিকায় যেটা আগে (Primary আগে)
    return max(healthy, key=lambda x: (x[1]["version"], -TARGETS.index(x[0])))


def mark_down(t, e):
    t.ok, t.error, t.synced = False, scrub(e), False
    if S["active"] is t:
        S["active"] = None


def get_active(exclude=()):
    t = S["active"]
    if t is not None and t not in exclude:
        return t
    healthy = probe_all([x for x in TARGETS if x not in exclude and x.kind != "github"])  # Failover
    if not healthy:
        return None
    t = best_of(healthy)[0]
    S["active"] = t
    KICK.set()
    return t


def _exec(t, sql, args, fetch, insert, bump):
    pg = t.kind == "pg"
    q = sql.replace("?", "%s") if pg else sql
    if insert and pg:
        q += " RETURNING id"
    con, cur = connect(t)
    try:
        cur.execute(q, args)
        res = None
        if insert:
            res = cur.fetchone()["id"] if pg else cur.lastrowid
        elif fetch == "all":
            res = [dict(r) for r in cur.fetchall()]
        elif fetch == "one":
            r = cur.fetchone()
            res = dict(r) if r else None
        if bump:
            cur.execute("UPDATE meta SET value=value+1 WHERE key='version'")
        con.commit()
        return res
    except Exception:
        try:
            con.rollback()
        except Exception:
            pass
        raise
    finally:
        con.close()


def run(sql, args=(), fetch=None, insert=False):
    """চালু Database-এ চালায়। বন্ধ থাকলে নিজে থেকে পরেরটায় চলে যায়।"""
    write = not sql.lstrip().upper().startswith("SELECT")
    tried = set()
    while True:
        t = get_active(exclude=tried)
        if t is None:
            raise RuntimeError("No database is reachable")
        try:
            if write:
                with LOCK:
                    res = _exec(t, sql, args, fetch, insert, True)
                KICK.set()  # লেখার পর Background-এ বাকি Database-এ Copy হবে
            else:
                res = _exec(t, sql, args, fetch, insert, False)
            return res
        except Exception as e:
            if not is_down(e):
                raise
            mark_down(t, e)
            tried.add(t)


# ---------- Snapshot (Backup Folder-এ JSON ফাইল) ----------
def _snap_state(path):
    with open(path, encoding="utf-8") as fh:
        return normalize_state(json.load(fh))


def normalize_state(d):
    """Backup ফাইল যাচাই করে। ভুল হলে None।"""
    try:
        flows = [{"id": int(f["id"]), "name": str(f["name"]), "url": str(f.get("url") or "")}
                 for f in d["flows"]]
        domains = [{"id": int(x["id"]), "flow_id": int(x["flow_id"]), "domain": str(x["domain"]),
                    "role": "primary" if x.get("role") == "primary" else "backup"}
                   for x in d["domains"]]
        return {"version": int(d.get("version", 0)), "flows": flows, "domains": domains}
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def list_snapshots(limit=None):
    try:
        names = sorted((n for n in os.listdir(SNAP_DIR) if SNAP_RE.match(n)), reverse=True)
    except OSError:
        return []
    out = []
    for n in names[: limit or KEEP_SNAPSHOTS]:
        p = os.path.join(SNAP_DIR, n)
        try:
            out.append({"name": n, "size": os.path.getsize(p),
                        "time": datetime.fromtimestamp(os.path.getmtime(p), timezone.utc)
                        .strftime("%Y-%m-%d %H:%M UTC")})
        except OSError:
            pass
    return out


def take_snapshot(st, force=False):
    try:
        sig = content_sig(st)
        if S["snap_sig"] is None:  # প্রথমবার: সর্বশেষ Snapshot-এর সাথে মেলে কিনা দেখি
            snaps = list_snapshots(1)
            if snaps:
                try:
                    S["snap_sig"] = content_sig(_snap_state(os.path.join(SNAP_DIR, snaps[0]["name"])))
                except Exception:
                    S["snap_sig"] = ""
        if not force:
            if sig == S["snap_sig"]:
                return None
            if S["snap_time"] and time.time() - S["snap_time"] < SNAPSHOT_EVERY:
                return None
        os.makedirs(SNAP_DIR, exist_ok=True)
        name = "macroflow-%s-v%d.json" % (datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"), st["version"])
        path = os.path.join(SNAP_DIR, name)
        body = {"app": "macroflow-domain-manager", "saved_at": now(), "version": st["version"],
                "flows": st["flows"], "domains": st["domains"]}
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            json.dump(body, fh, ensure_ascii=False, indent=2)
        os.replace(path + ".tmp", path)
        S["snap_sig"], S["snap_time"] = sig, time.time()
        for old in list_snapshots(10 ** 6)[KEEP_SNAPSHOTS:]:  # পুরনোগুলো মুছে ফেলা
            try:
                os.remove(os.path.join(SNAP_DIR, old["name"]))
            except OSError:
                pass
        return name
    except OSError:
        return None


# ---------- Sync: সব Database একই রাখা ----------
def maintain():
    """সব Database (GitHub সহ) চেক করে; সবচেয়ে নতুনটাকে উৎস ধরে বাকিগুলোয় Copy করে।
    অ্যাপ চলে চালু SQL Database-এ; GitHub-এ নতুন হলে আগে সেখান থেকে ওগুলো ভরে নেয়।"""
    healthy = probe_all(TARGETS)
    sql = [x for x in healthy if x[0].kind != "github"]
    if not sql:
        S["active"], S["checked"] = None, now()
        return
    best_t = best_of(healthy)[0]
    with LOCK:
        try:
            src = read_state(best_t)  # লেখার সাথে মিলাতে ঠিক এই মুহূর্তের Data
        except Exception as e:
            mark_down(best_t, e)
            return
        S["active"] = best_t if best_t.kind != "github" else best_of(sql)[0]
        best_t.version, best_t.synced, best_t.last_sync = src["version"], True, now()
        want = full_sig(src)
        for t, st in healthy:
            if t is best_t:
                continue
            if full_sig(st) == want:
                t.synced, t.last_sync = True, now()
                continue
            if t.kind == "github" and GH["time"] and time.time() - GH["time"] < SNAPSHOT_EVERY:
                t.synced = False  # প্রতিটা বদলে Commit না করে নির্দিষ্ট বিরতিতে Push
                continue
            try:
                write_state(t, src)
                t.version, t.synced, t.last_sync = src["version"], True, now()
            except Exception as e:
                t.synced, t.error = False, scrub(e)
                if t.kind == "github":
                    GH["error"] = t.error
                if is_down(e):
                    t.ok = False
        S["checked"] = now()
    take_snapshot(src)


# ---------- GitHub Repo Folder-এ Backup ----------
GH = {"sig": None, "last_push": None, "error": "", "time": 0}


def gh_call(method, path, body=None):
    req = urllib.request.Request(
        "https://api.github.com/repos/%s%s" % (GH_REPO, path), method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + GH_TOKEN, "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "MacroFlowDomainManager",
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode("utf-8") or "{}")


def gh_get():
    """GitHub-এর Backup ফাইল পড়ে: (state বা None, sha বা None)।"""
    try:
        r = gh_call("GET", "/contents/%s?ref=%s" % (quote(GH_PATH), quote(GH_BRANCH)))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None, None
        raise
    return normalize_state(json.loads(base64.b64decode(r["content"]).decode("utf-8"))), r["sha"]


def gh_ensure_branch():
    try:
        gh_call("GET", "/git/ref/heads/" + quote(GH_BRANCH))
        return
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    default = gh_call("GET", "")["default_branch"]
    sha = gh_call("GET", "/git/ref/heads/" + quote(default))["object"]["sha"]
    gh_call("POST", "/git/refs", {"ref": "refs/heads/" + GH_BRANCH, "sha": sha})


def gh_write(st):
    """পুরো Data GitHub Repo-র ফাইলে লেখে (JSON)।"""
    gh_ensure_branch()
    for attempt in range(2):
        sha = gh_get()[1]
        body = json.dumps({"app": "macroflow-domain-manager", "saved_at": now(), "version": st["version"],
                           "flows": st["flows"], "domains": st["domains"]}, ensure_ascii=False, indent=2)
        payload = {"message": "backup v%d" % st["version"], "branch": GH_BRANCH,
                   "content": base64.b64encode(body.encode("utf-8")).decode("ascii")}
        if sha:
            payload["sha"] = sha
        try:
            gh_call("PUT", "/contents/" + quote(GH_PATH), payload)
            break
        except urllib.error.HTTPError as e:
            if e.code in (409, 422) and attempt == 0:
                continue
            raise
    GH["time"], GH["last_push"], GH["error"] = time.time(), now(), ""


def load_seed():
    """Repo Folder-এর ফাইল ও GitHub-এর কপির মধ্যে নতুনটা (ফাঁকা হলে None)।"""
    cands = []
    try:
        cands.append(_snap_state(SEED_FILE))
    except Exception:
        pass
    if GH_ON:
        try:
            cands.append(gh_get()[0])
        except Exception as e:
            GH["error"] = scrub(e)
    cands = [c for c in cands if c and (c["flows"] or c["domains"])]
    return max(cands, key=lambda c: c["version"]) if cands else None


def seed_if_empty():
    """সব Database একদম নতুন/ফাঁকা (কখনো লেখা হয়নি) হলে Repo-র Backup থেকে Data ফেরায়।"""
    healthy = probe_all(TARGETS)
    if not healthy or any(st["version"] or st["flows"] or st["domains"] for _, st in healthy):
        return False
    seed = load_seed()
    if not seed:
        return False
    sql = [x for x in healthy if x[0].kind != "github"]
    if not sql:
        return False
    t = best_of(sql)[0]
    with LOCK:
        seed["version"] = max(seed["version"], 1)
        write_state(t, seed)
    S["active"] = t
    return True


def worker():
    while True:
        KICK.wait(CHECK_EVERY)
        KICK.clear()
        try:
            maintain()
        except Exception:
            pass


_wlock, _wpid = threading.Lock(), [None]


def ensure_worker():
    """Background Thread (প্রতি Process-এ একবার)।"""
    with _wlock:
        if _wpid[0] != os.getpid():
            _wpid[0] = os.getpid()
            threading.Thread(target=worker, daemon=True).start()


def dbs_info():
    act = S["active"]
    return {
        "active": act.label if act else None,
        "checked": S["checked"],
        "backup_dir": BACKUP_DIR,
        "targets": [{
            "id": i, "label": t.label, "kind": t.kind, "where": t.where(),
            "state": ("active" if t is act else "offline" if t.ok is False
                      else "standby" if t.ok else "checking"),
            "synced": t.synced, "version": t.version, "error": t.error, "last_sync": t.last_sync,
        } for i, t in enumerate(TARGETS)],
        "snapshots": list_snapshots(),
        "github": {"enabled": GH_ON, "repo": GH_REPO, "branch": GH_BRANCH, "path": GH_PATH,
                   "last_push": GH["last_push"], "error": GH["error"]},
    }


try:
    seed_if_empty()  # সব ফাঁকা হলে Repo-র backup/ থেকে Data ফেরানো
except Exception:
    pass
try:
    maintain()  # চালুর সময় সব Database-এ Table বানানো ও প্রথম Sync
except Exception:
    pass


# ---------- Password (ADMIN_PASSWORD সেট করলে চালু হবে) ----------
@app.before_request
def auth():
    ensure_worker()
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


try:
    migrate_urls()
except Exception:
    pass
ensure_worker()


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


# ---------- Backup / Database API ----------
@app.errorhandler(RuntimeError)
def no_db(e):
    return jsonify(error="No database is reachable right now"), 503


@app.get("/api/dbs")
def api_dbs():
    return jsonify(dbs_info())


@app.post("/api/dbs/sync")
def api_dbs_sync():
    maintain()
    return jsonify(dbs_info())


@app.post("/api/backup/now")
def api_backup_now():
    t = get_active()
    if t is None:
        return err("No database is reachable")
    st = read_state(t)
    take_snapshot(st, force=True)
    if GH_ON:
        try:
            remote = gh_get()[0]
            if remote is None or content_sig(remote) != content_sig(st):
                gh_write(st)
        except Exception as e:
            GH["error"] = scrub(e)
    return jsonify(ok=True, github_error=GH["error"])


@app.get("/api/backup/download")
def api_backup_download():
    t = get_active()
    if t is None:
        return err("No database is reachable")
    st = read_state(t)
    body = json.dumps({"app": "macroflow-domain-manager", "saved_at": now(), "version": st["version"],
                       "flows": st["flows"], "domains": st["domains"]}, ensure_ascii=False, indent=2)
    fn = "macroflow-backup-%s.json" % datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return Response(body, mimetype="application/json",
                    headers={"Content-Disposition": 'attachment; filename="%s"' % fn})


@app.post("/api/backup/restore")
def api_backup_restore():
    d = request.get_json(force=True, silent=True) or {}
    name = d.get("file") or ""
    if not SNAP_RE.match(name):
        return err("Bad file name")
    path = os.path.join(SNAP_DIR, name)
    if not os.path.isfile(path):
        return err("Snapshot not found")
    try:
        snap = _snap_state(path)
    except Exception:
        snap = None
    if snap is None:
        return err("Snapshot file is not valid")
    t = get_active()
    if t is None:
        return err("No database is reachable")
    with LOCK:
        cur = read_state(t)
        take_snapshot(cur, force=True)  # Restore-এর আগে এখনকার Data-ও রেখে দেয়
        snap["version"] = cur["version"] + 1  # যাতে বাকি Database-ও এটাকেই নতুন ধরে
        write_state(t, snap)
    KICK.set()
    return jsonify(ok=True)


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
.dbrow{border-top:1px solid #eef0f3;padding:10px 0}.dbrow.first{border-top:0}
.snap{padding:6px 0;font-size:13px;word-break:break-all}.snap .sp{flex:1}.muted{color:#6b7280}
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
let flows = [], status = {flows:{}, domains:{}}, busy = false, dbs = null, snapOpen = false;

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
  try{ dbs = await api('dbs'); render(); }catch(e){}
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

const fmtSize = n => n > 1024 ? (n / 1024).toFixed(1) + ' KB' : n + ' B';

function dbPanel(){
  if(!dbs) return '';
  const P = {active:['up','Active'], standby:['sb','Standby'], offline:['down','Offline'], checking:['checking','Checking']};
  const rows = dbs.targets.map((t, i) => {
    const p = P[t.state] || P.checking;
    const note = t.state === 'offline' ? (t.error || 'Not reachable')
      : (t.state === 'standby' && t.synced === false) ? 'Not in sync yet'
      : 'v' + t.version + (t.last_sync ? ' · synced ' + t.last_sync : '');
    return `<div class="dbrow ${i ? '' : 'first'}"><div class="top"><span class="name">${esc(t.label)}</span><span class="pill ${p[0]}">${p[1]}</span></div>
      <div class="sub">${esc(t.where)}</div><div class="sub ${t.state === 'offline' ? 'bad' : ''}">${esc(note)}</div></div>`;
  }).join('');
  const snaps = dbs.snapshots.length
    ? dbs.snapshots.map(s => `<div class="row snap"><span class="sp">${esc(s.name)} <span class="muted">· ${fmtSize(s.size)} · ${esc(s.time)}</span></span><button class="btn sm" data-restore="${esc(s.name)}">Restore</button></div>`).join('')
    : '<p class="empty" style="padding:8px 0">No snapshots yet.</p>';
  const g = dbs.github || {};
  const gh = g.enabled
    ? `<div class="sub ${g.error ? 'bad' : ''}">GitHub: ${esc(g.repo)} · ${esc(g.branch)}/${esc(g.path)} · ${esc(g.error || (g.last_push ? 'pushed ' + g.last_push : 'waiting for first push'))}</div>`
    : '<div class="sub">GitHub backup: off (set GITHUB_TOKEN and GITHUB_REPO)</div>';
  const act = dbs.active ? `<span class="pill up">Using: ${esc(dbs.active)}</span>` : '<span class="pill down">No database</span>';
  return `<div class="card" style="margin-top:18px">
    <div class="top"><span class="name">Databases</span>${act}</div>
    <div class="sub">Backup folder: ${esc(dbs.backup_dir)}</div>${gh}
    <div style="margin-top:6px">${rows}</div>
    <div class="row" style="margin-top:6px">
      <button class="btn sm" id="dbSync">Sync now</button>
      <button class="btn sm" id="dbBackup">Backup now</button>
      <a class="btn sm" style="text-decoration:none" href="/api/backup/download">Download</a></div>
    <details id="snapBox" style="margin-top:12px" ${snapOpen ? 'open' : ''}><summary class="sub" style="cursor:pointer">Snapshots (${dbs.snapshots.length})</summary>${snaps}</details></div>`;
}

function bindDb(){
  const act = async fn => { try{ await fn(); dbs = await api('dbs'); }catch(e){ alert(e.message); } render(); };
  const s = $('#dbSync'); if(s) s.onclick = () => act(() => api('dbs/sync', 'POST'));
  const b = $('#dbBackup'); if(b) b.onclick = () => act(() => api('backup/now', 'POST'));
  const det = $('#snapBox'); if(det) det.ontoggle = () => { snapOpen = det.open; };
  document.querySelectorAll('[data-restore]').forEach(x => x.onclick = () => {
    if(confirm('Restore ' + x.dataset.restore + '?\nThe current data is saved as a snapshot first.'))
      act(async () => { await api('backup/restore', 'POST', {file: x.dataset.restore}); await load(); });
  });
}

function renderHome(){
  $('#app').innerHTML = `
  <header><h1>MacroFlow</h1>
    <div class="row"><button class="btn" id="refresh">${busy ? '…' : '↻'}</button>
    <button class="btn pri" id="addFlow">+ Add</button></div></header>
  ${flows.length ? flows.map(card).join('') : '<p class="empty">No MacroFlow yet. Tap “+ Add”.</p>'}
  ${dbPanel()}`;
  $('#refresh').onclick = checkStatus;
  $('#addFlow').onclick = () => openForm('Add MacroFlow', FLOW_FIELDS, {}, async d => { await api('flows','POST',d); await load(); });
  bindDb();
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
