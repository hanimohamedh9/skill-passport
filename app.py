import os, re, time, json, sqlite3, secrets, urllib.request, datetime
from functools import wraps
from flask import Flask, g, request, session, redirect, url_for, render_template_string, abort, flash, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32), MAX_CONTENT_LENGTH=5*1024*1024,
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=bool(os.environ.get("RENDER") or os.environ.get("PRODUCTION")), SESSION_COOKIE_SAMESITE="Lax")
DB = os.environ.get("DATABASE_PATH", "passport.db")
UP = os.environ.get("UPLOAD_DIR", "uploads"); os.makedirs(UP, exist_ok=True)
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, pw TEXT, name TEXT, role TEXT DEFAULT 'candidate',
 headline TEXT DEFAULT '', bio TEXT DEFAULT '', country TEXT DEFAULT '', token TEXT, is_demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS quals(id INTEGER PRIMARY KEY, user_id INT, title TEXT, institution TEXT, country TEXT, completed TEXT, doc TEXT);
CREATE TABLE IF NOT EXISTS skills(id INTEGER PRIMARY KEY, user_id INT, name TEXT, level TEXT);
CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, user_id INT, featured INT DEFAULT 1, title TEXT, descr TEXT, problem TEXT,
 solution TEXT, tech TEXT, role TEXT, repo TEXT, demo TEXT, cover TEXT, skills TEXT, completed TEXT, evidence TEXT,
 analysis TEXT DEFAULT '', status TEXT DEFAULT 'Pending human review', review_note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS assessments(id INTEGER PRIMARY KEY, user_id INT, skill TEXT, score INT, total INT, ts TEXT);
CREATE TABLE IF NOT EXISTS tracker(id INTEGER PRIMARY KEY, user_id INT, pathway TEXT, status TEXT DEFAULT 'Interested');
CREATE TABLE IF NOT EXISTS fellowships(id INTEGER PRIMARY KEY, host_id INT, title TEXT, location TEXT, descr TEXT, skills TEXT, places INT DEFAULT 1, status TEXT DEFAULT 'Open');
CREATE TABLE IF NOT EXISTS applications(id INTEGER PRIMARY KEY, user_id INT, fellowship_id INT, status TEXT DEFAULT 'Applied', mentor_email TEXT DEFAULT '', referral_status TEXT DEFAULT 'None', mentor_note TEXT DEFAULT '', UNIQUE(user_id,fellowship_id));
"""
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB); g.db.row_factory = sqlite3.Row
    return g.db
@app.teardown_appcontext
def close(e):
    d = g.pop("db", None)
    if d: d.close()
def q(sql, a=(), one=False):
    c = db().execute(sql, a); r = c.fetchall(); db().commit()
    return (r[0] if r else None) if one else r
def init():
    with sqlite3.connect(DB) as c: c.executescript(SCHEMA)

QUIZ = {  # (question, options, correct index)
 "Python": [("Which keyword defines a function?", ["func","def","fn"],1),("What does len([1,2,3]) return?",["2","3","4"],1),("Which is immutable?",["list","dict","tuple"],2)],
 "JavaScript": [("Which declares a block-scoped variable?",["var","let","int"],1),("typeof null returns?",["'null'","'object'","'undefined'"],1),("Array method that transforms each item?",["map","push","pop"],0)],
 "SQL": [("Which clause filters rows?",["WHERE","ORDER BY","JOIN"],0),("Which joins two tables?",["MERGE","JOIN","LINK"],1),("COUNT(*) returns?",["sum of values","number of rows","max value"],1)],
 "Git": [("Which command records changes?",["git commit","git push","git clone"],0),("Which uploads commits to remote?",["git pull","git push","git add"],1),("Which creates a branch?",["git branch","git fork","git copy"],0)]}
PATHWAYS = {"Python":("Python Essentials certificate (verify provider)","Course"),"JavaScript":("JavaScript fundamentals micro-credential (verify provider)","Course"),
 "SQL":("Databases & SQL short course (verify provider)","Course"),"Git":("Git & collaboration workshop (verify provider)","Course")}
FAILS = {}
def me():
    return q("SELECT * FROM users WHERE id=?", (session.get("uid"),), one=True) if session.get("uid") else None
def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if not me(): return redirect(url_for("login"))
        return f(*a, **k)
    return w
def admin_required(f):
    @wraps(f)
    @login_required
    def w(*a, **k):
        if me()["role"] != "assessor": abort(403)
        return f(*a, **k)
    return w
@app.before_request
def csrf():
    if "csrf" not in session: session["csrf"] = secrets.token_hex(16)
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]: abort(400, "Bad CSRF token")
@app.after_request
def hdr(r):
    r.headers["X-Content-Type-Options"] = "nosniff"; r.headers["X-Frame-Options"] = "DENY"; r.headers["Referrer-Policy"] = "same-origin"
    r.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' https: data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"; return r
@app.route("/healthz")
def healthz(): q("SELECT 1"); return {"status": "ok"}

# ---------- analysis (deterministic, rule-based; clearly labelled as AI-assisted heuristics) ----------
GH = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
def gh_get(path):
    req = urllib.request.Request("https://api.github.com"+path, headers={"User-Agent":"skill-passport","Accept":"application/vnd.github+json",
          **({"Authorization":"Bearer "+os.environ["GITHUB_TOKEN"]} if os.environ.get("GITHUB_TOKEN") else {})})
    with urllib.request.urlopen(req, timeout=8) as r: return json.load(r)
def analyse_repo(url):
    m = GH.match((url or "").strip())
    if not m: return {"valid": False, "error": "Not a valid public GitHub repository URL (https://github.com/owner/repo)."}
    o, r = m.groups()
    try:
        info = gh_get(f"/repos/{o}/{r}"); langs = gh_get(f"/repos/{o}/{r}/languages")
        try: gh_get(f"/repos/{o}/{r}/readme"); readme = True
        except Exception: readme = False
    except Exception as e:
        return {"valid": True, "fetched": False, "error": f"Could not reach GitHub ({type(e).__name__}). Repo format is valid; analysis will retry on resubmit."}
    tot = sum(langs.values()) or 1
    pushed = (info.get("pushed_at") or "")[:10]
    score = 20 + (25 if readme else 0) + (15 if info.get("description") else 0) + (15 if langs else 0) + (10 if info.get("license") else 0) + min(15, info.get("size", 0)//200)
    return {"valid": True, "fetched": True, "owner": o, "repo": r, "description": info.get("description"), "languages": {k: round(v*100/tot) for k, v in langs.items()},
            "stars": info.get("stargazers_count", 0), "last_push": pushed, "has_readme": readme, "license": (info.get("license") or {}).get("spdx_id"), "evidence_score": min(score, 100)}
def competency(uid):
    sk = q("SELECT * FROM skills WHERE user_id=?", (uid,)); asm = q("SELECT skill, MAX(score*100/total) p FROM assessments WHERE user_id=? GROUP BY skill", (uid,))
    ap = {a["skill"]: a["p"] for a in asm}; prj = q("SELECT * FROM projects WHERE user_id=?", (uid,), one=True)
    ev = json.loads(prj["analysis"]) if prj and prj["analysis"] else {}
    rep, gaps = [], []
    for s in sk:
        p = ap.get(s["name"])
        if p is None: gaps.append(f"No assessment yet for {s['name']} (claimed: {s['level']})"); rep.append((s["name"], s["level"], None, "Self-declared only"))
        else: rep.append((s["name"], s["level"], p, "Evidence supports claim" if p >= 67 else "Needs development")); p < 67 and gaps.append(f"{s['name']}: assessment {p}% - below 67% threshold")
    if not prj: gaps.append("No featured project submitted")
    elif not ev.get("fetched"): gaps.append("GitHub repository not yet analysed successfully")
    elif not ev.get("has_readme"): gaps.append("Repository has no README")
    if not q("SELECT 1 FROM quals WHERE user_id=?", (uid,)): gaps.append("No qualification recorded")
    return rep, gaps
def classify(title):
    t = title.lower()
    lvl = "Doctoral" if any(x in t for x in ("phd","doctor")) else "Master's" if any(x in t for x in ("master","msc","mba")) else "Bachelor's" if any(x in t for x in ("bachelor","bsc","degree","ba ")) else "Diploma/Certificate" if any(x in t for x in ("diploma","certificate")) else "Unclassified"
    fld = next((f for f, k in {"Computing/IT":("comput","software","informat","it "),"Engineering":("engineer",),"Business":("business","commerce","account"),"Health":("nurs","medic","health"),"Education":("educat","teach")}.items() if any(x in t for x in k)), "General/Other")
    return lvl, fld
def esc_kv(rows): return rows

# ---------- templates ----------
BASE = """<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>AI Skill Passport</title>
<style>:root{--p:#7a1450;--a:#00898a}*{box-sizing:border-box}body{font:15px/1.5 system-ui,sans-serif;margin:0;background:#f4f5f8;color:#1c2330}nav{background:var(--p);padding:10px 16px;display:flex;flex-wrap:wrap;gap:6px 16px;position:sticky;top:0;z-index:5}nav a{color:#fff;text-decoration:none;font-size:13px;opacity:.9}nav a:hover{opacity:1;text-decoration:underline}main{max-width:920px;margin:20px auto;padding:0 14px}.c{background:#fff;border-radius:12px;padding:18px;margin-bottom:14px;box-shadow:0 1px 4px #0002}h1,h2,h3{color:var(--p);margin:.2em 0 .5em}a{color:var(--a)}input,textarea,select{width:100%;padding:9px;margin:3px 0 10px;border:1px solid #c5c9d6;border-radius:8px;font:inherit}input:focus,textarea:focus,select:focus,button:focus-visible{outline:2px solid var(--a);outline-offset:1px}label{font-weight:600;font-size:13px}button,.b{background:var(--a);color:#fff;border:0;padding:9px 16px;border-radius:8px;cursor:pointer;text-decoration:none;display:inline-block;font:inherit}button:hover,.b:hover{filter:brightness(.92)}.t{background:#e3f3f3;color:#066;border-radius:12px;padding:2px 10px;margin:2px;display:inline-block;font-size:12px}.w{background:#fff6dc;border-left:4px solid #e0a800;padding:9px 12px;margin:10px 0;font-size:13px;border-radius:4px}.ok{background:#e6f6ea;border-left:4px solid #2e9d4f;padding:9px 12px;border-radius:6px;margin-bottom:12px}table{width:100%;border-collapse:collapse;display:block;overflow-x:auto}td,th{text-align:left;padding:7px;border-bottom:1px solid #eee}code{background:#eef;padding:1px 5px;border-radius:4px}img{max-width:100%}@media(max-width:600px){main{margin:10px auto}.c{padding:14px}}</style></head><body>
<nav><b style=color:#fff>AI Skill Passport</b>{% if u %}{% if u.role=='mentor' %}<a href=/mentor>Referral requests</a>{% elif u.role=='host' %}<a href=/host>My fellowships</a>{% endif %}<a href=/profile>Profile</a>{% if u.role=='candidate' %}<a href=/>Overview</a><a href=/fellowships>Fellowships</a><a href=/applications>Applications</a><a href=/qualifications>Qualifications</a><a href=/skills>Skills</a><a href=/project>Project Showcase</a><a href=/assessment>Assessment</a><a href=/credential-map>Credential Mapping</a><a href=/pathways>Pathways</a><a href=/passport>My Passport</a>{% endif %}{% if u.role=='assessor' %}<a href=/admin>Assessor</a><a href=/impact>Impact</a>{% endif %}<a href=/settings>Settings</a><a href=/logout>Logout</a>{% else %}<a href=/login>Login</a><a href=/register>Register</a>{% endif %}</nav>
<main>{% with m=get_flashed_messages() %}{% for x in m %}<div class=ok>{{x}}</div>{% endfor %}{% endwith %}{{ body|safe }}</main></body></html>"""
def page(tpl, **k):
    from flask import render_template_string as r
    body = r(tpl, csrf=session.get("csrf"), **k)
    return r(BASE, body=body, u=me())
def F(fields, action="", btn="Save", extra=""):  # tiny form builder
    h = f'<form method=post action="{action}" {extra}><input type=hidden name=csrf value="{{{{csrf}}}}">'
    for n, label, kind, *v in fields:
        val = f"{{{{ d.get('{n}','') if d else '' }}}}"
        h += f"<label>{label}</label>" + (f'<textarea name={n} rows=3>{val}</textarea>' if kind == "ta" else f'<input name={n} type={kind} value="{val}" {"required" if kind!="file" and not (v and v[0]=="opt") else ""}>')
    return h + f"<button>{btn}</button></form>"

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        e, p, n = request.form["email"].strip().lower(), request.form["password"], request.form["name"].strip()
        if not re.match(r"[^@\s]+@[^@\s]+\.\w+$", e) or len(p) < 8 or not n: flash("Valid email, name and password (8+ chars) required."); return redirect("/register")
        if q("SELECT 1 FROM users WHERE email=?", (e,)): flash("Email already registered."); return redirect("/register")
        q("INSERT INTO users(email,pw,name,token) VALUES(?,?,?,?)", (e, generate_password_hash(p), n, secrets.token_urlsafe(16)))
        q("UPDATE users SET role=? WHERE email=?", (request.form.get("role") if request.form.get("role") in ("candidate","mentor","host") else "candidate", e))
        session.clear(); session["uid"] = q("SELECT id FROM users WHERE email=?", (e,), one=True)["id"]; return redirect("/profile")
    return page("<div class=c><h1>Register</h1>"+F([("name","Full name","text"),("email","Email","email"),("password","Password (8+ characters)","password")],btn="Create account").replace("<button>","<label>I am a</label><select name=role><option value=candidate>Candidate<option value=mentor>Mentor / network member<option value=host>Fellowship host organisation</select><button>")+"</div>", d=None)
@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        em = request.form["email"].strip().lower(); key = (request.remote_addr, em); now = time.time()
        FAILS[key] = [t for t in FAILS.get(key, []) if now - t < 300]
        if len(FAILS[key]) >= 5: flash("Too many failed attempts. Try again in a few minutes."); return page("<div class=c><h1>Login</h1></div>", d=None), 429
        u = q("SELECT * FROM users WHERE email=?", (em,), one=True)
        if u and check_password_hash(u["pw"], request.form["password"]): FAILS.pop(key, None); session.clear(); session["uid"] = u["id"]; return redirect("/")
        FAILS[key].append(now); flash("Invalid credentials.")
    return page("<div class=c><h1>Login</h1>"+F([("email","Email","email"),("password","Password","password")],btn="Login")+"<p>Demo: <code>demo@example.com</code> / <code>DemoPass123</code> &middot; Assessor: <code>assessor@example.com</code> / <code>AssessorPass123</code></p></div>", d=None)
@app.route("/logout")
def logout(): session.clear(); return redirect("/login")

@app.route("/")
@login_required
def home():
    u = me()
    if u['role'] != 'candidate': return redirect({'mentor':'/mentor','host':'/host'}.get(u['role'], '/admin'))
    n = lambda t: q(f"SELECT COUNT(*) c FROM {t} WHERE user_id=?", (u["id"],), one=True)["c"]
    steps = [("Profile", bool(u["headline"]), "/profile"),("Qualification", n("quals") > 0, "/qualifications"),("3+ Skills", n("skills") >= 3, "/skills"),
             ("Project + GitHub analysis", n("projects") > 0, "/project"),("Assessment", n("assessments") > 0, "/assessment"),("Passport", True, "/passport"),("Apply to a fellowship", n("applications") > 0, "/fellowships")]
    return page("<div class=c><h1>Welcome, {{u.name}}</h1>{% if u.is_demo %}<div class=w>DEMONSTRATION DATA - not independently verified.</div>{% endif %}<table>{% for s,ok,l in steps %}<tr><td>{{'✅' if ok else '⬜'}}</td><td><a href={{l}}>{{s}}</a></td></tr>{% endfor %}</table></div>", u=u, steps=steps)

@app.route("/profile", methods=["GET","POST"])
@login_required
def profile():
    u = me()
    if request.method == "POST":
        q("UPDATE users SET name=?,headline=?,bio=?,country=? WHERE id=?", (request.form["name"], request.form["headline"][:150], request.form["bio"][:1500], request.form["country"][:60], u["id"])); flash("Profile saved."); return redirect("/profile")
    return page("<div class=c><h1>My Professional Profile</h1>"+F([("name","Name","text"),("headline","Headline","text"),("bio","Professional summary","ta"),("country","Country of residence","text")])+"</div>", d=dict(u))

@app.route("/qualifications", methods=["GET","POST"])
@login_required
def quals():
    u = me()
    if request.method == "POST":
        fn = ""; f = request.files.get("doc")
        if f and f.filename:
            if not f.filename.lower().endswith((".pdf",".png",".jpg",".jpeg")): flash("Only PDF/PNG/JPG documents allowed."); return redirect("/qualifications")
            fn = f"{u['id']}_{secrets.token_hex(4)}_{secure_filename(f.filename)}"; f.save(os.path.join(UP, fn))
        q("INSERT INTO quals(user_id,title,institution,country,completed,doc) VALUES(?,?,?,?,?,?)", (u["id"], request.form["title"], request.form["institution"], request.form["country"], request.form["completed"], fn)); return redirect("/qualifications")
    rows = q("SELECT * FROM quals WHERE user_id=?", (u["id"],))
    return page("<div class=c><h1>My Qualifications</h1><table>{% for r in rows %}<tr><td>{{r.title}}</td><td>{{r.institution}}, {{r.country}}</td><td>{{r.completed}}</td><td>{% if r.doc %}<a href=/uploads/{{r.doc}}>document</a>{% endif %}</td></tr>{% endfor %}</table></div><div class=c><h2>Add qualification</h2>"
        +F([("title","Title","text"),("institution","Institution","text"),("country","Country","text"),("completed","Completion date","date"),("doc","Supporting document (optional, PDF/image)","file","opt")],extra="enctype=multipart/form-data")+"</div>", rows=rows, d=None)
@app.route("/uploads/<fn>")
@login_required
def upload(fn):
    r = q("SELECT user_id FROM quals WHERE doc=?", (fn,), one=True)
    if not r or (r["user_id"] != me()["id"] and me()["role"] != "assessor"): abort(403)
    return send_from_directory(os.path.abspath(UP), fn)

@app.route("/skills", methods=["GET","POST"])
@login_required
def skills():
    u = me()
    if request.method == "POST":
        if request.form.get("del"): q("DELETE FROM skills WHERE id=? AND user_id=?", (request.form["del"], u["id"]))
        else: q("INSERT INTO skills(user_id,name,level) VALUES(?,?,?)", (u["id"], request.form["name"].strip()[:40], request.form["level"]))
        return redirect("/skills")
    rows = q("SELECT * FROM skills WHERE user_id=?", (u["id"],))
    return page("<div class=c><h1>My Skills</h1>{% for r in rows %}<form method=post style=display:inline><input type=hidden name=csrf value={{csrf}}><span class=t>{{r.name}} · {{r.level}}</span><button name=del value={{r.id}} style='padding:0 6px'>x</button></form>{% endfor %}"
        "<h2>Add skill</h2><form method=post><input type=hidden name=csrf value={{csrf}}><input name=name placeholder='e.g. Python' required><select name=level><option>Beginner<option>Intermediate<option>Advanced</select><button>Add</button></form><p>Assessable skills: {{', '.join(quiz)}}</p></div>", rows=rows, quiz=list(QUIZ))

@app.route("/project", methods=["GET","POST"])
@login_required
def project():
    u = me(); p = q("SELECT * FROM projects WHERE user_id=? AND featured=1", (u["id"],), one=True)
    if request.method == "POST":
        f = request.form; keys = ["title","descr","problem","solution","tech","role","repo","demo","cover","skills","completed","evidence"]
        for k in ("demo","cover"):
            if f[k] and not f[k].startswith("https://"): flash(f"{k} URL must start with https://"); return redirect("/project")
        a = analyse_repo(f["repo"])
        if not a["valid"]: flash(a["error"]); return redirect("/project")
        vals = [f[k] for k in keys] + [json.dumps(a)]
        if p: q("UPDATE projects SET "+",".join(k+"=?" for k in keys+["analysis"])+",status='Pending human review' WHERE id=?", vals+[p["id"]])
        else: q("INSERT INTO projects(user_id,"+",".join(keys+["analysis"])+") VALUES(?"+",?"*(len(keys)+1)+")", [u["id"]]+vals)
        flash("Project saved and repository analysed." if a.get("fetched") else a["error"]); return redirect("/project")
    flds = [("title","Project title","text"),("descr","Description","ta"),("problem","Problem it solves","ta"),("solution","Solution developed","ta"),("tech","Technologies (comma separated)","text"),("role","Your role & contributions","ta"),
            ("repo","Public GitHub repository URL","url"),("demo","Live demo URL (optional)","url","opt"),("cover","Cover image URL (https, optional)","url","opt"),("skills","Skills demonstrated (comma separated)","text"),("completed","Completion date","date"),("evidence","Supporting evidence (links/notes)","ta","opt")]
    return page("<div class=c><h1>My Project Showcase</h1>{% if p %}{{card|safe}}{% else %}<p>Submit your featured project (one per candidate in this MVP; table supports more).</p>{% endif %}</div><div class=c><h2>{{'Edit' if p else 'Submit'}} project</h2>"+F(flds,btn="Save & analyse repository")+"</div>",
        d=dict(p) if p else None, p=p, card=card(p) if p else "")
def card(p):
    a = json.loads(p["analysis"] or "{}")
    return render_template_string("""<div style="border:1px solid #dde;border-radius:10px;overflow:hidden">{% if p.cover %}<img src="{{p.cover}}" alt="cover" style="width:100%;max-height:220px;object-fit:cover">{% endif %}<div style="padding:14px"><h2>{{p.title}}</h2><p>{{p.descr}}</p>
<p><b>Problem:</b> {{p.problem}}<br><b>Solution:</b> {{p.solution}}<br><b>Role:</b> {{p.role}}<br><b>Completed:</b> {{p.completed}}</p>
<p>{% for t in p.tech.split(',') %}<span class=t>{{t.strip()}}</span>{% endfor %}</p><p>Skills demonstrated: {% for t in p.skills.split(',') %}<span class=t>{{t.strip()}}</span>{% endfor %}</p>
<p><a class=b href="{{p.repo}}" rel="noopener" target=_blank>GitHub</a> {% if p.demo %}<a class=b href="{{p.demo}}" rel=noopener target=_blank>Live demo</a>{% endif %}</p>
{% if p.evidence %}<p><b>Evidence:</b> {{p.evidence}}</p>{% endif %}
<div class=w><b>AI-assisted repository analysis (automated heuristics, not a verdict):</b><br>{% if a.fetched %}Evidence score {{a.evidence_score}}/100 · README: {{'yes' if a.has_readme else 'no'}} · Licence: {{a.license or 'none'}} · Last push {{a.last_push}} · Languages: {% for k,v in a.languages.items() %}{{k}} {{v}}% {% endfor %}{% else %}{{a.error or 'Not analysed'}}{% endif %}</div>
<p><b>Human assessment status:</b> {{p.status}}{% if p.review_note %} - {{p.review_note}}{% endif %}</p></div></div>""", p=p, a=a)

@app.route("/assessment", methods=["GET","POST"])
@login_required
def assessment():
    u = me(); sk = request.args.get("skill") or request.form.get("skill")
    if request.method == "POST" and sk in QUIZ:
        s = sum(1 for i, (_, _, c) in enumerate(QUIZ[sk]) if request.form.get(f"q{i}") == str(c))
        q("INSERT INTO assessments(user_id,skill,score,total,ts) VALUES(?,?,?,?,?)", (u["id"], sk, s, len(QUIZ[sk]), datetime.date.today().isoformat())); flash(f"{sk}: {s}/{len(QUIZ[sk])}"); return redirect("/assessment")
    rep, gaps = competency(u["id"])
    return page("<div class=c><h1>Skills Assessment</h1><p>{% for s in quiz %}<a class=b href='?skill={{s}}'>{{s}}</a> {% endfor %}</p>{% if sk in quiz %}<form method=post><input type=hidden name=csrf value={{csrf}}><input type=hidden name=skill value={{sk}}>{% for qu,o,c in quiz[sk] %}{% set i=loop.index0 %}<p><b>{{qu}}</b><br>{% for x in o %}<label><input type=radio name=q{{i}} value={{loop.index0}} style='width:auto' required> {{x}}</label><br>{% endfor %}</p>{% endfor %}<button>Submit</button></form>{% endif %}</div>"
        "<div class=c><h2>AI-assisted competency report</h2><div class=w>Rule-based micro-assessments. Self-check evidence only - not an independently verified qualification.</div><table><tr><th>Skill<th>Claimed<th>Score<th>Finding</tr>{% for n,l,p,f in rep %}<tr><td>{{n}}<td>{{l}}<td>{{p if p is not none else '-'}}{{'%' if p is not none}}<td>{{f}}</tr>{% endfor %}</table><h3>Gaps</h3><ul>{% for g in gaps %}<li>{{g}}{% else %}<li>No gaps detected{% endfor %}</ul></div>", quiz=QUIZ, sk=sk, rep=rep, gaps=gaps)

@app.route("/credential-map")
@login_required
def credmap():
    rows = [dict(r, lvl=classify(r["title"])[0], fld=classify(r["title"])[1], missing=[m for m, ok in (("supporting document", r["doc"]), ("completion date", r["completed"])) if not ok]) for r in q("SELECT * FROM quals WHERE user_id=?", (me()["id"],))]
    return page("<div class=c><h1>Credential Mapping</h1><div class=w>Indicative classification only. This does <b>not</b> establish official equivalency. Only the national recognition authority / awarding body of the destination country can confirm equivalence.</div>{% for r in rows %}<p><b>{{r.title}}</b> - {{r.institution}} ({{r.country}})<br>Indicative level: {{r.lvl}} · Field: {{r.fld}}<br>Missing: {{', '.join(r.missing) or 'nothing flagged'}}<br>Suggested path: request certified copies and official transcripts, contact the destination country's recognition authority, and consider bridging modules for gaps below.</p>{% else %}<p>Add a qualification first.</p>{% endfor %}</div>", rows=rows)

@app.route("/pathways", methods=["GET","POST"])
@login_required
def pathways():
    u = me()
    if request.method == "POST":
        if request.form.get("id"): q("UPDATE tracker SET status=? WHERE id=? AND user_id=?", (request.form["status"], request.form["id"], u["id"]))
        else: q("INSERT INTO tracker(user_id,pathway) VALUES(?,?)", (u["id"], request.form["pathway"]))
        return redirect("/pathways")
    _, gaps = competency(u["id"]); recs = [(s, *PATHWAYS[s]) for s in PATHWAYS if any(s in g for g in gaps)]
    return page("<div class=c><h1>Bridging & Certification Pathways</h1><div class=w>Suggestions only. No funding, stipend or exam waiver is promised; confirm availability and cost with the provider. Links are not endorsements.</div>{% for s,t,k in recs %}<form method=post><input type=hidden name=csrf value={{csrf}}><input type=hidden name=pathway value='{{t}}'>{{t}} <button>Track</button></form>{% else %}<p>No skill gaps found yet.</p>{% endfor %}</div><div class=c><h2>My tracker</h2>{% for r in tr %}<form method=post><input type=hidden name=csrf value={{csrf}}><input type=hidden name=id value={{r.id}}>{{r.pathway}} <select name=status style='width:auto'>{% for s in ['Interested','Applied','Referred','In progress','Completed'] %}<option {{'selected' if s==r.status}}>{{s}}{% endfor %}</select><button>Update</button></form>{% endfor %}</div>", recs=recs, tr=q("SELECT * FROM tracker WHERE user_id=?", (u["id"],)))

def passport_html(u):
    prj = q("SELECT * FROM projects WHERE user_id=? AND featured=1", (u["id"],), one=True); rep, gaps = competency(u["id"])
    return render_template_string("""<div class=c><h1>{{u.name}}</h1><p>{{u.headline}} · {{u.country}}</p><p>{{u.bio}}</p>{% if u.is_demo %}<div class=w>DEMONSTRATION DATA - not independently verified.</div>{% endif %}
<h2>Qualifications (self-reported)</h2><ul>{% for r in qs %}<li>{{r.title}} - {{r.institution}}, {{r.country}} ({{r.completed}}) {% if r.doc %}[document on file]{% endif %}{% endfor %}</ul>
<h2>Skills & evidence</h2><table>{% for n,l,p,f in rep %}<tr><td>{{n}}<td>{{l}}<td>{{p if p is not none else '-'}}{{'%' if p is not none}}<td>{{f}}</tr>{% endfor %}</table></div><div class=c><h2>Featured project</h2>{{card|safe}}</div>
{% if ens %}<div class=c><h2>Mentor endorsements</h2>{% for e in ens %}<p>{{e.mname}} endorsed for <b>{{e.title}}</b>{% if e.mentor_note %}: {{e.mentor_note}}{% endif %}</p>{% endfor %}<small>Endorsements are opinions of the named mentor, not verified credentials.</small></div>{% endif %}<div class=w>This passport is self-reported evidence with automated checks and optional human review. It is not official credential equivalency and not a determination of work authorization.</div>""",
        u=u, qs=q("SELECT * FROM quals WHERE user_id=?", (u["id"],)), rep=rep, card=card(prj) if prj else "<p>No project yet.</p>", ens=q("SELECT a.mentor_note,m.name mname,f.title FROM applications a JOIN fellowships f ON f.id=a.fellowship_id JOIN users m ON m.email=a.mentor_email WHERE a.user_id=? AND a.referral_status='Endorsed'", (u["id"],)))
@app.route("/passport")
@login_required
def passport():
    u = me(); return page("<div class=c>Share link (public, read-only): <code>{{link}}</code> <a href='/p/{{u.token}}'>open</a></div>{{h|safe}}", u=u, link=request.host_url+"p/"+u["token"], h=passport_html(u))
@app.route("/p/<t>")
def public(t):
    u = q("SELECT * FROM users WHERE token=?", (t,), one=True) or abort(404); return page("{{h|safe}}", h=passport_html(u))

@app.route("/admin", methods=["GET","POST"])
@admin_required
def admin():
    if request.method == "POST":
        q("UPDATE projects SET status=?,review_note=? WHERE id=?", (request.form["status"], request.form["note"][:300], request.form["id"])); return redirect("/admin")
    rows = q("SELECT p.*,u.name uname FROM projects p JOIN users u ON u.id=p.user_id")
    return page("<div class=c><h1>Assessor review</h1>{% for r in rows %}<div class=c><b>{{r.uname}}</b>: {{r.title}} · <a href='{{r.repo}}' target=_blank rel=noopener>repo</a> · status: {{r.status}}<form method=post><input type=hidden name=csrf value={{csrf}}><input type=hidden name=id value={{r.id}}><select name=status><option>Approved<option>Needs changes<option>Rejected<option>Pending human review</select><input name=note placeholder='Review note'><button>Save decision</button></form></div>{% endfor %}</div>", rows=rows)

@app.route("/settings", methods=["GET","POST"])
@login_required
def settings():
    u = me()
    if request.method == "POST":
        if request.form.get("act") == "token": q("UPDATE users SET token=? WHERE id=?", (secrets.token_urlsafe(16), u["id"])); flash("Share link regenerated (old link disabled).")
        elif request.form.get("act") == "pw":
            if not check_password_hash(u["pw"], request.form["old"]) or len(request.form["new"]) < 8: flash("Current password wrong or new password shorter than 8 characters.")
            else: q("UPDATE users SET pw=? WHERE id=?", (generate_password_hash(request.form["new"]), u["id"])); flash("Password changed.")
        return redirect("/settings")
    return page("<div class=c><h1>Settings</h1><form method=post><input type=hidden name=csrf value={{csrf}}><input type=hidden name=act value=token><button>Regenerate public share link</button></form></div><div class=c><h2>Change password</h2><form method=post><input type=hidden name=csrf value={{csrf}}><input type=hidden name=act value=pw><label>Current password</label><input type=password name=old required><label>New password (8+ characters)</label><input type=password name=new minlength=8 required><button>Change password</button></form></div>")

def seed():
    if q("SELECT 1 FROM users WHERE email='demo@example.com'", one=True): return
    q("INSERT INTO users(email,pw,name,role,token) VALUES('assessor@example.com',?,'Demo Assessor','assessor',?)", (generate_password_hash("AssessorPass123"), secrets.token_urlsafe(16)))
    q("INSERT INTO users(email,pw,name,headline,bio,country,token,is_demo) VALUES('demo@example.com',?,'Amina Demo (sample)','Junior Software Developer','Sample candidate for demonstration only.','Kenya',?,1)", (generate_password_hash("DemoPass123"), secrets.token_urlsafe(16)))
    i = q("SELECT id FROM users WHERE email='demo@example.com'", one=True)["id"]
    q("INSERT INTO quals(user_id,title,institution,country,completed,doc) VALUES(?,?,?,?,?,?)", (i, "Bachelor of Science in Computer Science", "Sample University", "Sample Country", "2022-06-30", ""))
    for n, l in (("Python","Intermediate"),("JavaScript","Beginner"),("SQL","Intermediate")): q("INSERT INTO skills(user_id,name,level) VALUES(?,?,?)", (i, n, l))
    q("INSERT INTO assessments(user_id,skill,score,total,ts) VALUES(?,?,?,?,?)", (i, "Python", 3, 3, "2026-11-01")); q("INSERT INTO assessments(user_id,skill,score,total,ts) VALUES(?,?,?,?,?)", (i, "SQL", 1, 3, "2026-11-01"))
    a = {"valid": True, "fetched": True, "owner": "pallets", "repo": "flask", "description": "SAMPLE analysis data", "languages": {"Python": 100}, "stars": 0, "last_push": "2026-11-01", "has_readme": True, "license": "BSD-3-Clause", "evidence_score": 90}
    q("INSERT INTO projects(user_id,title,descr,problem,solution,tech,role,repo,demo,cover,skills,completed,evidence,analysis) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      (i, "Sample: Refugee Job Board", "DEMO project entry.", "Skilled refugees are hard to discover.", "A searchable board of verified-evidence profiles.", "Python, Flask, SQLite", "Sole developer", "https://github.com/pallets/flask", "", "", "Python, SQL, Web development", "2026-10-15", "Sample data only", json.dumps(a)))

def role_required(*roles):
    def d(f):
        @wraps(f)
        @login_required
        def w(*a, **k):
            if me()["role"] not in roles: abort(403)
            return f(*a, **k)
        return w
    return d
AP_ST = ["Applied","Shortlisted","Interviewing","Placed","Not selected"]
@app.route("/fellowships")
@role_required("candidate")
def fellowships():
    u = me(); rep_, _ = competency(u["id"]); mine = {r[0].lower() for r in rep_}; strong = {r[0].lower() for r in rep_ if r[2] is not None and r[2] >= 67}; out = []
    for f in q("SELECT f.*,h.name host FROM fellowships f JOIN users h ON h.id=f.host_id WHERE f.status='Open'"):
        req = [x.strip().lower() for x in f["skills"].split(",") if x.strip()]
        out.append(dict(f, pct=round(100*sum(x in mine for x in req)/len(req)) if req else 0, missing=[x for x in req if x not in mine], ver=sum(x in strong for x in req),
                        applied=q("SELECT 1 FROM applications WHERE user_id=? AND fellowship_id=?", (u["id"], f["id"]), one=True)))
    out.sort(key=lambda x: -x["pct"])
    return page("<div class=c><h1>Fellowships</h1><div class=w>Match % = share of required skills you have recorded; &quot;assessed&quot; = skills you scored 67%+ on. Listings marked SAMPLE are demonstration data. No stipend or placement is guaranteed; confirm terms with the host.</div></div>"
        "{% for f in fs %}<div class=c><h2>{{f.title}}</h2><p>{{f.host}} · {{f.location}} · {{f.places}} place(s)</p><p>{{f.descr}}</p><p>Match <b>{{f.pct}}%</b> · assessed skills: {{f.ver}} · missing: {{', '.join(f.missing) or 'none'}}</p>"
        "{% if f.applied %}<span class=t>Applied</span>{% else %}<form method=post action=/apply/{{f.id}}><input type=hidden name=csrf value={{csrf}}><input name=mentor_email type=email placeholder='Mentor email for referral (optional)'><button>Apply</button></form>{% endif %}</div>{% else %}<div class=c>No open fellowships yet.</div>{% endfor %}", fs=out)
@app.route("/apply/<int:fid>", methods=["POST"])
@role_required("candidate")
def apply(fid):
    u = me(); m = request.form.get("mentor_email", "").strip().lower()
    if not q("SELECT 1 FROM fellowships WHERE id=? AND status='Open'", (fid,), one=True): abort(404)
    if m and not q("SELECT 1 FROM users WHERE email=? AND role='mentor'", (m,), one=True): flash("No mentor account with that email; applied without referral request."); m = ""
    q("INSERT OR IGNORE INTO applications(user_id,fellowship_id,mentor_email,referral_status) VALUES(?,?,?,?)", (u["id"], fid, m, "Requested" if m else "None")); flash("Application submitted."); return redirect("/applications")
@app.route("/applications")
@role_required("candidate")
def applications():
    rows = q("SELECT a.*,f.title,h.name host FROM applications a JOIN fellowships f ON f.id=a.fellowship_id JOIN users h ON h.id=f.host_id WHERE a.user_id=?", (me()["id"],))
    return page("<div class=c><h1>My Applications & Referrals</h1><table><tr><th>Fellowship<th>Host<th>Status<th>Referral</tr>{% for r in rows %}<tr><td>{{r.title}}<td>{{r.host}}<td>{{r.status}}<td>{{r.referral_status}}{% if r.mentor_note %} - {{r.mentor_note}}{% endif %}</tr>{% else %}<tr><td colspan=4>None yet.</tr>{% endfor %}</table></div>", rows=rows)
@app.route("/mentor", methods=["GET","POST"])
@role_required("mentor")
def mentor():
    u = me()
    if request.method == "POST" and request.form["decision"] in ("Endorsed","Declined"):
        q("UPDATE applications SET referral_status=?,mentor_note=? WHERE id=? AND mentor_email=?", (request.form["decision"], request.form["note"][:300], request.form["id"], u["email"])); return redirect("/mentor")
    rows = q("SELECT a.*,c.name cname,c.headline,c.token,f.title FROM applications a JOIN users c ON c.id=a.user_id JOIN fellowships f ON f.id=a.fellowship_id WHERE a.mentor_email=?", (u["email"],))
    return page("<div class=c><h1>Referral requests</h1><div class=w>Review the candidate's passport before endorsing. Endorse only people you can honestly vouch for.</div>{% for r in rows %}<div class=c><b>{{r.cname}}</b> ({{r.headline}}) → {{r.title}} · <a href=/p/{{r.token}} target=_blank>view passport</a> · status: {{r.referral_status}}<form method=post><input type=hidden name=csrf value={{csrf}}><input type=hidden name=id value={{r.id}}><input name=note placeholder='Note (shown on passport if endorsed)'><select name=decision><option>Endorsed<option>Declined</select><button>Submit</button></form></div>{% else %}<p>No requests.</p>{% endfor %}</div>", rows=rows)
@app.route("/host", methods=["GET","POST"])
@role_required("host")
def host():
    u = me(); f = request.form
    if request.method == "POST":
        if f.get("act") == "post": q("INSERT INTO fellowships(host_id,title,location,descr,skills,places) VALUES(?,?,?,?,?,?)", (u["id"], f["title"][:100], f["location"][:80], f["descr"][:1000], f["skills"][:200], (int(f["places"]) if f.get("places", "").isdigit() else 1))); flash("Fellowship posted.")
        elif f.get("act") == "toggle": q("UPDATE fellowships SET status=CASE status WHEN 'Open' THEN 'Closed' ELSE 'Open' END WHERE id=? AND host_id=?", (f["id"], u["id"]))
        elif f.get("status") in AP_ST: q("UPDATE applications SET status=? WHERE id=? AND fellowship_id IN (SELECT id FROM fellowships WHERE host_id=?)", (f["status"], f["id"], u["id"]))
        return redirect("/host")
    aps = q("SELECT a.*,c.name cname,c.token,c.headline,fl.title FROM applications a JOIN users c ON c.id=a.user_id JOIN fellowships fl ON fl.id=a.fellowship_id WHERE fl.host_id=?", (u["id"],))
    return page("<div class=c><h2>My fellowships</h2>{% for x in mine %}<form method=post><input type=hidden name=csrf value={{csrf}}><input type=hidden name=act value=toggle><input type=hidden name=id value={{x.id}}>{{x.title}} · <b>{{x.status}}</b> <button>{{'Close' if x.status=='Open' else 'Reopen'}}</button></form>{% else %}<p>None posted yet.</p>{% endfor %}</div><div class=c><h1>Applicants</h1>{% for a in aps %}<p><b>{{a.cname}}</b> → {{a.title}} · <a href=/p/{{a.token}} target=_blank>passport</a> · referral: {{a.referral_status}}<form method=post style=display:inline><input type=hidden name=csrf value={{csrf}}><input type=hidden name=id value={{a.id}}><select name=status style='width:auto'>{% for s in st %}<option {{'selected' if s==a.status}}>{{s}}{% endfor %}</select><button>Update</button></form></p>{% else %}<p>No applicants yet.</p>{% endfor %}</div><div class=c><h2>Post a fellowship</h2>"
        + F([("title","Title","text"),("location","Location / remote","text"),("descr","Description (be accurate about stipend/terms)","ta"),("skills","Required skills (comma separated)","text"),("places","Places","number")], btn="Post").replace("<button>", "<input type=hidden name=act value=post><button>") + "</div>", aps=aps, st=AP_ST, d=None, mine=q("SELECT * FROM fellowships WHERE host_id=?", (u["id"],)))
@app.route("/impact")
@admin_required
def impact():
    c = lambda sql: q(sql, one=True)[0]
    m = dict(cands=c("SELECT COUNT(*) FROM users WHERE role='candidate'"), mentors=c("SELECT COUNT(*) FROM users WHERE role='mentor'"), hosts=c("SELECT COUNT(*) FROM users WHERE role='host'"), fel=c("SELECT COUNT(*) FROM fellowships"),
             apps=c("SELECT COUNT(*) FROM applications"), end=c("SELECT COUNT(*) FROM applications WHERE referral_status='Endorsed'"), placed=c("SELECT COUNT(*) FROM applications WHERE status='Placed'"), proj=c("SELECT COUNT(*) FROM projects WHERE status='Approved'"))
    return page("<div class=c><h1>Impact dashboard</h1><div class=w>Counts include sample data. Figures are platform activity, not independently audited outcomes.</div><table>{% for k,v in m.items() %}<tr><td>{{k}}<td><b>{{v}}</b></tr>{% endfor %}</table><p>SDG 8 (decent work): fellowship applications &amp; placements · SDG 10 (reduced inequalities): referrals for candidates without local networks · SDG 17 (partnerships): mentor and host organisations.</p></div>", m=m)
def seed2():
    if q("SELECT 1 FROM users WHERE email='host@example.com'", one=True): return
    for e, p, n, r in (("host@example.com","HostPass123","Sample Host Org","host"),("mentor@example.com","MentorPass123","Sample Mentor","mentor")):
        q("INSERT INTO users(email,pw,name,role,token,is_demo) VALUES(?,?,?,?,?,1)", (e, generate_password_hash(p), n, r, secrets.token_urlsafe(16)))
    h = q("SELECT id FROM users WHERE email='host@example.com'", one=True)["id"]
    for t, sk in (("SAMPLE: Junior Developer Fellowship","Python, SQL, Git"),("SAMPLE: Web Support Fellowship","JavaScript, Python")):
        q("INSERT INTO fellowships(host_id,title,location,descr,skills,places) VALUES(?,?,?,?,?,2)", (h, t, "Remote (sample)", "Demonstration listing only. Not a real opportunity.", sk))
    d = q("SELECT id FROM users WHERE email='demo@example.com'", one=True)["id"]
    q("INSERT INTO applications(user_id,fellowship_id,mentor_email,referral_status) VALUES(?,1,'mentor@example.com','Requested')", (d,))
init()
if os.environ.get("DEMO_DATA", "1") == "1":
    with app.app_context(): seed(); seed2()
if __name__ == "__main__": app.run(debug=False, port=int(os.environ.get("PORT", 5000)))
