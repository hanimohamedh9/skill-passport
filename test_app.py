import os, sys, io, tempfile, unittest
from unittest import mock
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
DEMO = ("demo@example.com", "DemoPass123"); HOST = ("host@example.com", "HostPass123"); MENTOR = ("mentor@example.com", "MentorPass123"); ASSR = ("assessor@example.com", "AssessorPass123")
def tok(c):
    with c.session_transaction() as s: return s["csrf"]

class T(unittest.TestCase):
    demo = "1"
    def setUp(self):
        d = tempfile.mkdtemp(); os.environ.update(DATABASE_PATH=d + "/t.db", UPLOAD_DIR=d + "/up", DEMO_DATA=self.demo); sys.modules.pop("app", None)
        import app; self.A = app; app.app.config["TESTING"] = True
    def client(self, who=None):
        c = self.A.app.test_client(); c.get("/login")
        if who: c.post("/login", data=dict(csrf=tok(c), email=who[0], password=who[1])); c.get("/")
        return c
    def db(self, sql, a=()):
        with self.A.app.app_context(): return [dict(r) for r in self.A.q(sql, a)]
    def register(self, email, role):
        c = self.client(); c.post("/register", data=dict(csrf=tok(c), name="New User", email=email, password="password123", role=role)); c.get("/"); return c
    def project(self, c, **o):
        d = dict(title="My New Proj", descr="d", problem="p", solution="s", tech="Py, JS", role="r", repo="https://github.com/o/r", demo="https://x.io", cover="", skills="a", completed="2026-01-01", evidence=""); d.update(o)
        return c.post("/project", data=dict(csrf=tok(c), **d), follow_redirects=True)

    def test_health(self): self.assertEqual(self.client().get("/healthz").json, {"status": "ok"})
    def test_csrf_required(self): self.assertEqual(self.client().post("/login", data={"email": "a@b.co", "password": "x"}).status_code, 400)
    def test_pages_require_login(self):
        for p in ("/", "/profile", "/fellowships", "/admin", "/impact"): self.assertEqual(self.client().get(p).status_code, 302, p)
    def test_all_candidate_pages(self):
        c = self.client(DEMO)
        for p in ("/", "/profile", "/qualifications", "/skills", "/project", "/assessment", "/assessment?skill=SQL", "/credential-map", "/pathways", "/passport", "/fellowships", "/applications", "/settings"): self.assertEqual(c.get(p).status_code, 200, p)
    def test_role_gates(self):
        self.assertEqual(self.client(DEMO).get("/admin").status_code, 403); self.assertEqual(self.client(DEMO).get("/host").status_code, 403)
        self.assertEqual(self.client(HOST).get("/fellowships").status_code, 403); self.assertEqual(self.client(MENTOR).get("/host").status_code, 403)
        self.assertEqual(self.client(ASSR).get("/impact").status_code, 200); self.assertEqual(self.client(HOST).get("/host").status_code, 200)
    def test_register_roles_and_no_assessor_escalation(self):
        self.assertEqual(self.register("m@x.org", "mentor").get("/mentor").status_code, 200)
        self.assertEqual(self.register("evil@x.org", "assessor").get("/admin").status_code, 403)
    def test_weak_password_and_duplicate(self):
        c = self.client(); c.post("/register", data=dict(csrf=tok(c), name="N", email="w@x.org", password="short", role="candidate"))
        self.assertFalse(self.db("SELECT 1 FROM users WHERE email='w@x.org'"))
        self.register("d@x.org", "candidate"); c2 = self.client(); c2.post("/register", data=dict(csrf=tok(c2), name="N", email="d@x.org", password="password123", role="candidate"))
        self.assertEqual(len(self.db("SELECT 1 FROM users WHERE email='d@x.org'")), 1)
    def test_login_throttle(self):
        c = self.client()
        for _ in range(5): c.post("/login", data=dict(csrf=tok(c), email=DEMO[0], password="wrong"))
        self.assertEqual(c.post("/login", data=dict(csrf=tok(c), email=DEMO[0], password=DEMO[1])).status_code, 429)
    def test_xss_escaped(self):
        c = self.client(DEMO); c.post("/profile", data=dict(csrf=tok(c), name="N", headline="h", bio="<script>alert(1)</script>", country="K"))
        t = self.db("SELECT token FROM users WHERE email=?", (DEMO[0],))[0]["token"]; b = self.client().get("/p/" + t).get_data(as_text=True)
        self.assertNotIn("<script>alert(1)", b); self.assertIn("&lt;script&gt;", b)
    def test_security_headers_and_bad_token(self):
        r = self.client().get("/p/nope"); self.assertEqual(r.status_code, 404); self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])
    def test_password_change(self):
        c = self.client(DEMO); c.post("/settings", data=dict(csrf=tok(c), act="pw", old=DEMO[1], new="NewPass1234"))
        self.assertEqual(self.client((DEMO[0], "NewPass1234")).get("/applications").status_code, 200); self.assertEqual(self.client(DEMO).get("/applications").status_code, 302)
    def test_bad_repo_rejected(self):
        self.assertIn("valid public GitHub", self.project(self.client(DEMO), repo="https://evil.com/a/b").get_data(as_text=True))
    def test_repo_analysis_offline(self):
        def fake(p):
            if p.endswith("/languages"): return {"Python": 900, "HTML": 100}
            if p.endswith("/readme"): return {}
            return {"description": "d", "license": {"spdx_id": "MIT"}, "size": 4000, "pushed_at": "2026-01-02T00:00:00Z", "stargazers_count": 3}
        with mock.patch.object(self.A, "gh_get", fake): r = self.A.analyse_repo("https://github.com/o/r")
        self.assertTrue(r["fetched"]); self.assertEqual(r["languages"]["Python"], 90); self.assertEqual(r["evidence_score"], 100)
        self.assertFalse(self.A.analyse_repo("https://github.com/o/r/../x")["valid"])
    def test_repo_network_failure_graceful(self):
        with mock.patch.object(self.A, "gh_get", side_effect=OSError("down")): r = self.A.analyse_repo("https://github.com/o/r")
        self.assertTrue(r["valid"]); self.assertFalse(r["fetched"])
    def test_project_save_shows_card_and_resets_review(self):
        with mock.patch.object(self.A, "gh_get", lambda p: {} if ("readme" in p or "languages" in p) else {"size": 10}):
            c = self.client(DEMO); b = self.project(c).get_data(as_text=True)
        self.assertIn("My New Proj", b); self.assertIn("Pending human review", b)
        a = self.client(ASSR); a.post("/admin", data=dict(csrf=tok(a), id=self.db("SELECT id FROM projects")[0]["id"], status="Approved", note="Good"))
        self.assertEqual(self.db("SELECT status FROM projects")[0]["status"], "Approved")
    def test_assessment_and_gaps(self):
        c = self.client(DEMO); c.post("/assessment", data=dict(csrf=tok(c), skill="Git", q0="0", q1="1", q2="0"))
        self.assertEqual(self.db("SELECT score FROM assessments WHERE skill='Git'")[0]["score"], 3)
        with self.A.app.test_request_context(): rep, gaps = self.A.competency(2)
        self.assertTrue(any("JavaScript" in g for g in gaps)); self.assertTrue(any("SQL" in g and "below" in g for g in gaps))
    def test_classify(self):
        self.assertEqual(self.A.classify("Bachelor of Science in Computer Science"), ("Bachelor's", "Computing/IT")); self.assertEqual(self.A.classify("Diploma in Nursing"), ("Diploma/Certificate", "Health"))
    def test_upload_authorization_and_type(self):
        c = self.client(DEMO); f = lambda n: c.post("/qualifications", data=dict(csrf=tok(c), title=n, institution="I", country="C", completed="2020-01-01", doc=(io.BytesIO(b"%PDF-1"), n + ".pdf" if n == "T" else "a.exe")), content_type="multipart/form-data")
        f("T"); f("BAD"); self.assertFalse(self.db("SELECT 1 FROM quals WHERE title='BAD'"))
        fn = self.db("SELECT doc FROM quals WHERE title='T'")[0]["doc"]
        self.assertEqual(c.get("/uploads/" + fn).status_code, 200); self.assertEqual(self.register("o@x.org", "candidate").get("/uploads/" + fn).status_code, 403); self.assertEqual(self.client(ASSR).get("/uploads/" + fn).status_code, 200)
    def test_full_referral_flow(self):
        d = self.client(DEMO); d.post("/apply/2", data=dict(csrf=tok(d), mentor_email=MENTOR[0]))
        m = self.client(MENTOR); m.post("/mentor", data=dict(csrf=tok(m), id="1", decision="Endorsed", note="Strong"))
        h = self.client(HOST); h.post("/host", data=dict(csrf=tok(h), id="1", status="Interviewing"))
        self.assertEqual(self.db("SELECT referral_status,status FROM applications WHERE id=1")[0], {"referral_status": "Endorsed", "status": "Interviewing"})
        self.assertIn("Mentor endorsements", d.get("/passport").get_data(as_text=True)); self.assertIn("Interviewing", d.get("/applications").get_data(as_text=True))
        self.assertEqual(self.db("SELECT COUNT(*) c FROM applications WHERE referral_status='Endorsed'")[0]["c"], 1)
    def test_other_mentor_and_host_cannot_modify(self):
        m2 = self.register("m2@x.org", "mentor"); m2.post("/mentor", data=dict(csrf=tok(m2), id="1", decision="Endorsed", note="x"))
        h2 = self.register("h2@x.org", "host"); h2.post("/host", data=dict(csrf=tok(h2), id="1", status="Placed"))
        self.assertEqual(self.db("SELECT referral_status,status FROM applications WHERE id=1")[0], {"referral_status": "Requested", "status": "Applied"})
    def test_close_fellowship_blocks_apply_and_bad_places(self):
        h = self.client(HOST); h.post("/host", data=dict(csrf=tok(h), act="toggle", id="2")); h.post("/host", data=dict(csrf=tok(h), act="post", title="T", location="L", descr="d", skills="Python", places="abc"))
        d = self.client(DEMO); self.assertEqual(d.post("/apply/2", data=dict(csrf=tok(d))).status_code, 404); self.assertEqual(self.db("SELECT places FROM fellowships WHERE title='T'")[0]["places"], 1)
    def test_unknown_mentor_email(self):
        d = self.client(DEMO); d.post("/apply/2", data=dict(csrf=tok(d), mentor_email="ghost@x.org")); self.assertEqual(self.db("SELECT referral_status FROM applications WHERE fellowship_id=2")[0]["referral_status"], "None")
class NoDemo(T):
    demo = "0"
    def test_no_demo_accounts(self): self.assertFalse(self.db("SELECT 1 FROM users"))
for n in [n for n in dir(T) if n.startswith("test_")]: setattr(NoDemo, n, None) if n != "test_no_demo_accounts" else None
if __name__ == "__main__": unittest.main()
