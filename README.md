# AI Skill Passport: Fellowship & Referral Network (PLP–ILO Mini Hackathon, Track 3: Local Networks & Experience)
Flask + SQLite app that bridges referral gaps via fellowships. Candidates build evidence (profile, skills, **Project Showcase** with GitHub analysis, micro-assessments, passport),
match to fellowships, apply, and request referrals from mentors. Hosts post fellowships and manage applicants; mentors endorse (shown on the passport); assessors review projects and view an impact dashboard (SDGs 8, 10, 17).
Roles chosen at registration: candidate / mentor / host. Assessor accounts are seeded only.

Extra demo logins (sample data): host `host@example.com` / `HostPass123`; mentor `mentor@example.com` / `MentorPass123`.
Fellowships are labelled SAMPLE; no stipend, placement or funding is promised.

## Run locally
1. Install Python 3.10+ and Git.
2. `python -m venv .venv` then activate it (Windows: `.venv\Scripts\activate`; Mac/Linux: `source .venv/bin/activate`)
3. `pip install -r requirements.txt`
4. `cp .env.example .env` is optional; set `SECRET_KEY` as an environment variable (see below).
5. `python app.py` → open http://localhost:5000
The SQLite database (`passport.db`) is created and seeded automatically. No separate database setup.

Demo logins (sample data, **not verified credentials**): `demo@example.com` / `DemoPass123`; assessor: `assessor@example.com` / `AssessorPass123`.
**Change/delete these accounts before any real use.**

## Tests
`python -m unittest discover -s tests -v` (23 tests, no internet needed: GitHub calls are mocked). Covers auth, CSRF, role gates, XSS escaping, upload authorization, referral flow and cross-user tamper attempts.

## Environment variables
`SECRET_KEY` (required in production; must be the same across restarts/workers), `DEMO_DATA` (default `1`; set `0` in real use to skip the publicly documented demo accounts), `DATABASE_PATH`, `UPLOAD_DIR`, `GITHUB_TOKEN` (optional), `PORT`.
`render.yaml` is included (Render Blueprint) and `/healthz` is the health-check URL.

## How it works / honest limits
- Repo analysis calls the public GitHub API (README, languages, licence, activity) and gives a heuristic evidence score. Needs internet.
- "AI-assisted" reports are rule-based heuristics, no LLM is called. Credential classification is indicative only: **never official equivalency**.
- No claims about work authorization, funding, stipends or exam waivers.
- Free hosting disks reset: SQLite/uploads are not durable without a persistent disk (or move to PostgreSQL).
- Not implemented: multiple-projects UI (table supports it), email verification/notifications, password reset by email, editing a posted fellowship (hosts can close/reopen). Login throttling is in-memory (per process).

## Troubleshooting
- `ModuleNotFoundError: flask` → activate venv, rerun `pip install -r requirements.txt`.
- "Could not reach GitHub" → no internet or API rate limit; set `GITHUB_TOKEN`, resubmit the project.
- Port busy → `PORT=5001 python app.py`.
