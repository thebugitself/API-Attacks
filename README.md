# ID-Networkers — API Security Training Lab

<p align="center">
  <strong>ID-NETWORKERS</strong><br>
  <em>Hands-on API vulnerability exploitation lab</em>
</p>

---

## Overview

ID-Networkers is a **Dockerized, capture-the-flag style** training lab built with **FastAPI**. It demonstrates four critical API vulnerabilities from the **OWASP API Security Top 10 (2023)** through three progressive challenges:

| Challenge | Vulnerability | OWASP | Flag |
|-----------|--------------|-------|------|
| Level 1 — The IDOR/BOLA | Broken Object Level Authorization | API1:2023 | `FLAG{B0LA_…}` |
| Level 2 — The Property Injector | Broken Object Property Level Authorization (Mass Assignment) | API3:2023 | `FLAG{B0PLA_…}` |
| Level 3 — The Forgotten Ghost | Broken Function Level Authorization + Shadow API | API5 + API9:2023 | `FLAG{SH4D0W_…}` |

---

## Quick Start

### Prerequisites

- [Docker](https://docs.docker.com/get-docker/) and [Docker Compose](https://docs.docker.com/compose/install/)

### Launch

```bash
cd breachpoint-api-v2-lab
docker compose up --build
```

The lab will be available at **http://localhost:8000**.

### Stop

```bash
docker compose down
```

---

## Project Structure

```
breachpoint-api-v2-lab/
├── app/
│   ├── main.py          # FastAPI app — v1 (shadow) and v2 (main) routers
│   ├── models.py        # Pydantic request/response schemas
│   ├── database.py      # In-memory mock database with seeded users
│   └── templates/       # Jinja2 HTML templates (landing + 3 challenges)
│       ├── index.html
│       ├── challenge1.html
│       ├── challenge2.html
│       └── challenge3.html
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── README.md            # ← You are here
└── SOLUTION.md          # Full walkthrough with curl & Python exploits
```

---

## How to Play

1. Open **http://localhost:8000** in your browser.
2. Pick a challenge from the landing page.
3. Each challenge has an **Objective**, **Test Credentials**, progressive **Hints**, and an interactive **API console**.
4. Exploit the vulnerability to capture the flag.
5. Repeat for all three levels.

### Test Accounts (pre-seeded)

| Username | Password | Role |
|----------|----------|------|
| `admin` | *(unknown to player)* | admin |
| `john.doe` | `password123` | user |
| `jane.smith` | `jane2024!` | user |

You can also register new accounts via the API or the challenge UIs.

---

## API Endpoints

### Visible (Swagger at `/docs`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/v2/auth/login` | JWT login |
| `POST` | `/api/v2/auth/register` | Register new user |
| `GET` | `/api/v2/user/me` | Get own profile |
| `PATCH` | `/api/v2/user/me` | Update own profile |
| `GET` | `/api/v2/user/{user_id}` | Get user by ID *(BOLA)* |
| `GET` | `/api/v2/admin/flag` | Admin-only flag endpoint |

### Hidden (Shadow API — NOT in Swagger)

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/health` | Legacy health check |
| `GET` | `/api/v1/status` | Legacy status |
| `GET` | `/api/v1/admin/export-all` | **Unprotected** admin data export *(BFLA)* |

---

## Tech Stack

- **Backend:** FastAPI + Uvicorn
- **Auth:** JWT (python-jose) + bcrypt (passlib)
- **Templates:** Jinja2
- **Container:** Docker / Docker Compose
- **Database:** In-memory Python dict (resets on restart)

---

## Walkthroughs

See **[SOLUTION.md](SOLUTION.md)** for step-by-step exploitation instructions, `curl` one-liners, and Python exploit scripts.

---

## Disclaimer

This lab is **for educational purposes only**. All vulnerabilities are intentional. Do not deploy this in production or on any network accessible to untrusted users.

---

<p align="center"><em>Built for learning. Break things responsibly.</em></p>
