# VentureLink

VentureLink is a platform connecting entrepreneurs, investors, and mentors — startup profiles, investment and mentorship requests, session scheduling, direct messaging, and an admin panel, all in a single Streamlit application.

The entire app — UI, data layer, and auth — lives in one file (`app.py`), backed by SQLite. No separate backend, no Node.js, no external database service required.

## Features

- Role-based authentication (Entrepreneur / Investor / Mentor / Admin) with PBKDF2 password hashing
- Public landing page with hero, features, pricing, testimonials, and a contact form
- Entrepreneur dashboard — create and manage a startup profile, browse investors and mentors, send and track requests
- Investor dashboard — search and browse startups, view details, send investment interest
- Mentor dashboard — list expertise, accept or decline mentorship requests, schedule and manage sessions
- Direct messaging between users
- Admin panel — platform stats, user management, startup review, report moderation, contact submissions
- Dark/light theme, responsive layout, custom styling

## Tech stack

| Layer     | Technology                                      |
|-----------|--------------------------------------------------|
| App       | Streamlit                                        |
| Language  | Python 3.9+                                      |
| Database  | SQLite (`sqlite3`, standard library)             |
| Auth      | PBKDF2 hashing (`hashlib`, `secrets`)            |

## Getting started

Clone the repository:

```bash
git clone https://github.com/basitalee474-ui/venturelink.git
cd venturelink
```

Create a virtual environment (optional but recommended):

```bash
python3 -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the app:

```bash
streamlit run app.py
```

The app opens at `http://localhost:8501`. On first run it creates `venturelink.db` in the project directory and seeds it with a few demo accounts.

## Demo accounts

| Role         | Email                     | Password       |
|--------------|----------------------------|-----------------|
| Admin        | admin@venturelink.io       | Admin@123       |
| Entrepreneur | amina@foundersuite.io      | Password@123    |
| Investor     | daniel@apexcapital.io      | Password@123    |
| Mentor       | priya@growthmentors.io     | Password@123    |

New accounts can also be created from the sign-up page under any of the three roles.

## Project structure

```
venturelink/
├── app.py              Application code — UI, data layer, auth, routing
├── requirements.txt    Python dependencies
├── venturelink.db       SQLite database, created on first run (not tracked in git)
└── README.md
```

`app.py` is organized into sections: database layer, security helpers, data access functions, demo seed data, styling, session state and shared UI helpers, page renderers, and the top-level router.

## Deployment

### Streamlit Community Cloud

1. Push this repository to GitHub.
2. In [Streamlit Community Cloud](https://share.streamlit.io), create a new app pointing at this repo and `app.py`.
3. Deploy.

Note that Community Cloud's filesystem is ephemeral, so the SQLite database resets on restart or redeploy. That's fine for a demo; for persistence, replace SQLite with a hosted database (e.g. Postgres via `st.connection`) and deploy somewhere with persistent storage.

### Docker

```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
EXPOSE 8501
CMD ["streamlit", "run", "app.py", "--server.port=8501", "--server.address=0.0.0.0"]
```

```bash
docker build -t venturelink .
docker run -p 8501:8501 venturelink
```

## Limitations

- SQLite with a global lock is suitable for a demo or single user, not for concurrent production traffic.
- The database file is not committed to git; each fresh clone or deploy starts from the seeded demo data.
- Messaging relies on Streamlit's rerun model rather than a live WebSocket connection, so new messages appear on the next interaction.

## Roadmap

- Move to Postgres for multi-user production use
- Real-time messaging
- File uploads for pitch decks, avatars, and logos
- Email notifications for new requests and messages
- Pagination for large user and startup lists

## License

MIT
