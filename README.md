# SignSecure V8 — Supabase PostgreSQL

Application source: [SignSecure-v7-PostgreSQL](SignSecure-v7-PostgreSQL/README.md). The folder name is retained for compatibility; the code is V8.

Deployment entry point: `SignSecure-v7-PostgreSQL/app.py`, branch `main`, Python 3.12. The root Dockerfile and Streamlit config are included.

For the pre-provisioned empty SignSecure project, use the [cloud-only activation instructions](SignSecure-v7-PostgreSQL/README.md#cloud-only-activation-recommended-if-windows-has-tls-errors). This avoids connecting to PostgreSQL from Windows and allows secure first-administrator setup from a trusted terminal. Configure the generated server secrets in your hosting platform before launching. Never commit activation files or real credentials.
