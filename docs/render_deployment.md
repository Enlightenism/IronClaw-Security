# Render Deployment

The scanner runs in-process inside the Render Web Service. It does not use
Docker, a second hosting provider, HTTP broker URLs, or broker tokens.

## API Service

Use the repository's `render.yaml` blueprint. No sandbox broker URL or token
is required.

The existing Render service must use Docker runtime. The Docker image pins
Python 3.12 through `python:3.12-slim`; remove stale dashboard
`PYTHON_VERSION=3.12.x` settings and do not use a wildcard Python version.

The API remains production-fail-closed:

- Missing scanner rules, Prompt Guard model, or policy snapshot blocks startup.
- Scan deadlines, worker failures, queue overflow, and malformed responses cannot become an output allow.
