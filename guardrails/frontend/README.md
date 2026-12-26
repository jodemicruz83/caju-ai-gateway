# Caju Guardrails — frontend

React (Vite) UI for the operational console. In production it is served by the nginx image in
`frontend/Dockerfile`, proxying to the API (`api:8765`).

```bash
npm ci
npm run build
npm run dev   # local proxy in vite.config.ts → 127.0.0.1:8765
```

Sidebar sections: **Guardrail**, **Monitoring**, **OWASP Catalog**, **LGPD & GDPR Protection** (placeholders except Guardrail).

The sign-in screen sends the key in **`X-Api-Key`** (not `Authorization: Bearer`) so it does not
conflict with HTTP Basic on Traefik/nginx in front of the UI.