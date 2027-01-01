# NOVA Control Panel (separate service)

This directory is a standalone panel service. It does **not** alter the NOVA WhatsApp runtime or its session.

## Deploy as a separate Render Web Service

- Repository: `lexzeus001-design/NOVA`
- Branch: `nova-control-panel`
- Root Directory: `panel`
- Runtime: Node
- Build Command: leave blank
- Start Command: `npm start`
- Health Check Path: `/healthz`

Set these environment variables in Render:
- `PANEL_PASSWORD`: a unique password of at least 12 characters.
- `PANEL_SECRET`: a random secret of at least 32 characters.

Generate a secret locally with `openssl rand -hex 32`. Do not put either secret in GitHub or share it in chat.

## Current scope

The panel has password login, signed HttpOnly/Secure/SameSite cookies, in-memory sessions, login throttling, and a health endpoint. Bot controls are deliberately disabled. The repository's current `index.js` is an integrity-checked loader for bundled code, so a real bot bridge cannot safely be assumed from the visible files. The bridge must be implemented against a supported NOVA extension/API interface and tested before enabling controls.

Sessions are stored in memory and expire after eight hours; a restart logs panel users out. Use HTTPS (Render provides it) and do not deploy with weak secrets.
