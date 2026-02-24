# TextRP Cursor Bridge Bot

A Matrix chat bot that bridges commands to the Cursor Cloud Agents API. Users
register their own API keys (encrypted at rest, per-session), launch agents,
check status, and receive webhook-driven notifications -- all from a Matrix
room.

## Prerequisites

- Node.js v18+
- A Matrix homeserver and a bot access token
- A Cursor Cloud Agents API key (each user supplies their own)
- A publicly-reachable HTTPS endpoint for webhooks (e.g. ngrok for local dev)

## Quick Start

```bash
cp .env.example .env
# Edit .env with your values

npm install
npm start          # runs via ts-node
```

For production, compile first and use a process manager:

```bash
npm run build
PORT=3000 node dist/index.js

# Or with PM2:
pm2 start dist/index.js --name cursor-bridge-bot
```

## Commands

| Command | Description |
|---|---|
| `!register <api_key>` | Encrypt and store your Cursor API key (1 h session) |
| `!renew <api_key>` | Replace / extend your session with a new key |
| `!status` | Check if your session is still active |
| `!launch_agent <prompt> <owner/repo> [ref]` | Launch a Cursor agent against a repo |
| `!agent_status <agent_id>` | Query the current status of a running agent |
| `!help` | Show available commands |

Prompts containing spaces should be wrapped in double quotes.

## Webhook

The bot exposes `POST /webhook` for Cursor agent status callbacks. Set
`WEBHOOK_URL` to the publicly-reachable URL that maps to this endpoint.
Signatures are verified with HMAC SHA-256 using `WEBHOOK_SECRET`.

A health-check endpoint is available at `GET /health`.

## Environment Variables

See `.env.example` for the full list. All secrets are required except
`ENCRYPTION_SECRET` (auto-generated if missing, but sessions will not survive
restarts).

## Security Notes

- API keys are AES-256-CBC encrypted in memory; plaintext is only recovered
  momentarily during API calls.
- Sessions are scoped to the Matrix user ID and expire after 1 hour.
- Webhook payloads are validated via HMAC before processing.
