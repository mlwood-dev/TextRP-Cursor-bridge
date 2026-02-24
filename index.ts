import "dotenv/config";

import axios, { type Method } from "axios";
import bodyParser from "body-parser";
import crypto from "crypto";
import express, { type Request, type Response } from "express";
import {
  AutojoinRoomsMixin,
  MatrixClient,
  SimpleFsStorageProvider,
} from "matrix-bot-sdk";

let ephemeralEncryptionSecret: string | undefined;

type SessionEntry = {
  encryptedApiKey: string;
  expiresAt: number;
  timeout: NodeJS.Timeout;
};

type AgentTrackingEntry = {
  userId: string;
  roomId: string;
};

type WebhookRequest = Request & { rawBody?: Buffer };

const SESSION_TTL_MS = 60 * 60 * 1000; // 1 hour
const SESSION_PURGE_INTERVAL_MS = 5 * 60 * 1000; // 5 minutes

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v || !v.trim()) throw new Error(`Missing required env var: ${name}`);
  return v.trim();
}

function getEnv(name: string, fallback?: string): string | undefined {
  const v = process.env[name];
  if (v && v.trim()) return v.trim();
  return fallback;
}

function getEncryptionSecret(): string {
  const configured = getEnv("ENCRYPTION_SECRET");
  if (configured) return configured;

  // Ephemeral secret for local/dev runs; sessions won't survive restarts.
  if (!ephemeralEncryptionSecret) {
    ephemeralEncryptionSecret = crypto.randomBytes(32).toString("hex");
    console.error(
      "ENCRYPTION_SECRET not set. Generated an ephemeral secret for this process."
    );
  }
  return ephemeralEncryptionSecret;
}

function deriveAesKey(secret: string): Buffer {
  // AES-256 key size = 32 bytes.
  return crypto.createHash("sha256").update(secret, "utf8").digest();
}

function encryptString(plaintext: string, secret: string): string {
  const key = deriveAesKey(secret);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(plaintext, "utf8")),
    cipher.final(),
  ]);
  return `${iv.toString("base64")}:${ciphertext.toString("base64")}`;
}

function decryptString(blob: string, secret: string): string {
  const [ivB64, ctB64] = blob.split(":");
  if (!ivB64 || !ctB64) throw new Error("Invalid encrypted payload format");
  const key = deriveAesKey(secret);
  const iv = Buffer.from(ivB64, "base64");
  const ciphertext = Buffer.from(ctB64, "base64");
  const decipher = crypto.createDecipheriv("aes-256-cbc", key, iv);
  const plaintext = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]).toString("utf8");
  return plaintext;
}

function timingSafeEqual(a: Buffer, b: Buffer): boolean {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function parseArgs(input: string): string[] {
  // Supports simple quoting with single/double quotes and backslash escaping.
  const args: string[] = [];
  let cur = "";
  let quote: "'" | '"' | null = null;
  let escape = false;

  const push = () => {
    if (cur.length > 0) args.push(cur);
    cur = "";
  };

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (escape) {
      cur += ch;
      escape = false;
      continue;
    }
    if (ch === "\\") {
      escape = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      push();
      continue;
    }
    cur += ch;
  }
  push();
  return args;
}

function formatMs(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const m = Math.floor(s / 60);
  const h = Math.floor(m / 60);
  if (h > 0) return `${h}h ${m % 60}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

function getDefaultRef(): string {
  return getEnv("DEFAULT_REPO_REF", "main") ?? "main";
}

const CURSOR_API_BASE_URL = getEnv("CURSOR_API_BASE_URL", "https://api.cursor.com/v0")!;
const WEBHOOK_SECRET = requireEnv("WEBHOOK_SECRET");
const WEBHOOK_URL = requireEnv("WEBHOOK_URL");
const PORT = Number.parseInt(getEnv("PORT", "3000") ?? "3000", 10);

const sessions = new Map<string, SessionEntry>();
const agentTracking = new Map<string, AgentTrackingEntry>();

function clearSession(userId: string) {
  const s = sessions.get(userId);
  if (s) clearTimeout(s.timeout);
  sessions.delete(userId);
}

function setSession(userId: string, apiKey: string) {
  clearSession(userId);
  const encryptedApiKey = encryptString(apiKey, getEncryptionSecret());
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const timeout = setTimeout(() => clearSession(userId), SESSION_TTL_MS);
  sessions.set(userId, { encryptedApiKey, expiresAt, timeout });
}

function getSession(userId: string): { encryptedApiKey: string; expiresAt: number } | null {
  const s = sessions.get(userId);
  if (!s) return null;
  if (Date.now() >= s.expiresAt) {
    clearSession(userId);
    return null;
  }
  return { encryptedApiKey: s.encryptedApiKey, expiresAt: s.expiresAt };
}

function decryptApiKeyForUser(userId: string): { apiKey: string; expiresAt: number } | null {
  const s = getSession(userId);
  if (!s) return null;
  const apiKey = decryptString(s.encryptedApiKey, getEncryptionSecret());
  return { apiKey, expiresAt: s.expiresAt };
}

setInterval(() => {
  const now = Date.now();
  for (const [userId, s] of sessions.entries()) {
    if (now >= s.expiresAt) clearSession(userId);
  }
}, SESSION_PURGE_INTERVAL_MS).unref();

async function apiRequest<T>(
  method: Method,
  endpoint: string,
  data: unknown,
  apiKey: string
): Promise<T> {
  const auth = Buffer.from(`${apiKey}:`, "utf8").toString("base64");
  const url = `${CURSOR_API_BASE_URL}${endpoint.startsWith("/") ? endpoint : `/${endpoint}`}`;
  const res = await axios.request<T>({
    method,
    url,
    data,
    timeout: 60_000,
    headers: {
      Authorization: `Basic ${auth}`,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    validateStatus: () => true,
  });

  if (res.status >= 200 && res.status < 300) return res.data;

  const maybeMsg =
    typeof (res.data as any)?.message === "string"
      ? (res.data as any).message
      : typeof (res.data as any)?.error === "string"
        ? (res.data as any).error
        : undefined;
  throw new Error(
    `Cursor API ${method} ${endpoint} failed: HTTP ${res.status}${maybeMsg ? ` - ${maybeMsg}` : ""}`
  );
}

function extractAgentIdFromResponse(data: any): string | null {
  if (!data) return null;
  if (typeof data.id === "string") return data.id;
  if (typeof data.agentId === "string") return data.agentId;
  if (typeof data.agent_id === "string") return data.agent_id;
  return null;
}

function extractAgentStatusSummary(data: any): { status?: string; summary?: string } {
  if (!data || typeof data !== "object") return {};
  const status =
    typeof (data as any).status === "string"
      ? (data as any).status
      : typeof (data as any).state === "string"
        ? (data as any).state
        : undefined;
  const summary =
    typeof (data as any).summary === "string"
      ? (data as any).summary
      : typeof (data as any).message === "string"
        ? (data as any).message
        : undefined;
  return { status, summary };
}

function getAgentViewUrl(agentId: string, data: any): string {
  const candidate =
    (typeof data?.viewUrl === "string" && data.viewUrl) ||
    (typeof data?.url === "string" && data.url) ||
    (typeof data?.webUrl === "string" && data.webUrl);
  if (candidate) return candidate;
  return `https://cursor.com/agents/${encodeURIComponent(agentId)}`;
}

async function validateCursorApiKey(apiKey: string): Promise<void> {
  // "GET /agents" is used as a low-cost auth check.
  await apiRequest("GET", "/agents", undefined, apiKey);
}

function helpText(): string {
  const ref = getDefaultRef();
  return [
    "Cursor Cloud Agent Matrix Bot Commands",
    "",
    "!register <cursor_api_key>",
    "  Validate + store your API key (encrypted, in-memory) for 1 hour.",
    `  Example: !register sk_live_...`,
    "",
    "!renew <cursor_api_key>",
    "  Renew your session for another hour.",
    "  Example: !renew sk_live_...",
    "",
    "!status",
    "  Check whether your session is active.",
    "",
    `!launch_agent <prompt> <repo> [ref=${ref}]`,
    '  Launch a Cursor agent. Use quotes if your prompt has spaces.',
    `  Example: !launch_agent "Fix failing tests" owner/repo`,
    `  Example: !launch_agent "Refactor auth middleware" owner/repo develop`,
    "",
    "!agent_status <agent_id>",
    "  Fetch status/summary for a previously launched agent.",
    "  Example: !agent_status agt_123",
    "",
    "!help",
  ].join("\n");
}

async function main() {
  const MATRIX_HOMESERVER_URL = requireEnv("MATRIX_HOMESERVER_URL");
  const MATRIX_ACCESS_TOKEN = requireEnv("MATRIX_ACCESS_TOKEN");
  const storagePath = getEnv("MATRIX_STORAGE_PATH", "./matrix-bot-storage.json")!;

  const storage = new SimpleFsStorageProvider(storagePath);
  const client = new MatrixClient(MATRIX_HOMESERVER_URL, MATRIX_ACCESS_TOKEN, storage);
  AutojoinRoomsMixin.setupOnClient(client);

  const botUserId = await client.getUserId();
  console.log(`Matrix bot logged in as ${botUserId}`);

  async function reply(roomId: string, message: string) {
    try {
      await client.sendText(roomId, message);
    } catch (err) {
      console.error("Failed to send Matrix message:", err);
    }
  }

  client.on("room.message", async (roomId: string, event: any) => {
    try {
      const sender = event?.sender;
      if (!sender || typeof sender !== "string") return;
      if (sender === botUserId) return;

      const content = event?.content;
      if (!content || content.msgtype !== "m.text") return;
      const body = content.body;
      if (typeof body !== "string") return;
      const trimmed = body.trim();
      if (!trimmed.startsWith("!")) return;

      const tokens = parseArgs(trimmed.slice(1));
      if (tokens.length === 0) return;

      const command = tokens[0].toLowerCase();
      const args = tokens.slice(1);

      if (command === "help") {
        await reply(roomId, helpText());
        return;
      }

      if (command === "status") {
        const s = getSession(sender);
        if (!s) {
          await reply(roomId, "No active session. Use `!register <cursor_api_key>`.");
          return;
        }
        await reply(
          roomId,
          `Session active. Expires in ${formatMs(s.expiresAt - Date.now())}.`
        );
        return;
      }

      if (command === "register" || command === "renew") {
        const apiKey = args[0];
        if (!apiKey) {
          await reply(roomId, `Usage: !${command} <cursor_api_key>`);
          return;
        }

        await reply(roomId, "Validating Cursor API key...");
        try {
          await validateCursorApiKey(apiKey);
        } catch (err) {
          console.error("Cursor key validation failed:", err);
          await reply(roomId, "API key validation failed. Please check the key and try again.");
          return;
        }

        setSession(sender, apiKey);
        await reply(
          roomId,
          `Session ${command === "register" ? "created" : "renewed"}. Expires in ${formatMs(
            SESSION_TTL_MS
          )}.`
        );
        return;
      }

      if (command === "launch_agent") {
        if (args.length < 2) {
          await reply(roomId, `Usage: !launch_agent <prompt> <repo> [ref=${getDefaultRef()}]`);
          return;
        }

        const prompt = args[0];
        const repo = args[1];
        const ref = args[2] ?? getDefaultRef();

        const session = decryptApiKeyForUser(sender);
        if (!session) {
          await reply(roomId, "No active session. Use `!register <cursor_api_key>` first.");
          return;
        }

        const payload = {
          prompt,
          source: {
            repository: repo,
            ref,
          },
          target: {
            autoCreatePr: true,
            autoBranch: true,
          },
          webhook: {
            url: WEBHOOK_URL,
            secret: WEBHOOK_SECRET,
          },
        };

        await reply(roomId, "Launching agent...");
        try {
          const data = await apiRequest<any>("POST", "/agents", payload, session.apiKey);
          const agentId = extractAgentIdFromResponse(data);
          if (!agentId) {
            await reply(roomId, "Agent launched, but could not read agent ID from response.");
            return;
          }

          agentTracking.set(agentId, { userId: sender, roomId });
          const viewUrl = getAgentViewUrl(agentId, data);
          await reply(
            roomId,
            `Agent launched: ${agentId}\nView: ${viewUrl}\nYou can check: !agent_status ${agentId}`
          );
        } catch (err) {
          console.error("Failed to launch agent:", err);
          await reply(roomId, "Failed to launch agent. Please try again later.");
        }
        return;
      }

      if (command === "agent_status") {
        const agentId = args[0];
        if (!agentId) {
          await reply(roomId, "Usage: !agent_status <agent_id>");
          return;
        }

        const session = decryptApiKeyForUser(sender);
        if (!session) {
          await reply(roomId, "No active session. Use `!register <cursor_api_key>` first.");
          return;
        }

        try {
          const data = await apiRequest<any>("GET", `/agents/${encodeURIComponent(agentId)}`, undefined, session.apiKey);
          const { status, summary } = extractAgentStatusSummary(data);
          await reply(
            roomId,
            [
              `Agent ${agentId}`,
              status ? `Status: ${status}` : "Status: (unknown)",
              summary ? `Summary: ${summary}` : undefined,
            ]
              .filter(Boolean)
              .join("\n")
          );
        } catch (err) {
          console.error("Failed to fetch agent status:", err);
          await reply(roomId, "Failed to fetch agent status. Check the agent ID and try again.");
        }
        return;
      }

      await reply(roomId, `Unknown command: ${command}\n\n${helpText()}`);
    } catch (err) {
      console.error("Error handling message:", err);
      await reply(roomId, "An unexpected error occurred while handling your command.");
    }
  });

  // Webhook server
  const app = express();
  app.use(
    bodyParser.json({
      limit: "2mb",
      verify: (req: any, _res, buf: Buffer) => {
        (req as WebhookRequest).rawBody = buf;
      },
    })
  );

  app.post("/webhook", async (req: WebhookRequest, res: Response) => {
    try {
      const signatureHeader = String(req.header("x-webhook-signature") ?? "");
      const eventName = String(req.header("x-webhook-event") ?? "");
      const webhookId = String(req.header("x-webhook-id") ?? "");
      const rawBody = req.rawBody ?? Buffer.from(JSON.stringify(req.body ?? {}), "utf8");

      if (!signatureHeader) {
        res.status(401).send("Missing signature");
        return;
      }

      const expectedHex = crypto
        .createHmac("sha256", WEBHOOK_SECRET)
        .update(rawBody)
        .digest("hex");
      const expectedB64 = crypto
        .createHmac("sha256", WEBHOOK_SECRET)
        .update(rawBody)
        .digest("base64");

      const normalized = signatureHeader.includes("=")
        ? signatureHeader.split("=").slice(-1)[0].trim()
        : signatureHeader.trim();

      const isHex = /^[0-9a-f]{64}$/i.test(normalized);
      let providedBuf: Buffer;
      let expectedBuf: Buffer;
      try {
        providedBuf = isHex
          ? Buffer.from(normalized, "hex")
          : Buffer.from(normalized, "base64");
        expectedBuf = isHex
          ? Buffer.from(expectedHex, "hex")
          : Buffer.from(expectedB64, "base64");
      } catch {
        res.status(401).send("Invalid signature");
        return;
      }

      if (!timingSafeEqual(providedBuf, expectedBuf)) {
        res.status(401).send("Invalid signature");
        return;
      }

      const payload: any = req.body ?? {};
      const agentId: string | undefined =
        typeof payload.agentId === "string"
          ? payload.agentId
          : typeof payload.id === "string"
            ? payload.id
            : typeof payload.agent_id === "string"
              ? payload.agent_id
              : undefined;
      const status: string | undefined =
        typeof payload.status === "string"
          ? payload.status
          : typeof payload.state === "string"
            ? payload.state
            : undefined;

      if (!agentId) {
        res.status(200).send("ok");
        return;
      }

      const tracking = agentTracking.get(agentId);
      if (!tracking) {
        res.status(200).send("ok");
        return;
      }

      const msgParts = [
        `Webhook: agent ${agentId}`,
        status ? `Status: ${status}` : undefined,
        eventName ? `Event: ${eventName}` : undefined,
        webhookId ? `Webhook ID: ${webhookId}` : undefined,
      ].filter(Boolean);

      void reply(tracking.roomId, msgParts.join("\n"));

      const normalizedStatus = (status ?? "").toUpperCase();
      if (normalizedStatus === "FINISHED" || normalizedStatus === "ERROR" || normalizedStatus === "FAILED") {
        agentTracking.delete(agentId);
      }

      res.status(200).send("ok");
    } catch (err) {
      console.error("Webhook handler error:", err);
      res.status(500).send("error");
    }
  });

  app.get("/healthz", (_req: Request, res: Response) => {
    res.status(200).send("ok");
  });

  app.listen(PORT, () => {
    console.log(`Webhook server listening on :${PORT} (POST /webhook)`);
  });

  await client.start();
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});

