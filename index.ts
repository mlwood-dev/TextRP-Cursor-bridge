import "dotenv/config";
import crypto from "crypto";
import axios, { AxiosError, Method } from "axios";
import express, { Request, Response } from "express";
import bodyParser from "body-parser";
import {
  MatrixClient,
  SimpleFsStorageProvider,
  AutojoinRoomsMixin,
} from "matrix-bot-sdk";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const MATRIX_HOMESERVER_URL = requiredEnv("MATRIX_HOMESERVER_URL");
const MATRIX_ACCESS_TOKEN = requiredEnv("MATRIX_ACCESS_TOKEN");
const CURSOR_API_BASE_URL =
  process.env.CURSOR_API_BASE_URL ?? "https://api.cursor.com/v0";
const WEBHOOK_SECRET = requiredEnv("WEBHOOK_SECRET");
const WEBHOOK_URL = requiredEnv("WEBHOOK_URL");
const PORT = Number(process.env.PORT ?? 3000);

const ENCRYPTION_SECRET = resolveEncryptionSecret();
const SESSION_TTL_MS = 60 * 60 * 1000; // 1 hour

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    console.error(`Missing required environment variable: ${name}`);
    process.exit(1);
  }
  return value;
}

function resolveEncryptionSecret(): Buffer {
  const raw = process.env.ENCRYPTION_SECRET;
  if (raw && raw.length >= 32) {
    return crypto.scryptSync(raw, "cursor-bridge-salt", 32);
  }
  const generated = crypto.randomBytes(32);
  console.log(
    "ENCRYPTION_SECRET not provided or too short -- generated a transient key. " +
      "Sessions will not survive restarts."
  );
  return generated;
}

// ---------------------------------------------------------------------------
// Encryption helpers (AES-256-CBC)
// ---------------------------------------------------------------------------

function encrypt(plaintext: string): string {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-cbc", ENCRYPTION_SECRET, iv);
  const encrypted = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  return iv.toString("hex") + ":" + encrypted.toString("hex");
}

function decrypt(blob: string): string {
  const [ivHex, encHex] = blob.split(":");
  const iv = Buffer.from(ivHex, "hex");
  const encrypted = Buffer.from(encHex, "hex");
  const decipher = crypto.createDecipheriv(
    "aes-256-cbc",
    ENCRYPTION_SECRET,
    iv
  );
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString(
    "utf8"
  );
}

// ---------------------------------------------------------------------------
// Session store (per Matrix user)
// ---------------------------------------------------------------------------

interface Session {
  encryptedKey: string;
  expiresAt: number;
}

const sessions = new Map<string, Session>();

function setSession(userId: string, encryptedKey: string): void {
  sessions.set(userId, {
    encryptedKey,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
}

function getSession(userId: string): Session | undefined {
  const session = sessions.get(userId);
  if (!session) return undefined;
  if (Date.now() > session.expiresAt) {
    sessions.delete(userId);
    return undefined;
  }
  return session;
}

function purgeExpiredSessions(): void {
  const now = Date.now();
  for (const [userId, session] of sessions) {
    if (now > session.expiresAt) {
      sessions.delete(userId);
    }
  }
}

setInterval(purgeExpiredSessions, 5 * 60 * 1000);

// ---------------------------------------------------------------------------
// Agent tracking (agentId -> originating user + room)
// ---------------------------------------------------------------------------

interface AgentTracking {
  user: string;
  roomId: string;
}

const agentTracker = new Map<string, AgentTracking>();

// ---------------------------------------------------------------------------
// Cursor API helper
// ---------------------------------------------------------------------------

async function apiRequest(
  method: Method,
  endpoint: string,
  data: unknown | undefined,
  apiKey: string
): Promise<unknown> {
  const token = Buffer.from(`${apiKey}:`).toString("base64");
  const response = await axios({
    method,
    url: `${CURSOR_API_BASE_URL}${endpoint}`,
    data,
    headers: {
      Authorization: `Basic ${token}`,
      "Content-Type": "application/json",
    },
    validateStatus: () => true,
  });
  if (response.status >= 400) {
    const detail =
      typeof response.data === "string"
        ? response.data
        : JSON.stringify(response.data);
    throw new Error(`Cursor API ${response.status}: ${detail}`);
  }
  return response.data;
}

// ---------------------------------------------------------------------------
// Matrix client setup
// ---------------------------------------------------------------------------

const storage = new SimpleFsStorageProvider("bot-storage.json");
const matrixClient = new MatrixClient(
  MATRIX_HOMESERVER_URL,
  MATRIX_ACCESS_TOKEN,
  storage
);

AutojoinRoomsMixin.setupOnClient(matrixClient);

async function sendNotice(roomId: string, text: string): Promise<void> {
  await matrixClient.sendMessage(roomId, {
    msgtype: "m.notice",
    body: text,
  });
}

// ---------------------------------------------------------------------------
// Command handlers
// ---------------------------------------------------------------------------

async function handleRegister(
  roomId: string,
  senderId: string,
  args: string[]
): Promise<void> {
  if (args.length < 1) {
    await sendNotice(roomId, "Usage: !register <cursor_api_key>");
    return;
  }
  const apiKey = args[0];

  try {
    await apiRequest("GET", "/agents", undefined, apiKey);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    await sendNotice(roomId, `API key validation failed: ${msg}`);
    return;
  }

  const encryptedKey = encrypt(apiKey);
  setSession(senderId, encryptedKey);
  await sendNotice(
    roomId,
    "Session registered. Your key is encrypted and will expire in 1 hour."
  );
}

async function handleRenew(
  roomId: string,
  senderId: string,
  args: string[]
): Promise<void> {
  if (args.length < 1) {
    await sendNotice(roomId, "Usage: !renew <cursor_api_key>");
    return;
  }
  const apiKey = args[0];

  try {
    await apiRequest("GET", "/agents", undefined, apiKey);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    await sendNotice(roomId, `API key validation failed: ${msg}`);
    return;
  }

  const encryptedKey = encrypt(apiKey);
  setSession(senderId, encryptedKey);
  await sendNotice(
    roomId,
    "Session renewed. Your key is encrypted and will expire in 1 hour."
  );
}

async function handleStatus(
  roomId: string,
  senderId: string
): Promise<void> {
  const session = getSession(senderId);
  if (!session) {
    await sendNotice(
      roomId,
      "No active session. Use !register <cursor_api_key> to start one."
    );
    return;
  }
  const remainingMs = session.expiresAt - Date.now();
  const remainingMin = Math.ceil(remainingMs / 60_000);
  await sendNotice(
    roomId,
    `Session active. Expires in approximately ${remainingMin} minute(s).`
  );
}

async function handleLaunchAgent(
  roomId: string,
  senderId: string,
  args: string[]
): Promise<void> {
  if (args.length < 2) {
    await sendNotice(
      roomId,
      'Usage: !launch_agent <prompt> <owner/repo> [ref]\n' +
        'Example: !launch_agent "Fix the login bug" octocat/Hello-World main'
    );
    return;
  }

  const session = getSession(senderId);
  if (!session) {
    await sendNotice(roomId, "No active session. Please !register first.");
    return;
  }

  const prompt = args[0];
  const repo = args[1];
  const ref = args[2] ?? "main";

  const apiKey = decrypt(session.encryptedKey);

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

  try {
    const result = (await apiRequest(
      "POST",
      "/agents",
      payload,
      apiKey
    )) as Record<string, unknown>;
    const agentId = String(result.id ?? result.agentId ?? "unknown");
    const viewUrl = result.viewUrl ?? result.url ?? "(no URL returned)";

    agentTracker.set(agentId, { user: senderId, roomId });

    await sendNotice(
      roomId,
      `Agent launched.\n  ID: ${agentId}\n  View: ${viewUrl}`
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    await sendNotice(roomId, `Failed to launch agent: ${msg}`);
  }
}

async function handleAgentStatus(
  roomId: string,
  senderId: string,
  args: string[]
): Promise<void> {
  if (args.length < 1) {
    await sendNotice(roomId, "Usage: !agent_status <agent_id>");
    return;
  }

  const session = getSession(senderId);
  if (!session) {
    await sendNotice(roomId, "No active session. Please !register first.");
    return;
  }

  const agentId = args[0];
  const apiKey = decrypt(session.encryptedKey);

  try {
    const result = (await apiRequest(
      "GET",
      `/agents/${agentId}`,
      undefined,
      apiKey
    )) as Record<string, unknown>;

    const status = result.status ?? "unknown";
    const summary = result.summary ?? "(no summary available)";
    await sendNotice(
      roomId,
      `Agent ${agentId}\n  Status: ${status}\n  Summary: ${summary}`
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    await sendNotice(roomId, `Failed to fetch agent status: ${msg}`);
  }
}

async function handleHelp(roomId: string): Promise<void> {
  const helpText = [
    "Available commands:",
    "",
    "  !register <cursor_api_key>",
    "    Register your Cursor API key (encrypted, expires in 1 h).",
    "",
    "  !renew <cursor_api_key>",
    "    Renew or replace your API key session.",
    "",
    "  !status",
    "    Check whether your session is active.",
    "",
    '  !launch_agent <prompt> <owner/repo> [ref]',
    '    Launch a Cursor agent. The ref defaults to "main".',
    '    Example: !launch_agent "Fix the login bug" octocat/Hello-World main',
    "",
    "  !agent_status <agent_id>",
    "    Query the current status of a running agent.",
    "",
    "  !help",
    "    Show this help text.",
  ].join("\n");
  await sendNotice(roomId, helpText);
}

// ---------------------------------------------------------------------------
// Message event handler
// ---------------------------------------------------------------------------

async function onRoomMessage(
  roomId: string,
  event: Record<string, unknown>
): Promise<void> {
  const content = event.content as Record<string, unknown> | undefined;
  if (!content) return;

  if (content.msgtype !== "m.text") return;

  const body = String(content.body ?? "").trim();
  if (!body.startsWith("!")) return;

  const senderId = String(event.sender ?? "");
  if (!senderId) return;

  const parts = parseCommandLine(body);
  const command = parts[0].toLowerCase();
  const args = parts.slice(1);

  try {
    switch (command) {
      case "!register":
        await handleRegister(roomId, senderId, args);
        break;
      case "!renew":
        await handleRenew(roomId, senderId, args);
        break;
      case "!status":
        await handleStatus(roomId, senderId);
        break;
      case "!launch_agent":
        await handleLaunchAgent(roomId, senderId, args);
        break;
      case "!agent_status":
        await handleAgentStatus(roomId, senderId, args);
        break;
      case "!help":
        await handleHelp(roomId);
        break;
      default:
        await sendNotice(
          roomId,
          `Unknown command: ${command}. Type !help for a list of commands.`
        );
    }
  } catch (err) {
    console.error("Unhandled error processing command:", err);
    await sendNotice(roomId, "An internal error occurred. Please try again.");
  }
}

/**
 * Splits a command string respecting double-quoted segments so that prompts
 * containing spaces can be passed as a single argument.
 */
function parseCommandLine(input: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let inQuotes = false;

  for (const ch of input) {
    if (ch === '"') {
      inQuotes = !inQuotes;
      continue;
    }
    if (ch === " " && !inQuotes) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (current.length > 0) tokens.push(current);
  return tokens;
}

// ---------------------------------------------------------------------------
// Webhook server (Express)
// ---------------------------------------------------------------------------

const app = express();

app.use(bodyParser.json({ verify: storeRawBody }));

function storeRawBody(
  req: Request,
  _res: Response,
  buf: Buffer,
  _encoding: string
): void {
  (req as Request & { rawBody?: Buffer }).rawBody = buf;
}

app.post("/webhook", async (req: Request, res: Response) => {
  try {
    const signature = req.headers["x-webhook-signature"] as string | undefined;
    const webhookId = req.headers["x-webhook-id"] as string | undefined;
    const webhookEvent = req.headers["x-webhook-event"] as string | undefined;

    if (!signature) {
      res.status(401).json({ error: "Missing signature" });
      return;
    }

    const rawBody = (req as Request & { rawBody?: Buffer }).rawBody;
    if (!rawBody) {
      res.status(400).json({ error: "Missing body" });
      return;
    }

    const expected = crypto
      .createHmac("sha256", WEBHOOK_SECRET)
      .update(rawBody)
      .digest("hex");

    if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
      res.status(401).json({ error: "Invalid signature" });
      return;
    }

    const body = req.body as Record<string, unknown>;
    const agentId = String(body.agentId ?? body.id ?? "");
    const status = String(body.status ?? "unknown");

    console.log(
      `Webhook received -- event=${webhookEvent ?? "n/a"} id=${webhookId ?? "n/a"} ` +
        `agentId=${agentId} status=${status}`
    );

    const tracking = agentTracker.get(agentId);
    if (tracking) {
      await sendNotice(
        tracking.roomId,
        `Agent ${agentId} status changed to ${status}.`
      );

      if (status === "FINISHED" || status === "ERROR") {
        agentTracker.delete(agentId);
      }
    }

    res.status(200).json({ ok: true });
  } catch (err) {
    console.error("Webhook processing error:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/health", (_req: Request, res: Response) => {
  res.json({ status: "ok" });
});

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  app.listen(PORT, () => {
    console.log(`Webhook server listening on port ${PORT}`);
  });

  matrixClient.on("room.message", onRoomMessage);

  await matrixClient.start();
  console.log("Matrix bot started");
}

main().catch((err) => {
  console.error("Fatal error during startup:", err);
  process.exit(1);
});
