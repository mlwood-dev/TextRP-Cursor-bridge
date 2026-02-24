import axios, { Method } from "axios";
import bodyParser from "body-parser";
import crypto from "crypto";
import dotenv from "dotenv";
import express, { Request, Response } from "express";
import {
    AutojoinRoomsMixin,
    LogLevel,
    LogService,
    MatrixClient,
    RustSdkCryptoStorageProvider,
    RustSdkCryptoStoreType,
    SimpleFsStorageProvider,
} from "matrix-bot-sdk";

dotenv.config();

type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

interface UserSession {
    encryptedApiKey: string;
    expiresAt: number;
    timeout: NodeJS.Timeout;
}

interface AgentTracking {
    user: string;
    roomId: string;
}

interface RawBodyRequest extends Request {
    rawBody?: Buffer;
}

const SESSION_TTL_MS = 60 * 60 * 1000;
const CURSOR_API_BASE_URL = (process.env.CURSOR_API_BASE_URL ?? "https://api.cursor.com/v0").replace(/\/+$/, "");
const PORT = Number.parseInt(process.env.PORT ?? "3000", 10);
const MATRIX_HOMESERVER_URL = requireEnv("MATRIX_HOMESERVER_URL");
const MATRIX_ACCESS_TOKEN = requireEnv("MATRIX_ACCESS_TOKEN");
const WEBHOOK_URL = requireEnv("WEBHOOK_URL");
const WEBHOOK_SECRET = getOrCreateSecret("WEBHOOK_SECRET", 32);
const ENCRYPTION_SECRET = getOrCreateSecret("ENCRYPTION_SECRET", 64);
const MATRIX_ENABLE_E2EE = (process.env.MATRIX_ENABLE_E2EE ?? "false").toLowerCase() === "true";

const ENCRYPTION_KEY = crypto.createHash("sha256").update(`enc:${ENCRYPTION_SECRET}`).digest();
const ENCRYPTION_MAC_KEY = crypto.createHash("sha256").update(`mac:${ENCRYPTION_SECRET}`).digest();

const userSessions = new Map<string, UserSession>();
const trackedAgents = new Map<string, AgentTracking>();

const HELP_TEXT = [
    "Available commands:",
    "!register <cursor_api_key> - Validate and store API key for 1 hour.",
    "!renew <cursor_api_key> - Renew or replace your existing session.",
    "!status - Check whether your session is active.",
    "!launch_agent <prompt> <repo> [ref] - Launch a Cursor cloud agent.",
    "!agent_status <agent_id> - Check the status/summary for an agent.",
    "!help - Show this help message.",
    "",
    "Examples:",
    "!register csk_live_your_key_here",
    '!launch_agent "Fix failing tests and open a PR" owner/repo main',
    "!agent_status agt_123456",
].join("\n");

function requireEnv(name: string): string {
    const value = process.env[name]?.trim();
    if (!value) {
        throw new Error(`Missing required environment variable: ${name}`);
    }
    return value;
}

function getOrCreateSecret(name: string, bytes: number): string {
    const configured = process.env[name]?.trim();
    if (configured) {
        return configured;
    }

    const generated = crypto.randomBytes(bytes).toString("hex");
    console.warn(`${name} is not set. Generated an ephemeral secret for this process.`);
    return generated;
}

function toBase64BasicAuth(apiKey: string): string {
    return Buffer.from(`${apiKey}:`).toString("base64");
}

async function apiRequest<T = unknown>(method: HttpMethod, endpoint: string, data: unknown, apiKey: string): Promise<T> {
    const normalizedEndpoint = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
    const url = `${CURSOR_API_BASE_URL}${normalizedEndpoint}`;

    const response = await axios.request<T>({
        method: method as Method,
        url,
        data: data ?? undefined,
        headers: {
            Authorization: `Basic ${toBase64BasicAuth(apiKey)}`,
            "Content-Type": "application/json",
        },
        timeout: 20_000,
    });

    return response.data;
}

async function validateCursorApiKey(apiKey: string): Promise<void> {
    await apiRequest("GET", "/agents", undefined, apiKey);
}

function encryptApiKey(apiKey: string): string {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv("aes-256-cbc", ENCRYPTION_KEY, iv);
    const encrypted = Buffer.concat([cipher.update(apiKey, "utf8"), cipher.final()]);
    const ivHex = iv.toString("hex");
    const encryptedHex = encrypted.toString("hex");
    const mac = crypto.createHmac("sha256", ENCRYPTION_MAC_KEY).update(`${ivHex}:${encryptedHex}`).digest("hex");

    return `${ivHex}:${encryptedHex}:${mac}`;
}

function decryptApiKey(serialized: string): string {
    const [ivHex, encryptedHex, macHex] = serialized.split(":");
    if (!ivHex || !encryptedHex || !macHex) {
        throw new Error("Invalid encrypted API key format");
    }

    const expectedMac = crypto.createHmac("sha256", ENCRYPTION_MAC_KEY).update(`${ivHex}:${encryptedHex}`).digest("hex");
    if (!timingSafeEqualHex(expectedMac, macHex)) {
        throw new Error("Encrypted API key integrity check failed");
    }

    const iv = Buffer.from(ivHex, "hex");
    const encrypted = Buffer.from(encryptedHex, "hex");
    const decipher = crypto.createDecipheriv("aes-256-cbc", ENCRYPTION_KEY, iv);
    const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
    return decrypted.toString("utf8");
}

function timingSafeEqualHex(expectedHex: string, providedHex: string): boolean {
    if (!isHex(expectedHex) || !isHex(providedHex)) {
        return false;
    }

    const expected = Buffer.from(expectedHex, "hex");
    const provided = Buffer.from(providedHex, "hex");

    if (expected.length !== provided.length) {
        return false;
    }

    return crypto.timingSafeEqual(expected, provided);
}

function isHex(value: string): boolean {
    return /^[a-fA-F0-9]+$/.test(value) && value.length % 2 === 0;
}

function setSession(userId: string, encryptedApiKey: string): void {
    clearSession(userId);

    const expiresAt = Date.now() + SESSION_TTL_MS;
    const timeout = setTimeout(() => {
        userSessions.delete(userId);
    }, SESSION_TTL_MS);
    timeout.unref();

    userSessions.set(userId, {
        encryptedApiKey,
        expiresAt,
        timeout,
    });
}

function clearSession(userId: string): void {
    const existing = userSessions.get(userId);
    if (existing) {
        clearTimeout(existing.timeout);
        userSessions.delete(userId);
    }
}

function getActiveSession(userId: string): UserSession | undefined {
    const session = userSessions.get(userId);
    if (!session) {
        return undefined;
    }

    if (session.expiresAt <= Date.now()) {
        clearSession(userId);
        return undefined;
    }

    return session;
}

function purgeExpiredSessions(): void {
    const now = Date.now();
    for (const [userId, session] of userSessions.entries()) {
        if (session.expiresAt <= now) {
            clearSession(userId);
        }
    }
}

function formatError(error: unknown): string {
    if (axios.isAxiosError(error)) {
        const status = error.response?.status;
        const responseData = error.response?.data;
        let details = "";

        if (typeof responseData === "string") {
            details = responseData;
        } else if (responseData !== undefined) {
            details = JSON.stringify(responseData);
        } else {
            details = error.message;
        }

        if (details.length > 300) {
            details = `${details.slice(0, 300)}...`;
        }

        return status ? `Cursor API error ${status}: ${details}` : `Cursor API request failed: ${details}`;
    }

    if (error instanceof Error) {
        return error.message;
    }

    return "Unknown error";
}

function tokenizeArgs(input: string): string[] {
    const args: string[] = [];
    const pattern = /"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)'|(\S+)/g;
    let match: RegExpExecArray | null;

    while ((match = pattern.exec(input)) !== null) {
        const token = (match[1] ?? match[2] ?? match[3] ?? "").replace(/\\(["'])/g, "$1");
        if (token.length > 0) {
            args.push(token);
        }
    }

    return args;
}

function parseCommand(body: string): { command: string; args: string[] } | null {
    const trimmed = body.trim();
    if (!trimmed.startsWith("!")) {
        return null;
    }

    const firstSpace = trimmed.indexOf(" ");
    const command = (firstSpace === -1 ? trimmed.slice(1) : trimmed.slice(1, firstSpace)).toLowerCase();
    const remainder = firstSpace === -1 ? "" : trimmed.slice(firstSpace + 1).trim();
    const args = remainder ? tokenizeArgs(remainder) : [];

    return { command, args };
}

function looksLikeRepo(value: string): boolean {
    return value.includes("/") || value.startsWith("http://") || value.startsWith("https://") || value.startsWith("git@");
}

function parseLaunchArgs(args: string[]): { prompt: string; repo: string; ref: string } | null {
    if (args.length < 2) {
        return null;
    }

    let repoIndex = -1;
    for (let i = args.length - 1; i >= 0; i -= 1) {
        if (looksLikeRepo(args[i])) {
            repoIndex = i;
            break;
        }
    }

    if (repoIndex === -1) {
        repoIndex = args.length >= 3 ? args.length - 2 : args.length - 1;
    }

    if (repoIndex <= 0) {
        return null;
    }

    const prompt = args.slice(0, repoIndex).join(" ").trim();
    const repo = args[repoIndex];
    const ref = args.slice(repoIndex + 1).join(" ").trim() || "main";

    if (!prompt || !repo) {
        return null;
    }

    return { prompt, repo, ref };
}

function asRecord(value: unknown): Record<string, unknown> {
    if (typeof value === "object" && value !== null) {
        return value as Record<string, unknown>;
    }
    return {};
}

function firstString(obj: Record<string, unknown>, keys: string[]): string | undefined {
    for (const key of keys) {
        const value = obj[key];
        if (typeof value === "string" && value.trim().length > 0) {
            return value.trim();
        }
    }
    return undefined;
}

function extractFromPayload(payload: unknown, keys: string[]): string | undefined {
    const root = asRecord(payload);
    const nested = asRecord(root.data);
    return firstString(root, keys) ?? firstString(nested, keys);
}

function normalizeSignature(signature: string): string | undefined {
    const cleaned = signature.trim().replace(/^sha256=/i, "").toLowerCase();
    return isHex(cleaned) ? cleaned : undefined;
}

function computeWebhookSignature(rawBody: Buffer): string {
    return crypto.createHmac("sha256", WEBHOOK_SECRET).update(rawBody).digest("hex");
}

async function main(): Promise<void> {
    LogService.setLevel(LogLevel.INFO);

    const sessionPurgeInterval = setInterval(purgeExpiredSessions, 60_000);
    sessionPurgeInterval.unref();

    const storage = new SimpleFsStorageProvider("matrix-bot-storage.json");
    let matrixClient: MatrixClient;

    if (MATRIX_ENABLE_E2EE) {
        try {
            const cryptoStorage = new RustSdkCryptoStorageProvider("matrix-crypto-store", RustSdkCryptoStoreType.Sqlite);
            matrixClient = new MatrixClient(MATRIX_HOMESERVER_URL, MATRIX_ACCESS_TOKEN, storage, cryptoStorage);
            console.log("Matrix end-to-end encryption support enabled.");
        } catch (error) {
            console.error("Failed to initialize E2EE support. Continuing without encrypted-room crypto support.", error);
            matrixClient = new MatrixClient(MATRIX_HOMESERVER_URL, MATRIX_ACCESS_TOKEN, storage);
        }
    } else {
        matrixClient = new MatrixClient(MATRIX_HOMESERVER_URL, MATRIX_ACCESS_TOKEN, storage);
    }

    AutojoinRoomsMixin.setupOnClient(matrixClient);
    const botUserId = await matrixClient.getUserId();

    const sendNoticeSafe = async (roomId: string, text: string): Promise<void> => {
        try {
            await matrixClient.sendNotice(roomId, text);
        } catch (error) {
            console.error(`Failed to send Matrix message to room ${roomId}`, error);
        }
    };

    matrixClient.on("room.message", async (roomId: string, event: Record<string, unknown>) => {
        try {
            const sender = typeof event.sender === "string" ? event.sender : "";
            if (!sender || sender === botUserId) {
                return;
            }

            const content = asRecord(event.content);
            const msgType = typeof content.msgtype === "string" ? content.msgtype : "";
            const body = typeof content.body === "string" ? content.body : "";

            if (msgType !== "m.text" || !body.startsWith("!")) {
                return;
            }

            const parsed = parseCommand(body);
            if (!parsed) {
                return;
            }

            const { command, args } = parsed;

            switch (command) {
                case "register":
                case "renew": {
                    if (args.length !== 1) {
                        await sendNoticeSafe(roomId, `Usage: !${command} <cursor_api_key>`);
                        return;
                    }

                    const apiKey = args[0].trim();
                    if (!apiKey) {
                        await sendNoticeSafe(roomId, `Usage: !${command} <cursor_api_key>`);
                        return;
                    }

                    try {
                        await validateCursorApiKey(apiKey);
                        const encrypted = encryptApiKey(apiKey);
                        setSession(sender, encrypted);
                        await sendNoticeSafe(roomId, "API key validated. Session is active for 60 minutes.");
                    } catch (error) {
                        console.error("API key registration failed", error);
                        await sendNoticeSafe(roomId, `Could not validate API key. ${formatError(error)}`);
                    }
                    return;
                }

                case "status": {
                    const session = getActiveSession(sender);
                    if (!session) {
                        await sendNoticeSafe(roomId, "No active session. Use !register <cursor_api_key>.");
                        return;
                    }

                    const minutesRemaining = Math.max(1, Math.ceil((session.expiresAt - Date.now()) / 60_000));
                    await sendNoticeSafe(roomId, `Session is active. Expires in about ${minutesRemaining} minute(s).`);
                    return;
                }

                case "launch_agent": {
                    const session = getActiveSession(sender);
                    if (!session) {
                        await sendNoticeSafe(roomId, "Session expired or missing. Use !register or !renew first.");
                        return;
                    }

                    const parsedArgs = parseLaunchArgs(args);
                    if (!parsedArgs) {
                        await sendNoticeSafe(roomId, 'Usage: !launch_agent "<prompt>" <repo> [ref]');
                        return;
                    }

                    const { prompt, repo, ref } = parsedArgs;

                    let apiKey = "";
                    try {
                        apiKey = decryptApiKey(session.encryptedApiKey);
                    } catch (error) {
                        clearSession(sender);
                        await sendNoticeSafe(roomId, "Session data is invalid. Please run !renew <cursor_api_key>.");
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

                    try {
                        const result = await apiRequest("POST", "/agents", payload, apiKey);
                        const agentId = extractFromPayload(result, ["id", "agentId", "agent_id"]);
                        const viewUrl =
                            extractFromPayload(result, ["viewUrl", "url", "agentUrl", "htmlUrl"]) ??
                            (agentId ? `https://cursor.com/agents/${agentId}` : undefined);

                        if (!agentId) {
                            await sendNoticeSafe(roomId, "Agent launch request was sent, but no agent ID was returned.");
                            return;
                        }

                        trackedAgents.set(agentId, { user: sender, roomId });

                        await sendNoticeSafe(
                            roomId,
                            [
                                `Agent launched successfully.`,
                                `Agent ID: ${agentId}`,
                                viewUrl ? `View: ${viewUrl}` : "",
                            ]
                                .filter(Boolean)
                                .join("\n"),
                        );
                    } catch (error) {
                        console.error("Agent launch failed", error);
                        await sendNoticeSafe(roomId, `Failed to launch agent. ${formatError(error)}`);
                    } finally {
                        apiKey = "";
                    }
                    return;
                }

                case "agent_status": {
                    if (args.length !== 1) {
                        await sendNoticeSafe(roomId, "Usage: !agent_status <agent_id>");
                        return;
                    }

                    const session = getActiveSession(sender);
                    if (!session) {
                        await sendNoticeSafe(roomId, "Session expired or missing. Use !register or !renew first.");
                        return;
                    }

                    const agentId = args[0].trim();
                    if (!agentId) {
                        await sendNoticeSafe(roomId, "Usage: !agent_status <agent_id>");
                        return;
                    }

                    let apiKey = "";
                    try {
                        apiKey = decryptApiKey(session.encryptedApiKey);
                    } catch (error) {
                        clearSession(sender);
                        await sendNoticeSafe(roomId, "Session data is invalid. Please run !renew <cursor_api_key>.");
                        return;
                    }

                    try {
                        const result = await apiRequest("GET", `/agents/${encodeURIComponent(agentId)}`, undefined, apiKey);
                        const status = extractFromPayload(result, ["status", "state"]) ?? "UNKNOWN";
                        const summary = extractFromPayload(result, ["summary", "resultSummary", "message"]) ?? "No summary available yet.";
                        await sendNoticeSafe(roomId, `Agent ${agentId}\nStatus: ${status}\nSummary: ${summary}`);
                    } catch (error) {
                        console.error("Agent status lookup failed", error);
                        await sendNoticeSafe(roomId, `Failed to get agent status. ${formatError(error)}`);
                    } finally {
                        apiKey = "";
                    }
                    return;
                }

                case "help": {
                    await sendNoticeSafe(roomId, HELP_TEXT);
                    return;
                }

                default: {
                    await sendNoticeSafe(roomId, `Unknown command: !${command}\nUse !help to list available commands.`);
                }
            }
        } catch (error) {
            console.error("Unhandled room.message error", error);
            await sendNoticeSafe(roomId, "An internal error occurred while processing your command.");
        }
    });

    const app = express();
    app.use(
        bodyParser.json({
            limit: "1mb",
            verify: (req, _res, buf) => {
                (req as RawBodyRequest).rawBody = Buffer.from(buf);
            },
        }),
    );

    app.get("/healthz", (_req: Request, res: Response) => {
        res.status(200).json({ ok: true });
    });

    app.post("/webhook", async (req: RawBodyRequest, res: Response) => {
        try {
            const signatureHeader = req.header("x-webhook-signature");
            const webhookId = req.header("x-webhook-id") ?? "unknown";
            const webhookEvent = req.header("x-webhook-event") ?? "unknown";

            if (!signatureHeader || !req.rawBody) {
                res.status(400).json({ error: "Missing webhook signature or body" });
                return;
            }

            const providedSignature = normalizeSignature(signatureHeader);
            const expectedSignature = computeWebhookSignature(req.rawBody);

            if (!providedSignature || !timingSafeEqualHex(expectedSignature, providedSignature)) {
                console.warn(`Rejected webhook ${webhookId}: signature mismatch`);
                res.status(401).json({ error: "Invalid signature" });
                return;
            }

            const payload = asRecord(req.body);
            const agentId = firstString(payload, ["agentId", "agent_id", "id"]);
            const status = firstString(payload, ["status", "state"]) ?? webhookEvent;
            const summary = firstString(payload, ["summary", "message"]);

            if (!agentId) {
                res.status(200).json({ ok: true });
                return;
            }

            const tracking = trackedAgents.get(agentId);
            if (tracking) {
                const message = [
                    `Agent ${agentId} status changed to ${status}.`,
                    summary ? `Summary: ${summary}` : "",
                ]
                    .filter(Boolean)
                    .join("\n");
                await sendNoticeSafe(tracking.roomId, message);
            }

            const finalStatuses = new Set(["FINISHED", "ERROR", "FAILED", "CANCELLED"]);
            if (finalStatuses.has(status.toUpperCase())) {
                trackedAgents.delete(agentId);
            }

            res.status(200).json({ ok: true });
        } catch (error) {
            console.error("Webhook handler failed", error);
            res.status(500).json({ error: "Internal server error" });
        }
    });

    app.listen(PORT, () => {
        console.log(`Webhook server listening on port ${PORT}`);
    });

    await matrixClient.start();
    console.log(`Matrix bot started as ${botUserId}`);
    console.log("For production deployment, run this process under PM2 or another supervisor.");
}

main().catch((error) => {
    console.error("Fatal startup error", error);
    process.exit(1);
});
