import { createClient, SupabaseClient } from "npm:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const ALLOWED_ORIGINS = (Deno.env.get("ALLOWED_ORIGINS") ?? "https://deyalo.co,https://www.deyalo.co")
  .split(",").map((v) => v.trim()).filter(Boolean);

const MAX_BODY_BYTES = 16_000;
const MAX_MESSAGE_LENGTH = 10_000;
const encoder = new TextEncoder();
let db: SupabaseClient | null = null;

function getDb(): SupabaseClient {
  if (!SUPABASE_URL || !SERVICE_ROLE_KEY) throw new Error("SERVER_CONFIGURATION_ERROR");
  if (!db) db = createClient(SUPABASE_URL, SERVICE_ROLE_KEY, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  return db;
}

function json(data: unknown, status: number, origin: string): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Vary": "Origin",
      "Access-Control-Allow-Origin": origin,
    },
  });
}

function cleanText(value: unknown, max: number): string {
  if (typeof value !== "string") return "";
  const result = value.trim();
  return result.length <= max ? result : "";
}

function validPhone(value: string): boolean {
  const digits = value.replace(/[^\d]/g, "");
  return digits.length >= 8 && digits.length <= 15;
}

function normalizePhone(value: string): string {
  return value.replace(/[^\d]/g, "");
}

function createToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function validToken(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

function getClientKey(req: Request): string {
  return req.headers.get("cf-connecting-ip") ??
    req.headers.get("x-real-ip") ??
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    "unknown-client";
}

async function checkRateLimit(bucket: string, maxRequests: number, windowSeconds: number): Promise<boolean> {
  const bucketHash = await sha256(bucket);
  const { data, error } = await getDb().rpc("consume_customer_care_rate_limit", {
    p_bucket_key: bucketHash,
    p_max_requests: maxRequests,
    p_window_seconds: windowSeconds,
  });
  if (error) {
    console.error("Rate-limit check failed", error.code);
    throw new Error("RATE_LIMIT_UNAVAILABLE");
  }
  return data === true;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "unknown";
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin") ?? "";
  if (!origin || !ALLOWED_ORIGINS.includes(origin)) {
    return new Response("Origin not allowed", { status: 403 });
  }

  if (req.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Access-Control-Allow-Headers": "authorization, apikey, x-client-info, content-type, x-supabase-api-version",
        "Access-Control-Max-Age": "86400",
        "Vary": "Origin",
      },
    });
  }

  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405, origin);
  if (!SUPABASE_URL || !SERVICE_ROLE_KEY) return json({ error: "Server configuration error" }, 500, origin);
  if (!(req.headers.get("content-type") ?? "").toLowerCase().includes("application/json")) {
    return json({ error: "Content-Type must be application/json" }, 415, origin);
  }

  const contentLength = Number(req.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    return json({ error: "Request too large" }, 413, origin);
  }

  let input: Record<string, unknown>;
  try {
    const raw = await req.text();
    if (encoder.encode(raw).byteLength > MAX_BODY_BYTES) return json({ error: "Request too large" }, 413, origin);
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Invalid JSON");
    input = parsed as Record<string, unknown>;
  } catch {
    return json({ error: "Invalid request body" }, 400, origin);
  }

  const clientKey = getClientKey(req);

  if (input.action === "start") {
    const customerName = cleanText(input.customer_name, 100);
    const customerPhone = cleanText(input.customer_phone, 30);
    const message = cleanText(input.message, MAX_MESSAGE_LENGTH);
    if (customerName.length < 2 || !validPhone(customerPhone) || !message) {
      return json({ error: "Enter your name, a valid phone number, and a message." }, 400, origin);
    }

    try {
      if (!await checkRateLimit(`start-ip:${clientKey}`, 5, 600)) {
        return json({ error: "Too many attempts. Please try again later." }, 429, origin);
      }
      const phoneKey = normalizePhone(customerPhone);
      if (!await checkRateLimit(`start-phone:${phoneKey}`, 3, 3600)) {
        return json({ error: "Too many attempts for this phone number. Try again later." }, 429, origin);
      }

      const client = getDb();
      const token = createToken();
      const tokenHash = await sha256(token);
      const now = new Date().toISOString();

      const { data: conversation, error: createError } = await client
        .from("customer_care_conversations")
        .insert({
          customer_name: customerName,
          customer_phone: customerPhone,
          channel: "website",
          status: "open",
          subject: "محادثة من الموقع",
          customer_access_token_hash: tokenHash,
          last_message_at: now,
        })
        .select("id, customer_name, status, created_at, last_message_at")
        .single();

      if (createError || !conversation) {
        console.error("Conversation creation failed", createError?.code);
        return json({ error: "Could not start conversation." }, 500, origin);
      }

      const { error: messageError } = await client.from("customer_care_messages").insert({
        conversation_id: conversation.id,
        sender_type: "customer",
        body: message,
        created_by: null,
      });

      if (messageError) {
        const { error: cleanupError } = await client
          .from("customer_care_conversations").delete().eq("id", conversation.id);
        if (cleanupError) console.error("Conversation cleanup failed", cleanupError.code);
        console.error("First message insert failed", messageError.code);
        return json({ error: "Could not save the first message." }, 500, origin);
      }

      return json({ conversation, token }, 201, origin);
    } catch (error) {
      console.error("Start operation failed", errorMessage(error));
      return json({ error: "Chat service temporarily unavailable." }, 503, origin);
    }
  }

  if (input.action === "send" || input.action === "history") {
    if (!validToken(input.token)) return json({ error: "Invalid conversation credentials." }, 401, origin);

    try {
      const client = getDb();
      const tokenHash = await sha256(input.token);
      if (!await checkRateLimit(`conversation:${tokenHash}`, 40, 600)) {
        return json({ error: "Too many requests. Please try again later." }, 429, origin);
      }

      const { data: conversation, error: lookupError } = await client
        .from("customer_care_conversations")
        .select("id, customer_name, status, created_at, last_message_at")
        .eq("customer_access_token_hash", tokenHash)
        .maybeSingle();

      if (lookupError || !conversation) return json({ error: "Conversation not found." }, 404, origin);

      if (input.action === "send") {
        const message = cleanText(input.message, MAX_MESSAGE_LENGTH);
        if (!message) return json({ error: "Enter a message of up to 10,000 characters." }, 400, origin);
        if (conversation.status === "resolved") return json({ error: "This conversation is closed." }, 409, origin);

        const now = new Date().toISOString();
        const { error: insertError } = await client.from("customer_care_messages").insert({
          conversation_id: conversation.id,
          sender_type: "customer",
          body: message,
          created_by: null,
        });
        if (insertError) {
          console.error("Message insert failed", insertError.code);
          return json({ error: "Could not send message." }, 500, origin);
        }

        const { error: updateError } = await client
          .from("customer_care_conversations")
          .update({ last_message_at: now, updated_at: now })
          .eq("id", conversation.id);
        if (updateError) console.error("Conversation timestamp update failed", updateError.code);

        return json({ ok: true, sent_at: now }, 200, origin);
      }

      const { data: messages, error: historyError } = await client
        .from("customer_care_messages")
        .select("id, sender_type, body, created_at")
        .eq("conversation_id", conversation.id)
        .order("created_at", { ascending: true })
        .limit(500);

      if (historyError) {
        console.error("History query failed", historyError.code);
        return json({ error: "Could not load conversation." }, 500, origin);
      }
      return json({ conversation, messages: messages ?? [] }, 200, origin);
    } catch (error) {
      console.error("Conversation operation failed", errorMessage(error));
      return json({ error: "Chat service temporarily unavailable." }, 503, origin);
    }
  }

  return json({ error: "Unknown action." }, 400, origin);
});
