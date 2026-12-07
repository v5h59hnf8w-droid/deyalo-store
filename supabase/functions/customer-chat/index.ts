
import { createClient } from "npm:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const SERVICE_ROLE_KEY =
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";

const ALLOWED_ORIGINS = (
  Deno.env.get("ALLOWED_ORIGINS") ?? "https://deyalo.co"
)
  .split(",")
  .map((value) => value.trim())
  .filter(Boolean);

const MAX_BODY_BYTES = 16_000;
const MAX_MESSAGE_LENGTH = 10_000;
const encoder = new TextEncoder();

const db = createClient(SUPABASE_URL, SERVICE_ROLE_KEY, {
  auth: {
    persistSession: false,
    autoRefreshToken: false,
  },
});

function json(
  data: unknown,
  status: number,
  origin = "",
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Vary": "Origin",
      ...(origin
        ? { "Access-Control-Allow-Origin": origin }
        : {}),
    },
  });
}

function cleanText(value: unknown, max: number): string {
  return typeof value === "string"
    ? value.trim().slice(0, max)
    : "";
}

function validPhone(value: string): boolean {
  const digits = value.replace(/[^\d]/g, "");
  return digits.length >= 8 && digits.length <= 15;
}

function createToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));

  return Array.from(bytes, (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(value),
  );

  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

function validToken(value: unknown): value is string {
  return typeof value === "string" &&
    /^[a-f0-9]{64}$/.test(value);
}

function getClientKey(req: Request): string {
  const ip =
    req.headers.get("x-real-ip") ??
    req.headers.get("cf-connecting-ip") ??
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    "unknown-client";

  return ip;
}

async function checkRateLimit(
  bucket: string,
  maxRequests: number,
  windowSeconds: number,
): Promise<boolean> {
  const bucketHash = await sha256(bucket);

  const { data, error } = await db.rpc(
    "consume_customer_care_rate_limit",
    {
      p_bucket_key: bucketHash,
      p_max_requests: maxRequests,
      p_window_seconds: windowSeconds,
    },
  );

  if (error) {
    // Fail closed: do not allow requests if protection is unavailable.
    console.error("Rate limit check failed", error.code);
    throw new Error("RATE_LIMIT_UNAVAILABLE");
  }

  return data === true;
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin") ?? "";

  if (!origin || !ALLOWED_ORIGINS.includes(origin)) {
    return json({ error: "Origin not allowed" }, 403);
  }

  if (req.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Access-Control-Allow-Headers": "content-type",
        "Access-Control-Max-Age": "86400",
        "Vary": "Origin",
      },
    });
  }

  if (req.method !== "POST") {
    return json({ error: "Method not allowed" }, 405, origin);
  }

  if (!SUPABASE_URL || !SERVICE_ROLE_KEY) {
    return json(
      { error: "Server configuration error" },
      500,
      origin,
    );
  }

  if (
    !req.headers.get("content-type")?.includes("application/json")
  ) {
    return json(
      { error: "Content-Type must be application/json" },
      415,
      origin,
    );
  }

  const contentLength = Number(
    req.headers.get("content-length") ?? "0",
  );

  if (contentLength > MAX_BODY_BYTES) {
    return json({ error: "Request too large" }, 413, origin);
  }

  let input: Record<string, unknown>;

  try {
    const raw = await req.text();

    if (encoder.encode(raw).byteLength > MAX_BODY_BYTES) {
      return json({ error: "Request too large" }, 413, origin);
    }

    const parsed = JSON.parse(raw);

    if (
      !parsed ||
      typeof parsed !== "object" ||
      Array.isArray(parsed)
    ) {
      throw new Error("Invalid JSON object");
    }

    input = parsed as Record<string, unknown>;
  } catch {
    return json({ error: "Invalid request body" }, 400, origin);
  }

  const clientKey = getClientKey(req);

  // Create a new guest conversation
  if (input.action === "start") {
    const customerName = cleanText(input.customer_name, 100);
    const customerPhone = cleanText(input.customer_phone, 30);
    const message = cleanText(input.message, MAX_MESSAGE_LENGTH);

    if (
      customerName.length < 2 ||
      !validPhone(customerPhone) ||
      !message
    ) {
      return json(
        {
          error: "Name, valid phone, and first message are required",
        },
        400,
        origin,
      );
    }

    try {
      const allowed = await checkRateLimit(
        `start:${clientKey}`,
        5,
        600,
      );

      if (!allowed) {
        return json(
          { error: "Too many attempts. Please try again later." },
          429,
          origin,
        );
      }

      const token = createToken();
      const tokenHash = await sha256(token);
      const now = new Date().toISOString();

      const { data: conversation, error: createError } = await db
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
        .select(
          "id, customer_name, status, created_at, last_message_at",
        )
        .single();

      if (createError || !conversation) {
        console.error("Conversation creation failed", createError?.code);

        return json(
          { error: "Could not start conversation" },
          500,
          origin,
        );
      }

      const { error: messageError } = await db
        .from("customer_care_messages")
        .insert({
          conversation_id: conversation.id,
          sender_type: "customer",
          body: message,
          created_by: null,
        });

      if (messageError) {
        const { error: deleteError } = await db
          .from("customer_care_conversations")
          .delete()
          .eq("id", conversation.id);

        if (deleteError) {
          console.error("Conversation cleanup failed", deleteError.code);
        }

        console.error("First message failed", messageError.code);

        return json(
          { error: "Could not save first message" },
          500,
          origin,
        );
      }

      return json(
        { conversation, token },
        201,
        origin,
      );
    } catch (error) {
      console.error(
        "Start operation failed",
        error instanceof Error ? error.message : "unknown",
      );

      return json(
        { error: "Chat service temporarily unavailable" },
        503,
        origin,
      );
    }
  }

  // Send a message or retrieve history using the private token
  if (
    input.action === "send" ||
    input.action === "history"
  ) {
    if (!validToken(input.token)) {
      return json(
        { error: "Invalid conversation credentials" },
        401,
        origin,
      );
    }

    try {
      const tokenHash = await sha256(input.token);

      const allowed = await checkRateLimit(
        `conversation:${tokenHash}`,
        40,
        600,
      );

      if (!allowed) {
        return json(
          { error: "Too many requests. Please try again later." },
          429,
          origin,
        );
      }

      const { data: conversation, error: lookupError } = await db
        .from("customer_care_conversations")
        .select(
          "id, customer_name, status, created_at, last_message_at",
        )
        .eq("customer_access_token_hash", tokenHash)
        .maybeSingle();

      if (lookupError || !conversation) {
        return json(
          { error: "Conversation not found" },
          404,
          origin,
        );
      }

      if (input.action === "send") {
        const message = cleanText(
          input.message,
          MAX_MESSAGE_LENGTH,
        );

        if (!message) {
          return json(
            { error: "Message is required" },
            400,
            origin,
          );
        }

        if (conversation.status === "resolved") {
          return json(
            { error: "This conversation is closed" },
            409,
            origin,
          );
        }

        const now = new Date().toISOString();

        const { error: insertError } = await db
          .from("customer_care_messages")
          .insert({
            conversation_id: conversation.id,
            sender_type: "customer",
            body: message,
            created_by: null,
          });

        if (insertError) {
          console.error("Message insert failed", insertError.code);

          return json(
            { error: "Could not send message" },
            500,
            origin,
          );
        }

        const { error: updateError } = await db
          .from("customer_care_conversations")
          .update({
            last_message_at: now,
            updated_at: now,
          })
          .eq("id", conversation.id);

        if (updateError) {
          console.error("Timestamp update failed", updateError.code);
        }

        return json(
          { ok: true, sent_at: now },
          200,
          origin,
        );
      }

      const { data: messages, error: historyError } = await db
        .from("customer_care_messages")
        .select("id, sender_type, body, created_at")
        .eq("conversation_id", conversation.id)
        .order("created_at", { ascending: true })
        .limit(500);

      if (historyError) {
        console.error("History query failed", historyError.code);

        return json(
          { error: "Could not load conversation" },
          500,
          origin,
        );
      }

      return json(
        {
          conversation,
          messages: messages ?? [],
        },
        200,
        origin,
      );
    } catch (error) {
      console.error(
        "Conversation operation failed",
        error instanceof Error ? error.message : "unknown",
      );

      return json(
        { error: "Chat service temporarily unavailable" },
        503,
        origin,
      );
    }
  }

  return json({ error: "Unknown action" }, 400, origin);
});
