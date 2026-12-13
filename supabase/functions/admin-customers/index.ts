
import { createClient } from "npm:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const SUPABASE_ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY") ?? "";
const SUPABASE_SERVICE_ROLE_KEY =
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";

const ALLOWED_ORIGINS = (
  Deno.env.get("ALLOWED_ORIGINS") ??
  "https://deyalo.co,https://www.deyalo.co"
)
  .split(",")
  .map((value) => value.trim())
  .filter(Boolean);

const PAGE_SIZE = 200;
const MAX_PAGE = 20;

function response(
  data: unknown,
  status: number,
  origin: string,
): Response {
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

function getBearerToken(req: Request): string | null {
  const value = req.headers.get("authorization") ?? "";
  const match = value.match(/^Bearer\s+(.+)$/i);
  return match?.[1] ?? null;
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
        "Access-Control-Allow-Headers":
          "authorization, apikey, x-client-info, content-type, x-supabase-api-version",
        "Access-Control-Max-Age": "86400",
        "Vary": "Origin",
      },
    });
  }

  if (req.method !== "POST") {
    return response({ error: "Method not allowed" }, 405, origin);
  }

  if (
    !SUPABASE_URL ||
    !SUPABASE_ANON_KEY ||
    !SUPABASE_SERVICE_ROLE_KEY
  ) {
    return response({ error: "Server configuration error" }, 500, origin);
  }

  const token = getBearerToken(req);

  if (!token) {
    return response({ error: "Authentication required" }, 401, origin);
  }

  let page = 1;

  try {
    const input = await req.json();

    if (input?.page !== undefined) {
      page = Number(input.page);
    }
  } catch {
    return response({ error: "Invalid JSON body" }, 400, origin);
  }

  if (!Number.isInteger(page) || page < 1 || page > MAX_PAGE) {
    return response(
      { error: `Page must be between 1 and ${MAX_PAGE}` },
      400,
      origin,
    );
  }

  try {
    const callerClient = createClient(
      SUPABASE_URL,
      SUPABASE_ANON_KEY,
      {
        global: {
          headers: {
            Authorization: `Bearer ${token}`,
          },
        },
        auth: {
          persistSession: false,
          autoRefreshToken: false,
        },
      },
    );

    const { data: authData, error: authError } =
      await callerClient.auth.getUser(token);

    if (authError || !authData?.user) {
      return response(
        { error: "Invalid or expired session" },
        401,
        origin,
      );
    }

    // Verify the caller's active team access and exact permission.
    const { data: access, error: accessError } =
      await callerClient.rpc("get_my_team_access");

    if (accessError) {
      console.error(
        "Team access check failed",
        accessError.code,
      );

      return response(
        { error: "Could not verify administrator permissions" },
        403,
        origin,
      );
    }

    const isOwner = access?.is_owner === true;
    const hasCustomersPermission =
      access?.permissions?.["customers.view_accounts"] === true;

    if (
      access?.allowed !== true ||
      (!isOwner && !hasCustomersPermission)
    ) {
      return response(
        { error: "You do not have permission to view registered customer accounts" },
        403,
        origin,
      );
    }

    // Service-role access is used only after server-side authorization.
    const adminClient = createClient(
      SUPABASE_URL,
      SUPABASE_SERVICE_ROLE_KEY,
      {
        auth: {
          persistSession: false,
          autoRefreshToken: false,
        },
      },
    );

    const { data, error } =
      await adminClient.auth.admin.listUsers({
        page,
        perPage: PAGE_SIZE,
      });

    if (error) {
      console.error(
        "Auth user listing failed",
        error.message,
      );

      return response(
        { error: "Could not load registered customers" },
        500,
        origin,
      );
    }

    const users = (data?.users ?? []).map((user) => ({
      id: user.id,
      email: user.email ?? null,
      full_name:
        typeof user.user_metadata?.full_name === "string"
          ? user.user_metadata.full_name
          : null,
      phone:
        typeof user.user_metadata?.phone === "string"
          ? user.user_metadata.phone
          : null,
      created_at: user.created_at,
      email_confirmed_at: user.email_confirmed_at ?? null,
      last_sign_in_at: user.last_sign_in_at ?? null,
    }));

    return response(
      {
        users,
        page,
        page_size: PAGE_SIZE,
        has_more: users.length === PAGE_SIZE,
      },
      200,
      origin,
    );
  } catch (error) {
    console.error(
      "Registered customers request failed",
      error instanceof Error ? error.message : "unknown",
    );

    return response(
      {
        error: "Registered customers service temporarily unavailable",
      },
      503,
      origin,
    );
  }
});
