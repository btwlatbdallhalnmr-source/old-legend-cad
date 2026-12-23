import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: Record<string, unknown>, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, "Content-Type": "application/json" } });

async function hashPassword(password: string, salt: string) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: enc.encode(salt), iterations: 310000, hash: "SHA-256" }, key, 256);
  return Array.from(new Uint8Array(bits)).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function issueSession(admin: ReturnType<typeof createClient>, auth: ReturnType<typeof createClient>, email: string) {
  const { data, error } = await admin.auth.admin.generateLink({ type: "magiclink", email });
  const tokenHash = data?.properties?.hashed_token;
  if (error || !tokenHash) throw new Error("تعذر إنشاء جلسة الدخول.");
  const { data: verified, error: verifyError } = await auth.auth.verifyOtp({ token_hash: tokenHash, type: "magiclink" });
  if (verifyError || !verified.session) throw new Error("تعذر إنشاء جلسة الدخول.");
  return verified.session;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  let createdUserId: string | null = null;
  try {
    const body = await req.json();
    const action = body.action === "owner_setup" ? "owner_setup" : body.action === "signup" ? "signup" : "login";
    const code = String(body.radio_code || "").trim().toUpperCase();
    const password = body.password;
    if (!code || typeof password !== "string" || !/^\d{8,}$/.test(password)) {
      return json({ error: "أدخل اليونت وكلمة مرور من 8 أرقام على الأقل." }, 400);
    }

    const url = Deno.env.get("SUPABASE_URL");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    if (!url || !serviceKey || !anonKey) return json({ error: "إعدادات الخدمة غير مكتملة." }, 500);

    const admin = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
    const auth = createClient(url, anonKey, { auth: { persistSession: false, autoRefreshToken: false } });

    if (action === "owner_setup") {
      const setupSecret = Deno.env.get("OWNER_SETUP_SECRET");
      if (!setupSecret || typeof body.setup_secret !== "string" || body.setup_secret !== setupSecret) {
        return json({ error: "بيانات إعداد المالك غير صحيحة." }, 403);
      }
      const fullName = String(body.full_name || "").trim();
      if (!fullName || fullName.length > 80 || code.length > 30) return json({ error: "تحقق من الاسم واليونت." }, 400);

      const { data: existingCode, error: codeError } = await admin.from("profiles").select("id").eq("radio_code", code).maybeSingle();
      if (codeError) throw new Error("تعذر التحقق من اليونت.");
      if (existingCode) return json({ error: "هذا اليونت مسجل مسبقاً." }, 409);

      const { data: owners, error: ownerError } = await admin.from("profiles")
        .select("id,full_name,radio_code").eq("role", "owner").is("radio_code", null).limit(2);
      if (ownerError) throw new Error("تعذر العثور على حساب المالك الحالي.");
      if (!owners || owners.length !== 1) return json({ error: "لم يتم العثور على حساب مالك قديم واحد قابل للإعداد. أوقفنا العملية لحماية الصلاحيات." }, 409);

      const ownerId = owners[0].id;
      const { data: userData, error: userError } = await admin.auth.admin.getUserById(ownerId);
      const email = userData?.user?.email;
      if (userError || !email) throw new Error("تعذر التحقق من حساب المالك الحالي.");

      const { error: updateError } = await admin.from("profiles").update({
        full_name: fullName, radio_code: code, rank_name: "Chief", role: "owner",
      }).eq("id", ownerId);
      if (updateError) throw new Error("تعذر تحديث ملف المالك.");

      const salt = crypto.randomUUID();
      const passwordHash = await hashPassword(password, salt);
      const { error: credentialError } = await admin.from("radio_credentials").upsert({
        user_id: ownerId, password_hash: passwordHash, password_salt: salt, updated_at: new Date().toISOString(),
      }, { onConflict: "user_id" });
      if (credentialError) throw new Error("تعذر حفظ كلمة مرور المالك.");

      const session = await issueSession(admin, auth, email);
      return json({ session });
    }

    if (action === "signup" || action === "owner_setup") {
      const fullName = String(body.full_name || "").trim();
      if (!fullName || fullName.length > 80 || code.length > 30) return json({ error: "تحقق من الاسم واليونت." }, 400);
      const { data: existing } = await admin.from("profiles").select("id").eq("radio_code", code).maybeSingle();
      if (existing) return json({ error: "هذا اليونت مسجل مسبقاً." }, 409);

      const safeCode = code.toLowerCase().replace(/[^a-z0-9]/g, "");
      const email = `radio-${safeCode}@oldlegend.invalid`;
      const internalPassword = `${crypto.randomUUID()}-${crypto.randomUUID()}-Aa9!`;
      const { data: created, error: createError } = await admin.auth.admin.createUser({
        email, password: internalPassword, email_confirm: true,
        user_metadata: { full_name: fullName, radio_code: code },
      });
      if (createError || !created.user) return json({ error: createError?.message || "تعذر إنشاء الحساب." }, 400);
      createdUserId = created.user.id;

      const { error: profileError } = await admin.from("profiles").upsert({
        id: createdUserId, full_name: fullName, radio_code: code, rank_name: action === "owner_setup" ? "Chief" : "Cadet", role: action === "owner_setup" ? "owner" : "soldier",
      }, { onConflict: "id" });
      if (profileError) throw new Error("تعذر إنشاء ملف العسكري: " + profileError.message);

      const salt = crypto.randomUUID();
      const passwordHash = await hashPassword(password, salt);
      const { error: credentialError } = await admin.from("radio_credentials").insert({
        user_id: createdUserId, password_hash: passwordHash, password_salt: salt,
      });
      if (credentialError) throw new Error("تعذر حفظ كلمة المرور: " + credentialError.message);

      const session = await issueSession(admin, auth, email);
      return json({ session });
    }

    const { data: profile, error: profileError } = await admin.from("profiles").select("id").eq("radio_code", code).maybeSingle();
    if (profileError || !profile) return json({ error: "بيانات الدخول غير صحيحة." }, 401);

    const { data: credential, error: credentialError } = await admin.from("radio_credentials")
      .select("password_hash,password_salt").eq("user_id", profile.id).maybeSingle();
    if (credentialError || !credential) return json({ error: "الحساب يحتاج إعداد كلمة المرور أولاً." }, 401);

    const candidate = await hashPassword(password, credential.password_salt);
    if (candidate !== credential.password_hash) return json({ error: "بيانات الدخول غير صحيحة." }, 401);

    const { data: userData, error: userError } = await admin.auth.admin.getUserById(profile.id);
    const email = userData?.user?.email;
    if (userError || !email) return json({ error: "تعذر التحقق من الحساب." }, 401);

    const session = await issueSession(admin, auth, email);
    return json({ session });
  } catch (error) {
    if (createdUserId) {
      const url = Deno.env.get("SUPABASE_URL");
      const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
      if (url && serviceKey) {
        const cleanup = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
        await cleanup.auth.admin.deleteUser(createdUserId);
      }
    }
    return json({ error: error instanceof Error ? error.message : "حدث خطأ أثناء تنفيذ الطلب." }, 500);
  }
});
