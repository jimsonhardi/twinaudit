import { createClient } from "@/lib/supabase-server";
export async function POST(req: Request) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("unauthorized", { status: 401 });
  return Response.json({ ok: true });
}
