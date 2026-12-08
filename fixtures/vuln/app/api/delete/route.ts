export async function POST(req: Request) {
  const { id } = await req.json();
  return Response.json({ deleted: id });
}
