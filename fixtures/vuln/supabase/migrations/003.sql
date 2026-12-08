alter table public.notes enable row level security;
create policy "own notes" on public.notes for all using (auth.uid() = owner_id);
