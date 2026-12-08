create table public.posts (id uuid primary key, body text);
create table public.notes (id uuid primary key, owner_id uuid);
create policy "open" on public.posts for select using (true);
grant all on public.posts to anon;
