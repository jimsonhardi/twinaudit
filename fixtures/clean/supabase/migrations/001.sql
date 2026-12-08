create table public.profiles (id uuid primary key, owner_id uuid);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for all using (auth.uid() = owner_id) with check (auth.uid() = owner_id);
