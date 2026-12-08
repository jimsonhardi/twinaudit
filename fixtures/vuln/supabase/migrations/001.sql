insert into storage.buckets (id, name, public) values ('docs','docs', true);
create policy "read all" on public.notes for select using (auth.role() = 'authenticated');
