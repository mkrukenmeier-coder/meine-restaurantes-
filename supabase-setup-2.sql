-- Teil 2: Freunde freischalten, Zugriff absichern, Speicher für Fotos und PDFs
-- Kann gefahrlos mehrmals ausgeführt werden.

create table if not exists members (
  email text primary key,
  created_at timestamptz not null default now()
);
alter table members enable row level security;

create or replace function public.is_member() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where email = lower(coalesce(auth.jwt()->>'email', '')));
$$;

create or replace function public.claim_first_member() returns boolean
language plpgsql security definer set search_path = public as $$
declare e text := lower(coalesce(auth.jwt()->>'email', ''));
begin
  if e = '' then return false; end if;
  if exists (select 1 from members where email = e) then return true; end if;
  if not exists (select 1 from members) then
    insert into members(email) values (e);
    return true;
  end if;
  return false;
end; $$;
revoke all on function public.claim_first_member() from public, anon;
grant execute on function public.claim_first_member() to authenticated;
grant execute on function public.is_member() to authenticated;

drop policy if exists "mitglieder lesen" on members;
drop policy if exists "mitglieder hinzufuegen" on members;
drop policy if exists "mitglieder entfernen" on members;
create policy "mitglieder lesen" on members for select to authenticated using (public.is_member());
create policy "mitglieder hinzufuegen" on members for insert to authenticated with check (public.is_member() and email = lower(email));
create policy "mitglieder entfernen" on members for delete to authenticated using (public.is_member());

-- Restaurants: nur freigeschaltete Personen
drop policy if exists "lesen" on restaurants;
drop policy if exists "anlegen" on restaurants;
drop policy if exists "aendern" on restaurants;
drop policy if exists "loeschen" on restaurants;
create policy "lesen" on restaurants for select to authenticated using (public.is_member());
create policy "anlegen" on restaurants for insert to authenticated with check (public.is_member());
create policy "aendern" on restaurants for update to authenticated using (public.is_member()) with check (public.is_member());
create policy "loeschen" on restaurants for delete to authenticated using (public.is_member());

-- Speicher für Fotos, Logos und PDFs
insert into storage.buckets (id, name, public) values ('dateien', 'dateien', true)
  on conflict (id) do nothing;
drop policy if exists "dateien hochladen" on storage.objects;
drop policy if exists "dateien loeschen" on storage.objects;
create policy "dateien hochladen" on storage.objects for insert to authenticated
  with check (bucket_id = 'dateien' and public.is_member());
create policy "dateien loeschen" on storage.objects for delete to authenticated
  using (bucket_id = 'dateien' and public.is_member());

-- Teil 3: Tabellen für angemeldete Nutzer freigeben
grant usage on schema public to authenticated;
grant select, insert, update, delete on public.restaurants to authenticated;
grant select, insert, delete on public.members to authenticated;
grant select, insert, update, delete on public.homes to authenticated;
