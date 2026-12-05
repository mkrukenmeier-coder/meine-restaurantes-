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

-- Teil 4: Besuche (jede Person sieht nur ihre eigenen)
create table if not exists visits (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users on delete cascade,
  restaurant_id text not null,
  visited_on date not null default current_date,
  created_at timestamptz not null default now()
);
alter table visits enable row level security;
drop policy if exists "eigene besuche" on visits;
create policy "eigene besuche" on visits for all to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());
grant select, insert, delete on public.visits to authenticated;

-- Teil 5: Besuche und Bewertungen für alle sichtbar, Namen
alter table members add column if not exists name text;
drop policy if exists "eigenen namen aendern" on members;
create policy "eigenen namen aendern" on members for update to authenticated
  using (email = lower(auth.jwt()->>'email')) with check (email = lower(auth.jwt()->>'email'));
grant update (name) on public.members to authenticated;

alter table visits add column if not exists email text default lower(coalesce(auth.jwt()->>'email', ''));
update visits v set email = lower(u.email) from auth.users u where u.id = v.user_id and coalesce(v.email, '') = '';
drop policy if exists "eigene besuche" on visits;
drop policy if exists "besuche lesen" on visits;
drop policy if exists "besuch eintragen" on visits;
drop policy if exists "eigenen besuch loeschen" on visits;
create policy "besuche lesen" on visits for select to authenticated using (public.is_member());
create policy "besuch eintragen" on visits for insert to authenticated
  with check (user_id = auth.uid() and public.is_member() and email = lower(auth.jwt()->>'email'));
create policy "eigenen besuch loeschen" on visits for delete to authenticated using (user_id = auth.uid());

create table if not exists ratings (
  user_id uuid not null default auth.uid() references auth.users on delete cascade,
  email text not null default lower(coalesce(auth.jwt()->>'email', '')),
  restaurant_id text not null,
  stars int not null check (stars between 1 and 5),
  updated_at timestamptz not null default now(),
  primary key (user_id, restaurant_id)
);
alter table ratings enable row level security;
drop policy if exists "bewertungen lesen" on ratings;
drop policy if exists "bewertung anlegen" on ratings;
drop policy if exists "bewertung aendern" on ratings;
drop policy if exists "bewertung loeschen" on ratings;
create policy "bewertungen lesen" on ratings for select to authenticated using (public.is_member());
create policy "bewertung anlegen" on ratings for insert to authenticated
  with check (user_id = auth.uid() and public.is_member() and email = lower(auth.jwt()->>'email'));
create policy "bewertung aendern" on ratings for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy "bewertung loeschen" on ratings for delete to authenticated using (user_id = auth.uid());
grant select, insert, update, delete on public.ratings to authenticated;

-- bisherige Sterne gehören dem Besitzer (erste freigeschaltete Person)
insert into ratings (user_id, email, restaurant_id, stars)
select u.id, lower(u.email), r.id, (r.data->>'rating')::int
from restaurants r
join auth.users u on lower(u.email) = (select email from members order by created_at limit 1)
where coalesce(r.data->>'rating', '') ~ '^[1-5]$'
on conflict do nothing;

-- Teil 6: Einladungslinks ohne E-Mail (z. B. per WhatsApp)
create table if not exists invites (
  token text primary key,
  note text,
  created_by text not null default lower(coalesce(auth.jwt()->>'email', '')),
  created_at timestamptz not null default now(),
  used_by text,
  used_at timestamptz
);
alter table invites enable row level security;
drop policy if exists "einladungen lesen" on invites;
drop policy if exists "einladung anlegen" on invites;
drop policy if exists "einladung loeschen" on invites;
create policy "einladungen lesen" on invites for select to authenticated using (public.is_member());
create policy "einladung anlegen" on invites for insert to authenticated
  with check (public.is_member() and created_by = lower(auth.jwt()->>'email') and used_by is null);
create policy "einladung loeschen" on invites for delete to authenticated using (public.is_member());
grant select, insert, delete on public.invites to authenticated;

create or replace function public.redeem_invite(t text) returns boolean
language plpgsql security definer set search_path = public as $$
declare e text := lower(coalesce(auth.jwt()->>'email', '')); n text;
begin
  if e = '' then return false; end if;
  if exists (select 1 from members where email = e) then return true; end if;
  update invites set used_by = e, used_at = now()
    where token = t and used_by is null and created_at > now() - interval '30 days'
    returning note into n;
  if not found then return false; end if;
  insert into members(email, name) values (e, n) on conflict (email) do nothing;
  return true;
end; $$;
revoke all on function public.redeem_invite(text) from public, anon;
grant execute on function public.redeem_invite(text) to authenticated;

-- Teil 7: Admin – nur der Admin darf Freunde einladen und entfernen
alter table members add column if not exists is_admin boolean not null default false;
update members set is_admin = true where email = 'm.krukenmeier@googlemail.com';

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where email = lower(coalesce(auth.jwt()->>'email', '')) and is_admin);
$$;
grant execute on function public.is_admin() to authenticated;

create or replace function public.claim_first_member() returns boolean
language plpgsql security definer set search_path = public as $$
declare e text := lower(coalesce(auth.jwt()->>'email', ''));
begin
  if e = '' then return false; end if;
  if exists (select 1 from members where email = e) then return true; end if;
  if not exists (select 1 from members) then
    insert into members(email, is_admin) values (e, true);
    return true;
  end if;
  return false;
end; $$;

drop policy if exists "mitglieder hinzufuegen" on members;
drop policy if exists "mitglieder entfernen" on members;
create policy "mitglieder hinzufuegen" on members for insert to authenticated
  with check (public.is_admin() and email = lower(email));
create policy "mitglieder entfernen" on members for delete to authenticated
  using (public.is_admin() and not is_admin);

drop policy if exists "einladungen lesen" on invites;
drop policy if exists "einladung anlegen" on invites;
drop policy if exists "einladung loeschen" on invites;
create policy "einladungen lesen" on invites for select to authenticated using (public.is_admin());
create policy "einladung anlegen" on invites for insert to authenticated
  with check (public.is_admin() and created_by = lower(auth.jwt()->>'email') and used_by is null);
create policy "einladung loeschen" on invites for delete to authenticated using (public.is_admin());

select email, name, is_admin from members order by is_admin desc, email;

-- Teil 8: Restaurant-Empfehlungen von Freunden, WhatsApp-Nummer des Admins
alter table members add column if not exists phone text;
grant update (name, phone) on public.members to authenticated;

create table if not exists suggestions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users on delete cascade,
  email text not null default lower(coalesce(auth.jwt()->>'email', '')),
  link text not null check (length(link) between 3 and 500),
  note text check (note is null or length(note) <= 500),
  created_at timestamptz not null default now()
);
alter table suggestions enable row level security;
drop policy if exists "empfehlungen lesen" on suggestions;
drop policy if exists "empfehlung senden" on suggestions;
drop policy if exists "empfehlung erledigen" on suggestions;
create policy "empfehlungen lesen" on suggestions for select to authenticated
  using (public.is_admin() or user_id = auth.uid());
create policy "empfehlung senden" on suggestions for insert to authenticated
  with check (public.is_member() and user_id = auth.uid() and email = lower(auth.jwt()->>'email'));
create policy "empfehlung erledigen" on suggestions for delete to authenticated
  using (public.is_admin() or user_id = auth.uid());
grant select, insert, delete on public.suggestions to authenticated;

-- Teil 9: Meine Liste (jede Person ihre eigene, privat)
create table if not exists mylist (
  user_id uuid not null default auth.uid() references auth.users on delete cascade,
  restaurant_id text not null,
  created_at timestamptz not null default now(),
  primary key (user_id, restaurant_id)
);
alter table mylist enable row level security;
drop policy if exists "eigene liste" on mylist;
create policy "eigene liste" on mylist for all to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid() and public.is_member());
grant select, insert, delete on public.mylist to authenticated;
