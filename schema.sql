-- Accès réservé aux comptes inscrits dans public.members
-- lecteur : consulte ; editeur : consulte, modifie les athlètes, ajoute des fiches
create schema if not exists private;

create table public.members (
  user_id uuid primary key references auth.users (id) on delete cascade,
  role text not null default 'lecteur' check (role in ('lecteur', 'editeur')),
  added_at timestamptz not null default now()
);
create table public.athletes (id text primary key check (id ~ '^CTA-[0-9]+$'), data jsonb not null);
create table public.staff (id text primary key check (id ~ '^[A-Z][0-9]+$'), data jsonb not null);
create table public.photos (id text primary key check (id ~ '^[a-z]+$'), data jsonb not null);
create table public.consultations (
  id text primary key check (id ~ '^FL-[0-9]+$'),
  data jsonb not null,
  created_by uuid default auth.uid(),
  created_at timestamptz not null default now()
);

create function private.my_role() returns text
language sql stable security definer set search_path = '' as $$
  select role from public.members where user_id = auth.uid();
$$;
revoke all on function private.my_role() from public;
grant usage on schema private to authenticated;
grant execute on function private.my_role() to authenticated;

alter table public.members enable row level security;
alter table public.athletes enable row level security;
alter table public.staff enable row level security;
alter table public.photos enable row level security;
alter table public.consultations enable row level security;

revoke all on public.members, public.athletes, public.staff, public.photos, public.consultations from anon, authenticated;
grant select on public.members, public.athletes, public.staff, public.photos, public.consultations to authenticated;
grant update (data) on public.athletes to authenticated;
grant insert (id, data) on public.consultations to authenticated;

create policy lecture on public.athletes for select to authenticated using ((select private.my_role()) is not null);
create policy lecture on public.staff for select to authenticated using ((select private.my_role()) is not null);
create policy lecture on public.photos for select to authenticated using ((select private.my_role()) is not null);
create policy lecture on public.consultations for select to authenticated using ((select private.my_role()) is not null);
create policy ajout on public.consultations for insert to authenticated with check ((select private.my_role()) = 'editeur');
create policy modification on public.athletes for update to authenticated
  using ((select private.my_role()) = 'editeur') with check ((select private.my_role()) = 'editeur');
create policy mon_role on public.members for select to authenticated using (user_id = (select auth.uid()));
