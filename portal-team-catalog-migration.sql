-- Add admin-managed Portfolio and Board catalogs linked to team profiles.
create table if not exists public.team_portfolios (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  description text not null default '',
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.team_boards (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  description text not null default '',
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

alter table public.profiles
  add column if not exists portfolio_id uuid,
  add column if not exists board_id uuid;

alter table public.profiles drop constraint if exists profiles_board_check;

insert into public.team_boards(name)
values ('AKEPB'),('AKEB'),('AKHB'),('AKSWB'),('AKYSB')
on conflict (name) do nothing;

insert into public.team_portfolios(name)
select distinct trim(portfolio)
from public.profiles
where nullif(trim(portfolio),'') is not null
on conflict (name) do nothing;

update public.profiles p
set portfolio_id=c.id
from public.team_portfolios c
where p.portfolio_id is null and nullif(trim(p.portfolio),'')=c.name;

update public.profiles p
set board_id=c.id
from public.team_boards c
where p.board_id is null and nullif(trim(p.board),'')=c.name;

do $$ begin
  if not exists (select 1 from pg_constraint where conname='profiles_portfolio_id_fkey') then
    alter table public.profiles add constraint profiles_portfolio_id_fkey
      foreign key (portfolio_id) references public.team_portfolios(id) on delete set null;
  end if;
  if not exists (select 1 from pg_constraint where conname='profiles_board_id_fkey') then
    alter table public.profiles add constraint profiles_board_id_fkey
      foreign key (board_id) references public.team_boards(id) on delete set null;
  end if;
end $$;

alter table public.team_portfolios enable row level security;
alter table public.team_boards enable row level security;

drop policy if exists "team portfolios read authenticated" on public.team_portfolios;
create policy "team portfolios read authenticated" on public.team_portfolios
  for select to authenticated using (true);
drop policy if exists "team portfolios manage super admin" on public.team_portfolios;
create policy "team portfolios manage super admin" on public.team_portfolios
  for all to authenticated using (public.is_portal_admin()) with check (public.is_portal_admin());

drop policy if exists "team boards read authenticated" on public.team_boards;
create policy "team boards read authenticated" on public.team_boards
  for select to authenticated using (true);
drop policy if exists "team boards manage super admin" on public.team_boards;
create policy "team boards manage super admin" on public.team_boards
  for all to authenticated using (public.is_portal_admin()) with check (public.is_portal_admin());

grant select, insert, update on public.team_portfolios to authenticated;
grant select, insert, update on public.team_boards to authenticated;
grant select (portfolio_id, board_id) on public.profiles to authenticated;
grant update (portfolio_id, board_id, portfolio, board) on public.profiles to authenticated;