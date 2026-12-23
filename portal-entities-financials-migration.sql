-- Entity register, QuickBooks company references and financial statement tracking.
create table if not exists public.portal_entities (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  description text not null default '',
  registration_status text not null default 'unknown' check (registration_status in ('registered','unregistered','unknown')),
  parent_id uuid references public.portal_entities(id) on delete restrict,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  check (parent_id is distinct from id)
);
create table if not exists public.portal_quickbooks_companies (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  description text not null default '',
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);
create table if not exists public.entity_quickbooks_links (
  entity_id uuid not null references public.portal_entities(id) on delete restrict,
  quickbooks_id uuid not null references public.portal_quickbooks_companies(id) on delete restrict,
  primary key (entity_id, quickbooks_id)
);
create table if not exists public.financial_statement_tracks (
  id uuid primary key default gen_random_uuid(),
  entity_id uuid not null references public.portal_entities(id) on delete restrict,
  quickbooks_id uuid references public.portal_quickbooks_companies(id) on delete restrict,
  title text not null,
  period text not null default '',
  statement_type text not null default 'individual' check (statement_type in ('individual','consolidated')),
  stages jsonb not null default '[]'::jsonb,
  current_stage integer not null default 0 check (current_stage >= 0),
  notes text not null default '',
  updated_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);
alter table public.tasks add column if not exists entity_id uuid references public.portal_entities(id) on delete restrict;
create index if not exists tasks_entity_id_idx on public.tasks(entity_id);
create index if not exists financial_statement_entity_idx on public.financial_statement_tracks(entity_id);

-- Preserve the parent hierarchy when editing an entity.
create or replace function public.check_entity_parent()
returns trigger language plpgsql set search_path = '' as $$
begin
  if new.parent_id is not null and exists (
    with recursive ancestors as (
      select id, parent_id from public.portal_entities where id=new.parent_id
      union
      select e.id, e.parent_id from public.portal_entities e join ancestors a on e.id=a.parent_id
    ) select 1 from ancestors where id=new.id
  ) then raise exception 'An entity cannot be its own ancestor.'; end if;
  return new;
end;
$$;
drop trigger if exists entity_parent_check on public.portal_entities;
create trigger entity_parent_check before insert or update of parent_id on public.portal_entities
  for each row execute procedure public.check_entity_parent();

alter table public.portal_entities enable row level security;
alter table public.portal_quickbooks_companies enable row level security;
alter table public.entity_quickbooks_links enable row level security;
alter table public.financial_statement_tracks enable row level security;
do $$ declare t text; begin
  foreach t in array array['portal_entities','portal_quickbooks_companies','entity_quickbooks_links','financial_statement_tracks'] loop
    execute format('drop policy if exists portal_read on public.%I',t);
    execute format('create policy portal_read on public.%I for select to authenticated using (exists (select 1 from public.profiles p where p.id=(select auth.uid()) and p.is_active))',t);
    execute format('drop policy if exists portal_manage on public.%I',t);
    execute format('create policy portal_manage on public.%I for all to authenticated using (public.is_portal_admin()) with check (public.is_portal_admin())',t);
    execute format('grant select, insert, update, delete on public.%I to authenticated',t);
  end loop;
end $$;