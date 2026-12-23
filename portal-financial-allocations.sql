-- Record financial contributions between entities.
create table if not exists public.financial_allocations (
  id uuid primary key default gen_random_uuid(),
  source_entity_id uuid not null references public.portal_entities(id) on delete restrict,
  destination_entity_id uuid not null references public.portal_entities(id) on delete restrict,
  period text not null,
  allocation_type text not null check (allocation_type in ('percentage','amount')),
  value numeric(18,4) not null check (value >= 0),
  currency text not null default 'USD',
  notes text not null default '',
  created_at timestamptz not null default now(),
  check (source_entity_id <> destination_entity_id),
  check (allocation_type <> 'percentage' or value <= 100)
);
alter table public.financial_allocations enable row level security;
drop policy if exists allocations_read on public.financial_allocations;
create policy allocations_read on public.financial_allocations for select to authenticated
  using (exists (select 1 from public.profiles p where p.id=(select auth.uid()) and p.is_active));
drop policy if exists allocations_manage on public.financial_allocations;
create policy allocations_manage on public.financial_allocations for all to authenticated
  using (public.is_portal_admin()) with check (public.is_portal_admin());
grant select, insert, update on public.financial_allocations to authenticated;