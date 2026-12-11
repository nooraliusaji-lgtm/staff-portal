-- Add City, Portfolio, Board, and Region fields to team member profiles.
alter table public.profiles
  add column if not exists city text not null default '',
  add column if not exists portfolio text not null default '',
  add column if not exists board text,
  add column if not exists region text;

alter table public.profiles drop constraint if exists profiles_board_check;
alter table public.profiles add constraint profiles_board_check
  check (board is null or board in ('AKEPB','AKEB','AKHB','AKSWB','AKYSB'));

alter table public.profiles drop constraint if exists profiles_region_check;
alter table public.profiles add constraint profiles_region_check
  check (region is null or region in ('Southwest','Central','Midwest','Florida','Southeast','Northeast','West'));
