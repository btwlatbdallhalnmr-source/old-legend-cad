-- OLD LEGEND: security hardening for the existing schema
-- Run once in Supabase SQL Editor. This does not create Auth users or change passwords.
BEGIN;

-- Allow multiple owner accounts.
DROP INDEX IF EXISTS public.profiles_single_owner_idx;

-- Prevent admins from granting owner, and protect the owner account from other users.
CREATE OR REPLACE FUNCTION public.protect_profile_roles()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.role = 'owner' THEN
      RAISE EXCEPTION 'The owner profile cannot be deleted';
    END IF;
    IF NOT public.is_staff() THEN
      RAISE EXCEPTION 'Only staff can delete profiles';
    END IF;
    RETURN OLD;
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF NEW.role = 'owner' AND NOT public.is_owner() THEN
      RAISE EXCEPTION 'Only the existing owner can create an owner profile';
    END IF;
    IF NEW.role = 'admin' AND NOT public.is_owner() THEN
      RAISE EXCEPTION 'Only the owner can create an admin profile';
    END IF;
    RETURN NEW;
  END IF;

  IF OLD.role = 'owner' AND auth.uid() <> OLD.id THEN
    RAISE EXCEPTION 'The owner profile is protected';
  END IF;

  IF NEW.role IS DISTINCT FROM OLD.role AND NOT public.is_owner() THEN
    RAISE EXCEPTION 'Only the owner can change account roles';
  END IF;

  IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
    RAISE EXCEPTION 'The owner role cannot be changed';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS protect_profile_roles_trigger ON public.profiles;
CREATE TRIGGER protect_profile_roles_trigger
BEFORE INSERT OR UPDATE OR DELETE ON public.profiles
FOR EACH ROW EXECUTE FUNCTION public.protect_profile_roles();

-- Rebuild policies with explicit role boundaries.
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.point_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ranks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ten_codes ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Owner delete profiles" ON public.profiles;
DROP POLICY IF EXISTS "Read own or staff" ON public.profiles;
DROP POLICY IF EXISTS "Staff create profiles" ON public.profiles;
DROP POLICY IF EXISTS "Staff update profiles" ON public.profiles;
DROP POLICY IF EXISTS "Staff create non-owner profiles" ON public.profiles;
DROP POLICY IF EXISTS "Staff update non-owner profiles" ON public.profiles;
DROP POLICY IF EXISTS "Staff delete non-owner profiles" ON public.profiles;

CREATE POLICY "Read own or staff"
ON public.profiles FOR SELECT
USING (id = auth.uid() OR public.is_staff());

CREATE POLICY "Staff create non-owner profiles"
ON public.profiles FOR INSERT
WITH CHECK (
  (public.is_staff() AND role = 'soldier')
  OR (public.is_owner() AND role IN ('admin','owner'))
);

CREATE POLICY "Staff update non-owner profiles"
ON public.profiles FOR UPDATE
USING (public.is_staff())
WITH CHECK (public.is_staff());

CREATE POLICY "Staff delete non-owner profiles"
ON public.profiles FOR DELETE
USING (public.is_staff() AND role <> 'owner');

-- Point history: staff can add entries attributed to themselves; owner controls edits/deletes.
DROP POLICY IF EXISTS "Owner manage points" ON public.point_transactions;
DROP POLICY IF EXISTS "Read own points or staff" ON public.point_transactions;
DROP POLICY IF EXISTS "Staff add points" ON public.point_transactions;
DROP POLICY IF EXISTS "Owner update points" ON public.point_transactions;
DROP POLICY IF EXISTS "Owner delete points" ON public.point_transactions;

CREATE POLICY "Read own points or staff"
ON public.point_transactions FOR SELECT
USING (soldier_id = auth.uid() OR public.is_staff());

CREATE POLICY "Staff add points"
ON public.point_transactions FOR INSERT
WITH CHECK (public.is_staff() AND created_by = auth.uid());

CREATE POLICY "Owner update points"
ON public.point_transactions FOR UPDATE
USING (public.is_owner())
WITH CHECK (public.is_owner());

CREATE POLICY "Owner delete points"
ON public.point_transactions FOR DELETE
USING (public.is_owner());

-- Ranks and 10-codes remain manageable by owner/admin.
DROP POLICY IF EXISTS "Staff manage ranks" ON public.ranks;
CREATE POLICY "Staff manage ranks"
ON public.ranks FOR ALL
USING (public.is_staff())
WITH CHECK (public.is_staff());

DROP POLICY IF EXISTS "Staff manage codes" ON public.ten_codes;
CREATE POLICY "Staff manage codes"
ON public.ten_codes FOR ALL
USING (public.is_staff())
WITH CHECK (public.is_staff());

COMMIT;
