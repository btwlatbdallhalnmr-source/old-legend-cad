-- OLD LEGEND: public self-registration, always creates a soldier profile.
-- Run this in Supabase SQL Editor after the security hardening and sync setup scripts.
BEGIN;

CREATE OR REPLACE FUNCTION public.handle_old_legend_signup()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_name text;
  v_code text;
BEGIN
  v_name := NULLIF(trim(NEW.raw_user_meta_data->>'full_name'), '');
  v_code := NULLIF(upper(trim(NEW.raw_user_meta_data->>'radio_code')), '');

  IF v_name IS NULL OR v_code IS NULL THEN
    RAISE EXCEPTION 'Full name and radio code are required';
  END IF;

  INSERT INTO public.profiles (id, full_name, radio_code, rank_name, role)
  VALUES (NEW.id, v_name, v_code, 'Cadet', 'soldier');

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created_old_legend ON auth.users;
CREATE TRIGGER on_auth_user_created_old_legend
AFTER INSERT ON auth.users
FOR EACH ROW
EXECUTE FUNCTION public.handle_old_legend_signup();

COMMIT;
