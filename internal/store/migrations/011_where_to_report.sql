-- "Where to report" lookups: registrar, hosting/CDN, email and DNS providers
-- with their published abuse contacts.
ALTER TABLE lookups DROP CONSTRAINT IF EXISTS lookups_kind_check;
ALTER TABLE lookups ADD CONSTRAINT lookups_kind_check CHECK (kind IN ('dns','rdap','network','reputation','contacts'));
