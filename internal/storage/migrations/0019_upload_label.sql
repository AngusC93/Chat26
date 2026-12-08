-- The protective marking an upload was made under (security label catalogue
-- id; '' for none). Downloads of a marked file need a ticket the server
-- gives only to users cleared for it.
ALTER TABLE uploads ADD COLUMN label text NOT NULL DEFAULT '';
