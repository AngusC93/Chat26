-- fast_tokens.count now holds the lowest count the client may use next,
-- not the highest it has used (ASVS review B1). Tokens already used move on
-- by one so their last count cannot be replayed.
UPDATE fast_tokens SET count = count + 1 WHERE count > 0;
