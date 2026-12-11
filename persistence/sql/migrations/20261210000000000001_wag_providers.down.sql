-- Abort before removing any table when live or draining workload trust exists.
-- Transfer the workload issuers to legacy after their drain period before rollback.
INSERT INTO hydra_wag_issuer
    (nid, issuer, trust_family, selector_name, jwks, key_generation, retired_at, drain_until)
SELECT nid, issuer, trust_family, selector_name, jwks, key_generation, retired_at, drain_until
FROM hydra_wag_issuer WHERE trust_family = 'wag';
