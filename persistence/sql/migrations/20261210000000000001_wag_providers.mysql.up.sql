INSERT INTO hydra_wag_issuer
    (nid, issuer, trust_family, selector_name, jwks, key_generation, retired_at, drain_until)
SELECT DISTINCT nid, CAST(issuer AS BINARY), 'legacy', '', '', 0, 0, 0
FROM hydra_oauth2_trusted_jwt_bearer_issuer;
