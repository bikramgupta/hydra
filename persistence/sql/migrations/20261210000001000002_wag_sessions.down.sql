-- Abort rollback before altering schema when workload-owned access sessions exist.
INSERT INTO hydra_oauth2_access
    (signature, request_id, requested_at, client_id, wip_id, wip_generation, scope, granted_scope, form_data, session_data, subject, active, requested_audience, granted_audience, challenge_id, nid, expires_at)
SELECT signature, request_id, requested_at, client_id, wip_id, wip_generation, scope, granted_scope, form_data, session_data, subject, active, requested_audience, granted_audience, challenge_id, nid, expires_at
FROM hydra_oauth2_access WHERE wip_id IS NOT NULL;
