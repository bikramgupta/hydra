ALTER TABLE hydra_oauth2_access
    ADD KEY hydra_oauth2_access_wip_id_idx (nid, wip_id),
    ADD CONSTRAINT hydra_oauth2_access_wip_id_fk FOREIGN KEY (nid, wip_id) REFERENCES hydra_wag_provider (nid, id) ON DELETE CASCADE,
    ADD CONSTRAINT hydra_oauth2_access_owner_chk CHECK (((client_id IS NOT NULL AND wip_id IS NULL AND wip_generation IS NULL) OR (client_id IS NULL AND wip_id IS NOT NULL AND wip_generation IS NOT NULL)));

CREATE TABLE hydra_wag_replay (
    nid char(36) NOT NULL,
    replay_scope char(64) NOT NULL,
    jti_hash char(64) NOT NULL,
    expires_at bigint NOT NULL,
    PRIMARY KEY (nid, replay_scope, jti_hash),
    KEY hydra_wag_replay_expires_at_idx (nid, expires_at),
    CONSTRAINT hydra_wag_replay_nid_fk FOREIGN KEY (nid) REFERENCES networks (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
