CREATE TABLE hydra_wag_replay (
    nid text NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    replay_scope char(64) NOT NULL,
    jti_hash char(64) NOT NULL,
    expires_at bigint NOT NULL,
    PRIMARY KEY (nid, replay_scope, jti_hash)
);

CREATE INDEX hydra_wag_replay_expires_at_idx ON hydra_wag_replay (nid, expires_at);
