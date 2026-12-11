CREATE TABLE hydra_wag_issuer (
    nid char(36) NOT NULL,
    issuer varbinary(1020) NOT NULL,
    trust_family varchar(8) NOT NULL,
    selector_name text NOT NULL,
    jwks text NOT NULL,
    key_generation bigint NOT NULL,
    retired_at bigint NOT NULL,
    drain_until bigint NOT NULL,
    FOREIGN KEY (nid) REFERENCES networks(id),
    PRIMARY KEY (nid, issuer)
);

CREATE TABLE hydra_wag_provider (
    id char(36) PRIMARY KEY,
    nid char(36) NOT NULL,
    issuer varbinary(1020) NOT NULL,
    partition_hash char(64) NOT NULL,
    selector_value text NOT NULL,
    policy text NOT NULL,
    enabled boolean NOT NULL,
    version bigint NOT NULL,
    generation bigint NOT NULL,
    issued_at_floor bigint NOT NULL,
    UNIQUE (nid, id),
    UNIQUE (nid, issuer, partition_hash),
    FOREIGN KEY (nid, issuer) REFERENCES hydra_wag_issuer(nid, issuer)
);

CREATE TABLE hydra_wag_partition_floor (
    nid char(36) NOT NULL,
    issuer varbinary(1020) NOT NULL,
    partition_key char(64) NOT NULL,
    selector_name text NOT NULL,
    selector_value text NOT NULL,
    issued_at_floor bigint NOT NULL,
    PRIMARY KEY (nid, issuer, partition_key),
    FOREIGN KEY (nid, issuer) REFERENCES hydra_wag_issuer(nid, issuer)
);
