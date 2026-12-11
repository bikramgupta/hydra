// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sql

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gofrs/uuid"
	"github.com/ory/herodot"
	"github.com/ory/hydra/v2/oauth2/wag"
	"github.com/ory/pop/v6"
	"github.com/ory/x/sqlcon"
)

type wagIssuerRow struct {
	Issuer        string `db:"issuer"`
	Family        string `db:"trust_family"`
	Selector      string `db:"selector_name"`
	Keys          string `db:"jwks"`
	KeyGeneration int64  `db:"key_generation"`
	RetiredAt     int64  `db:"retired_at"`
	DrainUntil    int64  `db:"drain_until"`
}

func wagConflict(message string) error { return herodot.ErrConflict().WithReason(message) }
func wagBad(message string) error      { return herodot.ErrBadRequest().WithReason(message) }

func handleWAGError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*herodot.DefaultError](err); ok {
		return err
	}
	return sqlcon.HandleError(err)
}

// Serialize both trust-family writers, including the first registration of an issuer.
// The upsert acquires a write lock held by the caller's transaction.
func (p *Persister) lockWAGIssuer(ctx context.Context, issuer, family string) (*wagIssuerRow, error) {
	c := p.Connection(ctx)
	suffix := " ON CONFLICT (nid, issuer) DO UPDATE SET trust_family = hydra_wag_issuer.trust_family"
	if c.Dialect.Name() == "mysql" {
		suffix = " ON DUPLICATE KEY UPDATE trust_family = hydra_wag_issuer.trust_family"
	}
	err := c.RawQuery("INSERT INTO hydra_wag_issuer (nid,issuer,trust_family,selector_name,jwks,key_generation,retired_at,drain_until) VALUES (?,?,?,'','',0,0,0)"+suffix, p.NetworkID(ctx), issuer, family).Exec()
	if err != nil {
		return nil, err
	}
	return p.readWAGIssuer(ctx, issuer)
}

func (p *Persister) readWAGIssuer(ctx context.Context, issuer string) (*wagIssuerRow, error) {
	var row wagIssuerRow
	err := p.Connection(ctx).RawQuery("SELECT issuer,trust_family,selector_name,jwks,key_generation,retired_at,drain_until FROM hydra_wag_issuer WHERE nid=? AND issuer=?", p.NetworkID(ctx), issuer).First(&row)
	return &row, err
}

func partitionHash(value string) string {
	h := sha256.Sum256([]byte(value))
	return hex.EncodeToString(h[:])
}

func partitionKeyHash(name, value string) string {
	if name == "" {
		return partitionHash("dedicated")
	}
	return partitionHash(fmt.Sprintf("shared:%d:%s:%s", len(name), name, value))
}

func (p *Persister) readWAGPartitionFloor(ctx context.Context, issuer, name, value string) (int64, error) {
	var row struct {
		Name  string `db:"selector_name"`
		Value string `db:"selector_value"`
		Floor int64  `db:"issued_at_floor"`
	}
	err := p.Connection(ctx).RawQuery(
		"SELECT selector_name,selector_value,issued_at_floor FROM hydra_wag_partition_floor WHERE nid=? AND issuer=? AND partition_key=?",
		p.NetworkID(ctx), issuer, partitionKeyHash(name, value),
	).First(&row)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if row.Name != name || row.Value != value {
		return 0, nil
	}
	return row.Floor, nil
}

func (p *Persister) CreateWAGProvider(ctx context.Context, in wag.CreateProvider) (*wag.Provider, error) {
	if !wag.ValidIssuer(in.Issuer) {
		return nil, wagBad("Invalid workload issuer.")
	}
	name, value := "", ""
	if in.Selector != nil {
		name, value = in.Selector.Claim, in.Selector.Value
		if !wag.ValidClaim(name) || value == "" {
			return nil, wagBad("Invalid partition selector.")
		}
	}
	if err := in.Policy.Validate(); err != nil {
		return nil, wagBad(err.Error())
	}
	var keys []byte
	if len(in.JWKS) > 0 {
		jwks, err := wag.ParseKeys(in.JWKS)
		if err != nil {
			return nil, wagBad(err.Error())
		}
		keys, err = json.Marshal(jwks)
		if err != nil {
			return nil, err
		}
	}
	enabled := in.Enabled == nil || *in.Enabled
	id, err := uuid.NewV4()
	if err != nil {
		return nil, err
	}
	policy, err := json.Marshal(in.Policy)
	if err != nil {
		return nil, err
	}
	var out *wag.Provider
	err = p.Transaction(ctx, func(ctx context.Context, c *pop.Connection) error {
		row, err := p.lockWAGIssuer(ctx, in.Issuer, "wag")
		if err != nil {
			return err
		}
		if row.Family != "wag" {
			return wagConflict("Issuer belongs to the legacy trust family.")
		}
		if row.Keys == "" {
			if len(keys) == 0 {
				return wagBad("The first registration requires a public JWKS.")
			}
			if row.KeyGeneration > 0 && row.Selector != name && !p.wagDrained(ctx, row) {
				return wagConflict("The previous issuer partition mode is draining.")
			}
			err = c.RawQuery("UPDATE hydra_wag_issuer SET jwks=?, selector_name=?, key_generation=key_generation+1 WHERE nid=? AND issuer=?", string(keys), name, p.NetworkID(ctx), in.Issuer).Exec()
			if err != nil {
				return err
			}
		} else {
			if name != row.Selector {
				return wagConflict("Inconsistent partition selector.")
			}
			if len(keys) > 0 {
				return wagConflict("Use issuer key rotation to replace registered keys.")
			}
		}
		floor, err := p.readWAGPartitionFloor(ctx, in.Issuer, name, value)
		if err != nil {
			return err
		}
		err = c.RawQuery("INSERT INTO hydra_wag_provider (id,nid,issuer,partition_hash,selector_value,policy,enabled,version,generation,issued_at_floor) VALUES (?,?,?,?,?,?,?,1,1,?)", id, p.NetworkID(ctx), in.Issuer, partitionHash(value), value, string(policy), enabled, floor).Exec()
		if err != nil {
			return err
		}
		out, err = p.getWAGProviderRaw(ctx, id)
		return err
	})
	return out, handleWAGError(err)
}

const wagProviderSelect = "SELECT p.id,p.issuer,i.selector_name,p.selector_value,p.policy,p.enabled,p.version,p.generation,p.issued_at_floor,i.key_generation FROM hydra_wag_provider p JOIN hydra_wag_issuer i ON i.nid=p.nid AND i.issuer=p.issuer WHERE p.nid=?"

type wagProviderRow struct {
	ID            uuid.UUID `db:"id"`
	Issuer        string    `db:"issuer"`
	Name          string    `db:"selector_name"`
	Value         string    `db:"selector_value"`
	Policy        string    `db:"policy"`
	Enabled       bool      `db:"enabled"`
	Version       int64     `db:"version"`
	Generation    int64     `db:"generation"`
	Floor         int64     `db:"issued_at_floor"`
	KeyGeneration int64     `db:"key_generation"`
}

func (row *wagProviderRow) provider() (*wag.Provider, error) {
	result := wag.Provider{ID: row.ID, Issuer: row.Issuer, Enabled: row.Enabled, Version: row.Version, Generation: row.Generation, IssuedAtFloor: row.Floor, KeyGeneration: row.KeyGeneration}
	if row.Name != "" {
		result.Selector = &wag.Selector{Claim: row.Name, Value: row.Value}
	}
	err := json.Unmarshal([]byte(row.Policy), &result.Policy)
	return &result, err
}

func (p *Persister) getWAGProviderRaw(ctx context.Context, id uuid.UUID) (*wag.Provider, error) {
	var row wagProviderRow
	if err := p.Connection(ctx).RawQuery(wagProviderSelect+" AND p.id=?", p.NetworkID(ctx), id).First(&row); err != nil {
		return nil, err
	}
	return row.provider()
}

func (p *Persister) GetWAGProvider(ctx context.Context, id uuid.UUID) (*wag.Provider, error) {
	out, err := p.getWAGProviderRaw(ctx, id)
	if err != nil {
		return nil, sqlcon.HandleError(err)
	}
	return out, nil
}

func (p *Persister) ListWAGProviders(ctx context.Context, after string, limit int) ([]wag.Provider, error) {
	q := wagProviderSelect
	args := []interface{}{p.NetworkID(ctx)}
	if after != "" {
		id, err := uuid.FromString(after)
		if err != nil {
			return nil, wagBad("Invalid pagination cursor.")
		}
		q += " AND p.id > ?"
		args = append(args, id)
	}
	if limit < 1 || limit > 500 {
		return nil, wagBad("Page size must be from 1 through 500.")
	}
	var rows []wagProviderRow
	if err := p.Connection(ctx).RawQuery(q+" ORDER BY p.id LIMIT ?", append(args, limit)...).All(&rows); err != nil {
		return nil, err
	}
	out := make([]wag.Provider, 0, len(rows))
	for _, row := range rows {
		v, err := row.provider()
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, nil
}

func (p *Persister) GetWAGIssuer(ctx context.Context, issuer string) (*wag.Issuer, error) {
	row, err := p.readWAGIssuer(ctx, issuer)
	if err != nil {
		return nil, sqlcon.HandleError(err)
	}
	if row.Family != "wag" || row.Keys == "" {
		return nil, sqlcon.ErrNoRows()
	}
	out := wag.Issuer{Issuer: row.Issuer, KeyGeneration: row.KeyGeneration}
	err = json.Unmarshal([]byte(row.Keys), &out.JWKS)
	return &out, err
}

func (p *Persister) MatchWAGProvider(ctx context.Context, issuer string, claims map[string]interface{}) (*wag.Provider, error) {
	row, err := p.readWAGIssuer(ctx, issuer)
	if err != nil {
		return nil, sqlcon.HandleError(err)
	}
	if row.Family != "wag" || row.Keys == "" {
		return nil, sqlcon.ErrNoRows()
	}
	value := ""
	if row.Selector != "" {
		var ok bool
		value, ok = claims[row.Selector].(string)
		if !ok || value == "" {
			return nil, sqlcon.ErrNoRows()
		}
	}
	var reg wagProviderRow
	err = p.Connection(ctx).RawQuery(wagProviderSelect+" AND p.issuer=? AND p.partition_hash=? AND p.enabled=?", p.NetworkID(ctx), issuer, partitionHash(value), true).First(&reg)
	if err != nil {
		return nil, sqlcon.HandleError(err)
	}
	if reg.Value != value || reg.Name != row.Selector || reg.Issuer != issuer {
		return nil, sqlcon.ErrNoRows()
	}
	return reg.provider()
}

// Take the issuer lock before changing a partition. Re-read the partition after
// locking so that a concurrent delete, disable or key rotation is visible.
func (p *Persister) mutateWAG(ctx context.Context, id uuid.UUID, fn func(context.Context, *pop.Connection, *wag.Provider) error) error {
	provider, err := p.GetWAGProvider(ctx, id)
	if err != nil {
		return err
	}
	err = p.Transaction(ctx, func(ctx context.Context, c *pop.Connection) error {
		if _, err = p.lockWAGIssuer(ctx, provider.Issuer, "wag"); err != nil {
			return err
		}
		provider, err = p.getWAGProviderRaw(ctx, id)
		if err != nil {
			return err
		}
		return fn(ctx, c, provider)
	})
	return handleWAGError(err)
}

func (p *Persister) UpdateWAGProvider(ctx context.Context, id uuid.UUID, in wag.UpdateProvider) (*wag.Provider, error) {
	if err := in.Policy.Validate(); err != nil {
		return nil, wagBad(err.Error())
	}
	policy, err := json.Marshal(in.Policy)
	if err != nil {
		return nil, err
	}
	var result *wag.Provider
	err = p.mutateWAG(ctx, id, func(ctx context.Context, c *pop.Connection, prev *wag.Provider) error {
		enabled := prev.Enabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		gen := prev.Generation
		if prev.Enabled && !enabled {
			gen++
		}
		err := c.RawQuery("UPDATE hydra_wag_provider SET policy=?,enabled=?,version=version+1,generation=? WHERE nid=? AND id=?", string(policy), enabled, gen, p.NetworkID(ctx), id).Exec()
		if err != nil {
			return err
		}
		result, err = p.getWAGProviderRaw(ctx, id)
		return err
	})
	return result, err
}

func (p *Persister) RotateWAGKeys(ctx context.Context, id uuid.UUID, raw json.RawMessage) (*wag.Issuer, error) {
	keys, err := wag.ParseKeys(raw)
	if err != nil {
		return nil, wagBad(err.Error())
	}
	data, err := json.Marshal(keys)
	if err != nil {
		return nil, err
	}
	var result *wag.Issuer
	err = p.mutateWAG(ctx, id, func(ctx context.Context, c *pop.Connection, provider *wag.Provider) error {
		err := c.RawQuery("UPDATE hydra_wag_issuer SET jwks=?,key_generation=key_generation+1 WHERE nid=? AND issuer=?", string(data), p.NetworkID(ctx), provider.Issuer).Exec()
		if err != nil {
			return err
		}
		row, err := p.readWAGIssuer(ctx, provider.Issuer)
		if err != nil {
			return err
		}
		out := wag.Issuer{Issuer: row.Issuer, KeyGeneration: row.KeyGeneration}
		if err := json.Unmarshal([]byte(row.Keys), &out.JWKS); err != nil {
			return err
		}
		result = &out
		return nil
	})
	return result, err
}

func (p *Persister) DeleteWAGProvider(ctx context.Context, id uuid.UUID) error {
	return p.mutateWAG(ctx, id, func(ctx context.Context, c *pop.Connection, provider *wag.Provider) error {
		nid := p.NetworkID(ctx)
		name, value := "", ""
		if provider.Selector != nil {
			name, value = provider.Selector.Claim, provider.Selector.Value
		}
		now := p.wagNow()
		floor := now.Unix() + 1
		if provider.IssuedAtFloor > floor {
			floor = provider.IssuedAtFloor
		}
		upsert := " ON CONFLICT (nid, issuer, partition_key) DO UPDATE SET issued_at_floor = CASE WHEN hydra_wag_partition_floor.issued_at_floor > ? THEN hydra_wag_partition_floor.issued_at_floor ELSE ? END"
		if c.Dialect.Name() == "mysql" {
			upsert = " ON DUPLICATE KEY UPDATE issued_at_floor = CASE WHEN issued_at_floor > ? THEN issued_at_floor ELSE ? END"
		}
		if err := c.RawQuery(
			"INSERT INTO hydra_wag_partition_floor (nid,issuer,partition_key,selector_name,selector_value,issued_at_floor) VALUES (?,?,?,?,?,?)"+upsert,
			nid, provider.Issuer, partitionKeyHash(name, value), name, value, floor, floor, floor,
		).Exec(); err != nil {
			return err
		}
		if err := c.RawQuery("DELETE FROM hydra_oauth2_access WHERE nid=? AND wip_id=?", nid, id).Exec(); err != nil {
			return err
		}
		if err := c.RawQuery("DELETE FROM hydra_wag_provider WHERE nid=? AND id=?", nid, id).Exec(); err != nil {
			return err
		}
		var count int
		if err := c.RawQuery("SELECT COUNT(*) FROM hydra_wag_provider WHERE nid=? AND issuer=?", nid, provider.Issuer).First(&count); err != nil {
			return err
		}
		retired := now.Unix()
		until := now.Add(p.r.Config().WAGMaxAssertionLifespan(ctx)+p.r.Config().WAGClockSkew(ctx)).Unix() + 1
		q := "UPDATE hydra_wag_issuer SET retired_at=CASE WHEN retired_at > ? THEN retired_at ELSE ? END,drain_until=CASE WHEN drain_until > ? THEN drain_until ELSE ? END"
		if count == 0 {
			q += ",jwks=''"
		}
		return c.RawQuery(q+" WHERE nid=? AND issuer=?", retired, retired, until, until, nid, provider.Issuer).Exec()
	})
}

func (p *Persister) wagDrained(ctx context.Context, row *wagIssuerRow) bool {
	now := p.wagNow()
	if now.Unix() < row.DrainUntil {
		return false
	}
	if row.RetiredAt == 0 {
		return true
	}
	return now.After(time.Unix(row.RetiredAt, 0).Add(p.r.Config().WAGMaxAssertionLifespan(ctx) + p.r.Config().WAGClockSkew(ctx)))
}

func (p *Persister) TransferWAGIssuer(ctx context.Context, issuer, family string) error {
	if family != "legacy" && family != "wag" {
		return wagBad("Unknown trust family.")
	}
	row, err := p.readWAGIssuer(ctx, issuer)
	if err != nil {
		return sqlcon.HandleError(err)
	}
	err = p.Transaction(ctx, func(ctx context.Context, c *pop.Connection) error {
		row, err = p.lockWAGIssuer(ctx, issuer, row.Family)
		if err != nil {
			return err
		}
		if row.Family == family {
			return nil
		}
		var count int
		table := "hydra_wag_provider"
		if row.Family == "legacy" {
			table = "hydra_oauth2_trusted_jwt_bearer_issuer"
		}
		if err = c.RawQuery("SELECT COUNT(*) FROM "+table+" WHERE nid=? AND issuer=?", p.NetworkID(ctx), issuer).First(&count); err != nil {
			return err
		}
		if count != 0 || !p.wagDrained(ctx, row) {
			return wagConflict("Remove all registrations and allow outstanding assertions to drain.")
		}
		return c.RawQuery("UPDATE hydra_wag_issuer SET trust_family=?,jwks='',selector_name='',retired_at=0,drain_until=0 WHERE nid=? AND issuer=?", family, p.NetworkID(ctx), issuer).Exec()
	})
	return handleWAGError(err)
}

func (p *Persister) legacyIssuerAllowed(ctx context.Context, issuer string) error {
	row, err := p.readWAGIssuer(ctx, issuer)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if row.Family != "legacy" {
		return sqlcon.ErrNoRows()
	}
	return nil
}

// IsWAGIssuerReserved also covers retired issuers while their assertions drain.
func (p *Persister) IsWAGIssuerReserved(ctx context.Context, issuer string) (bool, error) {
	row, err := p.readWAGIssuer(ctx, issuer)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return row.Family == "wag", nil
}

func wagReplayScope(nid uuid.UUID, issuer string, selector *wag.Selector) string {
	h := sha256.New()
	h.Write([]byte("hydra-wag-replay-scope-v1\x00"))
	h.Write(nid[:])
	writeLengthPrefixed := func(s string) {
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], uint32(len(s)))
		h.Write(buf[:])
		h.Write([]byte(s))
	}
	writeLengthPrefixed(issuer)
	if selector == nil {
		h.Write([]byte{'D'})
	} else {
		h.Write([]byte{'S'})
		writeLengthPrefixed(selector.Claim)
		writeLengthPrefixed(selector.Value)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (p *Persister) IsWAGAssertionUsed(ctx context.Context, issuer string, selector *wag.Selector, jti string) (bool, error) {
	nid := p.NetworkID(ctx)
	var expiresAt int64
	err := p.Connection(ctx).RawQuery(
		"SELECT expires_at FROM hydra_wag_replay WHERE nid=? AND replay_scope=? AND jti_hash=?",
		nid, wagReplayScope(nid, issuer, selector), partitionHash(jti),
	).First(&expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, sqlcon.HandleError(err)
	}
	return expiresAt > p.wagNow().Unix(), nil
}

// ConsumeWAGAssertion records a scoped replay tombstone. When called inside a
// transaction, transient serialization conflicts are returned unwrapped so
// popx.Transaction / crdb.ExecuteInTx can retry, while confirmed duplicates map
// to wag.ErrReplay.
func (p *Persister) ConsumeWAGAssertion(ctx context.Context, issuer string, selector *wag.Selector, jti string, expiresAt time.Time) error {
	nid := p.NetworkID(ctx)
	scope := wagReplayScope(nid, issuer, selector)
	jtiHash := partitionHash(jti)
	nowUnix := p.wagNow().Unix()
	c := p.Connection(ctx)
	if err := c.RawQuery(
		"DELETE FROM hydra_wag_replay WHERE nid=? AND replay_scope=? AND jti_hash=? AND expires_at<=?",
		nid, scope, jtiHash, nowUnix,
	).Exec(); err != nil {
		return err
	}
	err := c.RawQuery(
		"INSERT INTO hydra_wag_replay (nid,replay_scope,jti_hash,expires_at) VALUES (?,?,?,?)",
		nid, scope, jtiHash, expiresAt.UTC().Unix(),
	).Exec()
	if err == nil {
		return nil
	}
	handled := sqlcon.HandleError(err)
	if errors.Is(handled, sqlcon.ErrUniqueViolation()) {
		return wag.ErrReplay
	}
	if errors.Is(handled, sqlcon.ErrConcurrentUpdate()) {
		return err
	}
	return handled
}

// LockWAGProviderForIssuance reads the registration and issuer key generation
// inside the issuance transaction, taking a shared row lock on engines that use
// read-committed/repeatable-read locking so concurrent exchanges do not block
// each other while serializing against administrative disable, update, or rotation.
func (p *Persister) LockWAGProviderForIssuance(ctx context.Context, id uuid.UUID) (*wag.Provider, error) {
	c := p.Connection(ctx)
	q := wagProviderSelect + " AND p.id=?"
	switch c.Dialect.Name() {
	case "postgres", "yugabyte":
		q += " FOR SHARE"
	case "mysql":
		q += " LOCK IN SHARE MODE"
	}
	var row wagProviderRow
	if err := c.RawQuery(q, p.NetworkID(ctx), id).First(&row); err != nil {
		handled := sqlcon.HandleError(err)
		if errors.Is(handled, sqlcon.ErrConcurrentUpdate()) {
			return nil, err
		}
		return nil, handled
	}
	return row.provider()
}

func (p *Persister) isWAGProviderGenerationActive(ctx context.Context, id uuid.UUID, gen sql.NullInt64) (bool, error) {
	if !gen.Valid {
		return false, nil
	}
	var row struct {
		Enabled    bool  `db:"enabled"`
		Generation int64 `db:"generation"`
	}
	err := p.Connection(ctx).RawQuery(
		"SELECT enabled,generation FROM hydra_wag_provider WHERE nid=? AND id=?",
		p.NetworkID(ctx), id,
	).First(&row)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, sqlcon.HandleError(err)
	}
	return row.Enabled && row.Generation == gen.Int64, nil
}

func (p *Persister) FlushExpiredWAGReplay(ctx context.Context, notAfter time.Time, limit int, batchSize int) error {
	if limit <= 0 || batchSize <= 0 {
		return nil
	}
	cutoff := p.wagNow()
	if !notAfter.IsZero() && notAfter.Before(cutoff) {
		cutoff = notAfter
	}
	cutoffUnix := cutoff.UTC().Unix()
	nid := p.NetworkID(ctx)
	c := p.Connection(ctx)

	type replayKey struct {
		Scope string `db:"replay_scope"`
		JTI   string `db:"jti_hash"`
	}

	totalDeleted := 0
	for totalDeleted < limit {
		take := batchSize
		if rem := limit - totalDeleted; rem < take {
			take = rem
		}
		var keys []replayKey
		if err := c.RawQuery(
			"SELECT replay_scope,jti_hash FROM hydra_wag_replay WHERE nid=? AND expires_at < ? ORDER BY expires_at LIMIT ?",
			nid, cutoffUnix, take,
		).All(&keys); err != nil {
			return sqlcon.HandleError(err)
		}
		if len(keys) == 0 {
			break
		}
		const maxPredicates = 200
		for start := 0; start < len(keys); start += maxPredicates {
			chunk := keys[start:min(start+maxPredicates, len(keys))]
			clauses := make([]string, len(chunk))
			args := make([]interface{}, 0, 1+2*len(chunk))
			args = append(args, nid)
			for i, k := range chunk {
				clauses[i] = "(replay_scope=? AND jti_hash=?)"
				args = append(args, k.Scope, k.JTI)
			}
			if err := c.RawQuery(
				"DELETE FROM hydra_wag_replay WHERE nid=? AND ("+strings.Join(clauses, " OR ")+")",
				args...,
			).Exec(); err != nil {
				return sqlcon.HandleError(err)
			}
		}
		totalDeleted += len(keys)
		if len(keys) < take {
			break
		}
	}
	return nil
}

// RevokeWAGSubjectTokens deletes every access-token session one workload
// subject holds under one registration. subject is the token subject
// (wag:v1:...), which is unique to that registration. Introspection reports
// the deleted tokens inactive in both formats; JWTs validated offline remain
// usable until they expire.
func (p *Persister) RevokeWAGSubjectTokens(ctx context.Context, id uuid.UUID, subject string) error {
	if _, err := p.GetWAGProvider(ctx, id); err != nil {
		return err
	}
	err := p.Connection(ctx).RawQuery(
		"DELETE FROM hydra_oauth2_access WHERE nid=? AND wip_id=? AND subject=?",
		p.NetworkID(ctx), id, subject,
	).Exec()
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return sqlcon.HandleError(err)
	}
	return nil
}
