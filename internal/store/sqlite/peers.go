package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/JulianStremel/netnoodle/internal/store"
)

func (s *DB) CreateJoinToken(ctx context.Context, hash []byte, role, name string, uses int, expires time.Time) (int64, error) {
	if uses < 1 {
		uses = 1
	}
	r, err := s.db.ExecContext(ctx, `INSERT INTO join_tokens(token_hash, role, name, uses_left, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, hash, role, name, uses, ts(expires), ts(time.Now()))
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (s *DB) ListJoinTokens(ctx context.Context, now time.Time) ([]store.JoinToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, role, name, uses_left, expires_at, created_at FROM join_tokens
		WHERE uses_left > 0 AND expires_at > ? ORDER BY id`, ts(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.JoinToken{}
	for rows.Next() {
		var j store.JoinToken
		var exp, created string
		if err := rows.Scan(&j.ID, &j.Role, &j.Name, &j.UsesLeft, &exp, &created); err != nil {
			return nil, err
		}
		j.Expires, j.Created = parseTS(exp), parseTS(created)
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *DB) DeleteJoinToken(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM join_tokens WHERE id = ?`, id)
	return err
}

// Enroll consumes one use of a join token and creates the peer, in one
// transaction. A join token with a fixed name ignores the requested name.
func (s *DB) Enroll(ctx context.Context, joinHash []byte, name string, tokenHash []byte, now time.Time, allow func(name string) error) (store.Peer, error) {
	var p store.Peer
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return p, err
	}
	defer tx.Rollback()

	var jid int64
	var role, fixed string
	err = tx.QueryRowContext(ctx, `SELECT id, role, name FROM join_tokens
		WHERE token_hash = ? AND uses_left > 0 AND expires_at > ?`, joinHash, ts(now)).Scan(&jid, &role, &fixed)
	if err != nil {
		return p, notFound(err)
	}
	if fixed != "" {
		name = fixed
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return p, errors.New("peer name is required")
	}
	if allow != nil {
		if err := allow(name); err != nil {
			return p, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE join_tokens SET uses_left = uses_left - 1 WHERE id = ?`, jid); err != nil {
		return p, err
	}
	r, err := tx.ExecContext(ctx, `INSERT INTO peers(name, role, token_hash, created_at, last_seen) VALUES (?, ?, ?, ?, ?)`,
		name, role, tokenHash, ts(now), ts(now))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return p, store.ErrConflict
		}
		return p, err
	}
	p.ID, _ = r.LastInsertId()
	if _, err := tx.ExecContext(ctx, `UPDATE onboarding SET peer_id=?,state='enrolled',updated=? WHERE join_id=? AND state='created' AND expires>?`, p.ID, ts(now), jid, ts(now)); err != nil {
		return p, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM onboarding WHERE peer_id=? AND state='enrolled')`, p.ID).Scan(&p.Provisional); err != nil {
		return p, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE peers SET provisional=? WHERE id=?`, p.Provisional, p.ID); err != nil {
		return p, err
	}
	p.Name, p.Role, p.Created, p.LastSeen = name, role, now, now
	return p, tx.Commit()
}

func scanPeer(row interface{ Scan(...any) error }) (store.Peer, error) {
	var p store.Peer
	var created string
	var last sql.NullString
	var disabled int
	err := row.Scan(&p.ID, &p.Name, &p.Role, &disabled, &created, &last, &p.Version, &p.Provisional)
	if err != nil {
		return p, notFound(err)
	}
	p.Disabled = disabled != 0
	p.Created = parseTS(created)
	if last.Valid {
		p.LastSeen = parseTS(last.String)
	}
	return p, nil
}

func (s *DB) PeerByToken(ctx context.Context, hash []byte) (store.Peer, error) {
	return scanPeer(s.db.QueryRowContext(ctx, `SELECT id, name, role, disabled, created_at, last_seen, version, provisional
		FROM peers WHERE token_hash = ? AND removed_at = ''`, hash))
}

func (s *DB) TouchPeer(ctx context.Context, id int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE peers SET last_seen = ? WHERE id = ?`, ts(now), id)
	return err
}

func (s *DB) ListPeers(ctx context.Context) ([]store.Peer, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, role, disabled, created_at, last_seen, version, provisional FROM peers WHERE removed_at = '' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.Peer{}
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *DB) SetPeerDisabled(ctx context.Context, id int64, disabled bool) error {
	d := 0
	if disabled {
		d = 1
	}
	r, err := s.db.ExecContext(ctx, `UPDATE peers SET disabled = ? WHERE id = ? AND removed_at = ''`, d, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// SetPeerVersion records the most recently reported software version.
func (s *DB) SetPeerVersion(ctx context.Context, id int64, version string) error {
	return affected(s.db.ExecContext(ctx, `UPDATE peers SET version=? WHERE id=?`, version, id))
}

// activeActionsSQL counts an actor's actions that may still be in effect:
// revertible orders that ran or may have run and were not reverted, failed
// orders with a precautionary revert still scheduled, and open reverts.
const activeActionsSQL = `SELECT COUNT(*) FROM orders WHERE actor_peer_id=? AND (
	(revert=0 AND reverted=0 AND revert_action<>'' AND state IN ('sent','done','uncertain'))
	OR (revert=0 AND reverted=0 AND revert_action<>'' AND state='failed' AND revert_due_at<>'')
	OR (revert=1 AND state IN ('queued','sent')))`

// RemovePeer removes a peer in one transaction. See store.Peers.
func (s *DB) RemovePeer(ctx context.Context, id int64, opts store.RemovePeerOptions, now time.Time) (store.RemovePeerResult, error) {
	var res store.RemovePeerResult
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	p, err := scanPeer(tx.QueryRowContext(ctx, `SELECT id, name, role, disabled, created_at, last_seen, version, provisional
		FROM peers WHERE id = ? AND name = ? AND removed_at = ''`, id, opts.Name))
	if err != nil {
		return res, err
	}
	// A reused ID with the same name is another peer; it has another
	// creation time.
	if !p.Created.Equal(opts.Created) {
		return res, store.ErrNotFound
	}
	res.Peer = p
	if err = tx.QueryRowContext(ctx, activeActionsSQL, id).Scan(&res.ActiveActions); err != nil {
		return res, err
	}
	if res.ActiveActions > 0 && !opts.KeepActions {
		return res, store.ErrActiveActions
	}
	// Queued orders can no longer be delivered. Their proposals need a new
	// approval, as after the kill switch. A proposal whose finding came back
	// meanwhile has a newer open proposal; it ends as failed instead.
	const queuedProposals = `id IN (SELECT proposal_id FROM orders WHERE actor_peer_id=? AND state='queued' AND revert=0)`
	const newerOpen = `EXISTS(SELECT 1 FROM proposals q WHERE q.id<>proposals.id AND q.device_id=proposals.device_id AND q.vuln_id=proposals.vuln_id AND q.action=proposals.action AND q.merge_key=proposals.merge_key
		AND q.state NOT IN ('approved','rejected','ordered','done','failed','no-actor','reverted','resolved'))`
	if _, err = tx.ExecContext(ctx, `UPDATE proposals SET state='failed',reason='actor removed',updated_at=? WHERE `+queuedProposals+` AND `+newerOpen, ts(now), id); err != nil {
		return res, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE proposals SET state='pending',tier='approve',target_snapshot='[]',target_reported_elsewhere='{}',override_agent_only=0,decided_user='',decided_at='',reason='actor removed',updated_at=?,expires_at=?
		WHERE `+queuedProposals+` AND NOT `+newerOpen, ts(now), ts(now.Add(7*24*time.Hour)), id); err != nil {
		return res, err
	}
	r, err := tx.ExecContext(ctx, `UPDATE orders SET state='cancelled',message='actor removed',done_at=? WHERE actor_peer_id=? AND state='queued'`, ts(now), id)
	if err != nil {
		return res, err
	}
	n, _ := r.RowsAffected()
	res.CancelledOrders = int(n)
	// Nobody can execute a revert for this actor any more.
	if _, err = tx.ExecContext(ctx, `UPDATE orders SET revert_due_at='' WHERE actor_peer_id=? AND revert=0`, id); err != nil {
		return res, err
	}
	var orders int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM orders WHERE actor_peer_id=?`, id).Scan(&orders); err != nil {
		return res, err
	}
	// Open installations of this peer end; their join tokens are used up.
	// Keep consumed rows: SQLite can reuse a deleted integer primary key.
	if _, err = tx.ExecContext(ctx, `UPDATE join_tokens SET uses_left=0 WHERE name=? OR id IN (SELECT join_id FROM onboarding WHERE peer_id=?)`, p.Name, id); err != nil {
		return res, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE onboarding SET state='aborted',error='peer removed',updated=? WHERE (peer_id=? OR name=?) AND state IN ('created','enrolled','connected')`, ts(now), id, p.Name); err != nil {
		return res, err
	}
	if opts.ForgetDevices {
		if res.DevicesRemoved, res.DevicesKept, err = forgetDevices(ctx, tx, p.Name); err != nil {
			return res, err
		}
	}
	if orders > 0 {
		// Orders refer to the peer; keep the row as history.
		res.Retained = true
		if _, err = tx.ExecContext(ctx, `DELETE FROM pull_peers WHERE peer_id=?`, id); err != nil {
			return res, err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE peers SET disabled=1,provisional=0,token_hash=randomblob(32),removed_at=?,name=name||' (removed #'||id||')' WHERE id=?`, ts(now), id); err != nil {
			return res, err
		}
	} else if _, err = tx.ExecContext(ctx, `DELETE FROM peers WHERE id=?`, id); err != nil {
		return res, err
	}
	return res, tx.Commit()
}

// forgetDevices deletes the devices that only the given source reported.
// A device whose proposals have orders stays, because orders are history.
func forgetDevices(ctx context.Context, tx *sql.Tx, source string) (removed, kept int, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT d.id, EXISTS(SELECT 1 FROM orders o JOIN proposals p ON p.id=o.proposal_id WHERE p.device_id=d.id)
		FROM devices d
		WHERE EXISTS(SELECT 1 FROM device_sources s WHERE s.device_id=d.id AND s.source=?)
		AND NOT EXISTS(SELECT 1 FROM device_sources s WHERE s.device_id=d.id AND s.source<>?)`, source, source)
	if err != nil {
		return 0, 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		var ordered bool
		if err = rows.Scan(&id, &ordered); err != nil {
			rows.Close()
			return 0, 0, err
		}
		if ordered {
			kept++
		} else {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, 0, err
	}
	for _, id := range ids {
		if _, err = tx.ExecContext(ctx, `DELETE FROM devices WHERE id=?`, id); err != nil {
			return 0, 0, err
		}
	}
	return len(ids), kept, nil
}
