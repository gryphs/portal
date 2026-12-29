package store

import (
	"context"
	"crypto/hmac"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"
)

const RetainedEvents = 100000

var ErrChain = errors.New("audit integrity check failed")

// The caller only supplies the actor and a small set of non-sensitive
// attributes. Never put passwords, terminal bytes, or file contents here.
type Actor struct {
	Name string `json:"actor"`
	IP   string `json:"ip"`
}

type Event struct {
	Seq uint64    `json:"seq"`
	At  time.Time `json:"at"`
	Actor
	Action    string `json:"action"`
	Target    string `json:"target"`
	Result    string `json:"result"`
	Previous  string `json:"previous"`
	Signature string `json:"signature"`
}

type chain struct {
	Start  uint64
	Seq    uint64
	Anchor string
	Head   string
}

func sequence(n uint64) string {
	return string(binary.BigEndian.AppendUint64(nil, n))
}

func (tx *Tx) sign(e Event) string {
	e.Signature = ""
	b, _ := json.Marshal(e)
	return tx.keys.MAC(b)
}

func (tx *Tx) Audit(actor Actor, action, target, result string) error {
	return tx.appendEvent(actor, action, target, result, RetainedEvents)
}

func (tx *Tx) appendEvent(actor Actor, action, target, result string, keep uint64) error {
	c, err := Get[chain](tx, meta, "chain")
	if err != nil {
		return err
	}
	c.Seq++
	e := Event{
		Seq: c.Seq, At: time.Now().UTC(), Actor: actor,
		Action: action, Target: target, Result: result, Previous: c.Head,
	}
	e.Signature = tx.sign(e)
	c.Head = e.Signature
	if err := tx.Put(audit, sequence(c.Seq), e); err != nil {
		return err
	}
	if c.Seq-c.Start > keep {
		c.Start++
		id := sequence(c.Start)
		oldest, err := Get[Event](tx, audit, id)
		if err != nil {
			return err
		}
		c.Anchor = oldest.Signature
		if err := tx.Delete(audit, id); err != nil {
			return err
		}
	}
	return tx.Put(meta, "chain", c)
}

func (db *DB) Audit(actor Actor, action, target, result string) error {
	return db.Update(func(tx *Tx) error {
		return tx.Audit(actor, action, target, result)
	})
}

func (tx *Tx) verifyAudit(ctx context.Context) error {
	c, err := Get[chain](tx, meta, "chain")
	if err != nil {
		return err
	}
	if c.Start > c.Seq || c.Seq-c.Start > RetainedEvents || (c.Start == 0) != (c.Anchor == "") {
		return ErrChain
	}
	seq, previous := c.Start, c.Anchor
	err = tx.raw.Bucket([]byte(audit)).ForEach(func(k, v []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		seq++
		e, err := decode[Event](tx, audit, string(k), v)
		if err != nil {
			return err
		}
		if string(k) != sequence(seq) || e.Seq != seq || e.Previous != previous ||
			!hmac.Equal([]byte(e.Signature), []byte(tx.sign(e))) {
			return ErrChain
		}
		previous = e.Signature
		return nil
	})
	if err != nil {
		return err
	}
	if seq != c.Seq || previous != c.Head {
		return ErrChain
	}
	return nil
}

// Events is a stable reverse-chronological page. Passing the oldest returned
// sequence as before keeps pagination stable when new events arrive.
func (db *DB) Events(before uint64, limit int, match func(Event) bool) ([]Event, error) {
	return db.EventsContext(context.Background(), before, limit, match)
}

func (db *DB) EventsContext(ctx context.Context, before uint64, limit int, match func(Event) bool) ([]Event, error) {
	out := make([]Event, 0)
	err := db.View(func(tx *Tx) error {
		cur := tx.raw.Bucket([]byte(audit)).Cursor()
		k, v := cur.Last()
		if k != nil && len(k) != 8 {
			return ErrChain
		}
		if before != 0 && k != nil && binary.BigEndian.Uint64(k) >= before {
			cur.Seek([]byte(sequence(before)))
			k, v = cur.Prev()
		}
		for ; k != nil && len(out) < limit; k, v = cur.Prev() {
			if err := ctx.Err(); err != nil {
				return err
			}
			e, err := decode[Event](tx, audit, string(k), v)
			if err != nil {
				return err
			}
			if match == nil || match(e) {
				out = append(out, e)
			}
		}
		return nil
	})
	return out, err
}
