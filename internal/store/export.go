package store

import (
	"context"
	"crypto/hmac"
	"errors"
)

const exportBatch = 256

// WalkAudit pins a logical range at the start. Read and authenticate
// small batches before calling consume. No read transaction spans network
// backpressure. A retention overtake fails instead of producing a gap.
func (db *DB) WalkAudit(ctx context.Context, consume func(Event) error) error {
	c, err := Read[chain](db, meta, "chain")
	if err != nil {
		return err
	}
	if !c.valid() {
		return ErrChain
	}
	seq, previous := c.Start, c.Anchor
	items := make([]Event, 0, exportBatch)
	for seq < c.Seq {
		items = items[:0]
		err := db.View(func(tx *Tx) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			current, err := Get[chain](tx, meta, "chain")
			if err != nil {
				return err
			}
			if current.Start > seq {
				return ErrOutsideWindow
			}
			for len(items) < exportBatch && seq < c.Seq {
				seq++
				e, err := Get[Event](tx, audit, sequence(seq))
				if errors.Is(err, ErrNotFound) {
					return ErrChain
				}
				if err != nil {
					return err
				}
				if !tx.authentic(e, seq, previous) {
					return ErrChain
				}
				previous = e.Signature
				items = append(items, e)
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, e := range items {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := consume(e); err != nil {
				return err
			}
		}
	}
	if previous != c.Head {
		return ErrChain
	}
	return ctx.Err()
}

func (c chain) valid() bool {
	if c.Start > c.Seq || c.Seq-c.Start > RetainedEvents {
		return false
	}
	if c.Seq == 0 {
		return c.Head == "" && c.Anchor == ""
	}
	return c.Start < c.Seq && (c.Start == 0 && c.Anchor == "" || c.Start > 0 && len(c.Anchor) == 64) && len(c.Head) == 64
}

func (tx *Tx) authentic(e Event, seq uint64, previous string) bool {
	return e.Seq == seq && e.Previous == previous && hmac.Equal([]byte(e.Signature), []byte(tx.sign(e)))
}
