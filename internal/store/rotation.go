package store

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"

	bolt "go.etcd.io/bbolt"
)

// RotateTo rebuilds into a fresh, exclusive file. Never copy old pages or
// obsolete envelopes into this database. All input is authenticated in one
// consistent view, including the complete retained audit chain.
func (db *DB) RotateTo(path string, newMaster []byte) error {
	return db.View(func(source *Tx) error {
		if err := source.verifyAudit(context.Background()); err != nil {
			return err
		}
		if err := source.raw.ForEach(func(name []byte, _ *bolt.Bucket) error {
			if !slices.Contains(allBuckets, Bucket(name)) {
				return ErrSchema
			}
			return nil
		}); err != nil {
			return err
		}
		return initialize(path, newMaster, db.keys, func(dest *Tx) error {
			for _, bucket := range allBuckets {
				to := dest.raw.Bucket([]byte(bucket))
				to.FillPercent = 0.9
				err := source.raw.Bucket([]byte(bucket)).ForEach(func(id, value []byte) error {
					if bucket == meta && bytes.Equal(id, header) {
						return nil
					}
					aad := binding(bucket, string(id))
					plain, err := source.keys.Open(value, aad)
					if err != nil {
						return err
					}
					defer clear(plain)
					if !json.Valid(plain) {
						return ErrSchema
					}
					return to.Put(id, dest.keys.Seal(plain, aad))
				})
				if err != nil {
					return err
				}
			}
			return dest.Audit(Actor{Name: "local"}, "platform.rotate-key", "", "ok")
		})
	})
}
