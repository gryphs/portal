package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"

	"portal/internal/store"
	"portal/internal/vault"
)

func (c cli) verify(ctx context.Context, db *store.DB, cfg options) error {
	var reference *store.Checkpoint
	if cfg.from != "" {
		raw, err := vault.ReadPrivate(cfg.from, store.MaxCheckpointBytes)
		if err != nil {
			return err
		}
		reference, err = store.ParseCheckpoint(raw)
		if err != nil {
			return err
		}
	}
	var save func(store.Checkpoint) error
	if cfg.out != "" {
		root, err := vault.OpenPrivateRoot(filepath.Dir(cfg.out))
		if err != nil {
			return err
		}
		defer root.Close()
		save = func(p store.Checkpoint) error {
			if p.Seq == 0 {
				return store.ErrCheckpoint
			}
			data, err := json.MarshalIndent(p, "", "  ")
			if err != nil {
				return err
			}
			return vault.WriteNewAt(root, filepath.Base(cfg.out), append(data, '\n'))
		}
	}
	result, err := db.Inspect(ctx, reference)
	if err != nil {
		return err
	}
	if save != nil {
		if err := save(result.Checkpoint); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "新检查点已写入，请通过独立渠道安全保管。")
	}
	fmt.Fprintf(c.out, "所有加密记录和保留的审计链均通过校验。共 %d 条，范围 #%d 至 #%d。\n", result.Count, result.First, result.Checkpoint.Seq)
	if result.Checked != 0 {
		fmt.Fprintf(c.out, "检查点 #%d 的签名与当前历史一致。\n", result.Checked)
	}
	if result.Checkpoint.Seq != 0 {
		fmt.Fprintln(c.out, "审计链头", result.Checkpoint.Signature)
	}
	return nil
}
