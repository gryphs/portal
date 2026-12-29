package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"portal/internal/transport"
)

func readCertificate(path string) (transport.Certificate, error) {
	const limit = 64 << 10
	invalid := errors.New("需要单一公共 PEM 证书，请用 portal cert --pem 导出")
	info, err := os.Lstat(path)
	if err != nil {
		return transport.Certificate{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return transport.Certificate{}, invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return transport.Certificate{}, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(opened, info) {
		return transport.Certificate{}, invalid
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return transport.Certificate{}, err
	}
	defer clear(b)
	block, rest := pem.Decode(b)
	if len(b) > limit || block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 || len(bytes.TrimSpace(rest)) != 0 || !bytes.HasPrefix(bytes.TrimSpace(b), []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(b, []byte("-----BEGIN ")) != 1 {
		return transport.Certificate{}, invalid
	}
	return transport.Describe(block.Bytes)
}

func (c cli) health(ctx context.Context, cfg options) error {
	var cert transport.Certificate
	var err error
	if cfg.certFile != "" {
		cert, err = readCertificate(cfg.certFile)
	} else {
		cert, err = cfg.paths.PublicCertificate()
	}
	if err != nil {
		return fmt.Errorf("读取入口证书失败 (%w)", err)
	}
	report, err := cert.Check(ctx, cfg.ip)
	if err != nil {
		return err
	}
	if cfg.asJSON {
		return json.NewEncoder(c.out).Encode(report)
	}
	_, err = fmt.Fprintf(c.out, "入口      %s\n状态      首页正常，匿名会话已拒绝\n协议      %s · %s · %d ms\nSHA-256   %s\n有效期至  %s\n", report.URL, report.TLS, report.HTTP, report.ElapsedMS, report.Fingerprint, report.Expires.UTC().Format(time.RFC3339))
	return err
}
