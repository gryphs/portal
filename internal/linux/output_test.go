package linux

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestBoundedDiskSelection(t *testing.T) {
	var raw bytes.Buffer
	all := make([]DiskItem, 0, 10000)
	var sum uint64
	for i := 9999; i >= 0; i-- {
		item := DiskItem{Path: fmt.Sprintf("/dir/f%05d", i), Bytes: uint64(i * 73 % 23)}
		fmt.Fprintf(&raw, "%d\t.%s\x00", item.Bytes, strings.TrimPrefix(item.Path, "/dir"))
		all = append(all, item)
		sum += item.Bytes
	}
	slices.SortFunc(all, compareItem)
	var other uint64
	for _, item := range all[100:] {
		other += item.Bytes
	}
	for _, large := range []bool{false, true} {
		data := bytes.Clone(raw.Bytes())
		total := sum
		if !large {
			total += 200
			data = fmt.Appendf(data, "%d\t.\x00", total)
		}
		data = append(data, "23\t/elsewhere\x00\x00portal-status=0\x00"...)
		report, err := parseDisk("/dir", data, large)
		if err != nil || !report.Partial || report.Count != len(all) || report.Total != total ||
			report.Direct != total-sum || report.Other != other || cap(report.Items) > 100 || !slices.Equal(report.Items, all[:100]) {
			t.Fatalf("incorrect selection or totals: %+v %v", report, err)
		}
	}
	for _, raw := range []string{"1\t.\x002\t.\x00", "18446744073709551615\t./a\x001\t./b\x00"} {
		if _, err := parseDisk("/dir", []byte(raw+"\x00portal-status=0\x00"), false); !errors.Is(err, ErrFormat) {
			t.Fatal("duplicate root or overflowing count accepted", err)
		}
	}
}

func TestBoundedOutputRecords(t *testing.T) {
	r := &stub{data: strings.Repeat("x\n", 1<<20)}
	if lines, err := Logs(r, LogQuery{Source: "auth", Limit: 30}); err != nil || len(lines) != 30 {
		t.Fatal("excessive plain log output", err)
	}
	r.data = strings.Repeat("{\"MESSAGE\":\"sample\"}\n", 10000)
	if lines, err := Logs(r, LogQuery{Source: "journal", Window: "1h", Limit: 50}); err != nil || len(lines) != 50 {
		t.Fatal("excessive journal output", err)
	}
	r.data = strings.Repeat("123 root 3.2 0.1 200 820 S agent\n", 3000)
	if ps, err := Processes(r); err != nil || len(ps) != 2000 {
		t.Fatal("process cap", err)
	}
	for _, s := range []string{"", "unexpected input", strings.Repeat(" ", 4097)} {
		r.data = s
		if _, err := Processes(r); err == nil {
			t.Fatal("accepted invalid process output")
		}
	}
	var files strings.Builder
	files.WriteByte(0)
	for i := range maxServices + 1 {
		fmt.Fprintf(&files, "task-%d.service enabled\n", i)
	}
	r.data = files.String()
	if _, err := Services(r); !errors.Is(err, ErrTooLarge) {
		t.Fatal("missing service limit", err)
	}
	r.data = strings.Repeat("\x00", 256<<10)
	if _, err := Security(r); !errors.Is(err, ErrFormat) {
		t.Fatal(err)
	}
	if _, err := Firewall(r); !errors.Is(err, ErrFormat) {
		t.Fatal(err)
	}
}
