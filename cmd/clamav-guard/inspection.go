package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"time"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/processcheck"
	"clamav-gui/internal/system"
)

func inspect(mode, anonymous, normal, limit string) error {
	maxMiB, parseErr := strconv.Atoi(limit)
	opts := processcheck.Options{IncludeNormal: normal == "true", MaxMiB: maxMiB, Mode: processcheck.Mode(mode), Anonymous: anonymous == "true"}
	if parseErr != nil || !opts.Valid() || (normal != "true" && normal != "false") || (anonymous != "true" && anonymous != "false") {
		return errors.New("invalid inspection arguments")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	go func() { var b [1]byte; _, _ = os.Stdin.Read(b[:]); cancel() }()
	var scan clamav.ImageScanner
	var err error
	if opts.Mode != processcheck.Maps {
		e := clamav.Engine{Tools: system.Tools{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}, DBDirs: []string{"/var/lib/clamav", "/usr/local/share/clamav", "/var/db/clamav", "/usr/share/clamav"}}
		scan, err = e.ImageScanner(ctx, true, opts.MaxMiB)
		if err != nil {
			return err
		}
	}
	enc := json.NewEncoder(os.Stdout)
	progress := func(r processcheck.Result) {
		if enc.Encode(processcheck.Message{Result: r}) != nil {
			cancel()
		}
	}
	result, err := processcheck.Inspect(ctx, opts, scan, progress)
	if sendErr := enc.Encode(processcheck.Message{Done: err == nil, Result: result}); sendErr != nil {
		return sendErr
	}
	return err
}
