package app

import (
	"regexp"
	"strconv"
	"strings"
)

// A percentage belongs to one transfer, never to the entire update.
type UpdateProgress struct {
	Stage, Database string
	Received, Total string
	Fraction        float64
	ETA             string
}

var transfer = regexp.MustCompile(`\]\s*([0-9.]+)([KMGT]?i?B)\s*/\s*([0-9.]+)([KMGT]?i?B)\s*$`)
var control = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
var databaseName = regexp.MustCompile(`\b(daily|main|bytecode)\b`)
var patch = regexp.MustCompile(`Downloading database patch #\s*(\d+)`)

func byteCount(raw, unit string) float64 {
	n, _ := strconv.ParseFloat(raw, 64)
	switch unit {
	case "B":
		return n
	case "KiB", "KB":
		return n * 1024
	case "MiB", "MB":
		return n * 1024 * 1024
	case "GiB", "GB":
		return n * 1024 * 1024 * 1024
	}
	return 0
}

func (p *UpdateProgress) observe(line string) string {
	line = strings.TrimSpace(control.ReplaceAllString(line, ""))
	if strings.HasPrefix(line, "Time:") {
		if m := transfer.FindStringSubmatch(line); m != nil {
			now, total := byteCount(m[1], m[2]), byteCount(m[3], m[4])
			// Header probes and small signature sidecars are separate HTTP
			// requests. A completed header must not look like a finished CVD.
			if total >= 16*1024 && now >= 0 {
				p.Stage = "downloading"
				p.Received, p.Total = m[1]+m[2], m[3]+m[4]
				p.Fraction = min(1, now/total)
				p.ETA = ""
				if _, rest, ok := strings.Cut(line, "ETA:"); ok && p.Fraction >= 0.05 && p.Fraction < 1 {
					eta, _, _ := strings.Cut(rest, "[")
					p.ETA = strings.Join(strings.Fields(eta), " ")
				}
			}
			return ""
		}
	}
	stage := ""
	switch {
	case strings.HasPrefix(line, "验证病毒库 / "):
		*p = UpdateProgress{Stage: "loading"}
		return line
	case strings.Contains(line, "Testing database:"):
		stage = "verifying"
	case strings.Contains(line, "database available for download"), patch.MatchString(line), strings.Contains(line, "database available for update"):
		stage = "downloading"
	case strings.Contains(line, "database is up-to-date"), strings.Contains(line, "database is up to date"), strings.Contains(line, " updated (version:"), strings.Contains(line, "Trying to retrieve CVD header"), strings.Contains(line, "ClamAV update process started"):
		stage = "checking"
	}
	if stage != "" {
		db := databaseName.FindString(line)
		if db == "" && stage != "checking" {
			db = p.Database
		}
		*p = UpdateProgress{Stage: stage, Database: db}
	}
	return line
}
