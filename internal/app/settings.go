package app

import (
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"clamav-gui/internal/clamav"
	"clamav-gui/internal/processcheck"
)

type ActivityOptions struct {
	HistoryLimit, JournalLimit, NotifySeconds int
	MuteAlerts, MuteWarnings, PrivateCopy     bool
}

func DefaultActivity() ActivityOptions {
	return ActivityOptions{HistoryLimit: 50, JournalLimit: 100, NotifySeconds: 60, PrivateCopy: true}
}
func (a ActivityOptions) Valid() bool {
	return a.HistoryLimit >= 50 && a.HistoryLimit <= 500 && a.JournalLimit >= 50 && a.JournalLimit <= 500 && a.NotifySeconds >= 0 && a.NotifySeconds <= 3600
}
func (s *Service) activityOptions() ActivityOptions {
	cfg, err := s.LoadSettings()
	if err != nil {
		return DefaultActivity()
	}
	return cfg.Activity
}

type Settings struct {
	Inspection              processcheck.Options
	KeepProcessDetails      bool
	Activity                ActivityOptions
	Admin                   bool
	ScanPolicy              clamav.Policy
	WatchPath               string
	Prevention              bool
	LocalWatch, SystemWatch clamav.Protection
	Proxy                   string
	English                 bool
}

var hostname = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)

func ParseProxy(value string) (*url.URL, error) {
	if value == "" {
		return nil, nil
	}
	u, err := url.Parse(value)
	if err == nil && (u.Scheme == "http" || u.Scheme == "socks5h") && u.User == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" &&
		(hostname.MatchString(u.Hostname()) || net.ParseIP(u.Hostname()) != nil) && !strings.ContainsAny(value, "\r\n#%") {
		port, e := strconv.Atoi(u.Port())
		if e == nil && port > 0 && port <= 65535 && u.Host == net.JoinHostPort(u.Hostname(), u.Port()) {
			return u, nil
		}
	}
	return nil, errors.New("代理格式 / Proxy format: http://host:port or socks5h://host:port")
}

func (s *Service) LoadSettings() (Settings, error) {
	defaults := Settings{Inspection: processcheck.Defaults(), Activity: DefaultActivity(), Prevention: true, LocalWatch: clamav.DefaultProtection(false), SystemWatch: clamav.DefaultProtection(true), ScanPolicy: clamav.DefaultPolicy(), Proxy: "http://127.0.0.1:8090"}
	cfg := defaults
	err := readJSON(filepath.Join(s.Dir, "settings.json"), &cfg, 256<<10)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return defaults, err
	}
	if !cfg.Inspection.Valid() {
		cfg.Inspection = defaults.Inspection
	}
	if !cfg.Activity.Valid() {
		cfg.Activity = DefaultActivity()
	}
	if err := errors.Join(cfg.ScanPolicy.Validate(), cfg.LocalWatch.Validate(), cfg.SystemWatch.Validate()); err != nil {
		return defaults, err
	}
	if _, err := ParseProxy(cfg.Proxy); err != nil {
		return defaults, err
	}
	return cfg, nil
}

func (s *Service) SaveSettings(cfg Settings) error {
	if cfg.Inspection.Mode == "" {
		cfg.Inspection.Mode = processcheck.Volatile
	}
	if cfg.Inspection.MaxMiB == 0 {
		cfg.Inspection.MaxMiB = clamav.DefaultImageMiB
	}
	if !cfg.Inspection.Valid() {
		return errors.New("invalid inspection options")
	}
	if cfg.Activity == (ActivityOptions{}) {
		cfg.Activity = DefaultActivity()
	}
	if !cfg.Activity.Valid() {
		return errors.New("记录或提醒设置超出范围 / Invalid activity options")
	}
	if cfg.LocalWatch.MaxMiB == 0 {
		cfg.LocalWatch = clamav.DefaultProtection(false)
	}
	if cfg.SystemWatch.MaxMiB == 0 {
		cfg.SystemWatch = clamav.DefaultProtection(true)
	}
	if err := errors.Join(cfg.LocalWatch.Validate(), cfg.SystemWatch.Validate()); err != nil {
		return err
	}
	if err := cfg.ScanPolicy.Validate(); err != nil {
		return err
	}
	if _, err := ParseProxy(cfg.Proxy); err != nil {
		return err
	}
	return saveJSON(filepath.Join(s.Dir, "settings.json"), cfg)
}
