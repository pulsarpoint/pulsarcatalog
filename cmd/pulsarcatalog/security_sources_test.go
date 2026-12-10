package main

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
)

// productionSecuritySources is what serve reads the security lists from outside the tests.
var productionSecuritySources func() *schedule.SecuritySources

// TestMain takes the security lists' sources away from serve before any test runs: every list is
// due on an empty database and serve's first tick runs at start, so serve under test would
// otherwise ask the lists' public hosts.
func TestMain(m *testing.M) {
	productionSecuritySources = securitySources
	securitySources = func() *schedule.SecuritySources { return nil }
	os.Exit(m.Run())
}

// serve under test has no security list to read, so it starts no request to a real host.
func TestServeUnderTestReadsNoSecurityList(t *testing.T) {
	sched, closeSchedules := openSchedules(t.Context(), &config.Config{}, nil, nil, func(string, ...any) {}, func() {})
	defer closeSchedules()
	if sched.SecurityConfigured() {
		t.Error("serve under test has the security lists' sources")
	}
}

// PC_SECURITY_SCHEDULE=off reaches the schedules: the lists keep their sources (the cards and
// "Import now" work) and the tick leaves them alone, which serve logs once.
func TestServePassesTheSecuritySchedule(t *testing.T) {
	old := securitySources
	t.Cleanup(func() { securitySources = old })
	securitySources = func() *schedule.SecuritySources { return &schedule.SecuritySources{} } // never asked here
	for _, on := range []bool{true, false} {
		var logged []string
		logf := func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
		sched, closeSchedules := openSchedules(t.Context(), &config.Config{SecuritySchedule: on}, nil, nil, logf, func() {})
		closeSchedules()
		if !sched.SecurityConfigured() || sched.SecurityScheduled() != on {
			t.Errorf("schedule %v: configured %v, scheduled %v", on, sched.SecurityConfigured(), sched.SecurityScheduled())
		}
		said := slices.ContainsFunc(logged, func(l string) bool { return strings.Contains(l, "PC_SECURITY_SCHEDULE=off") })
		if said == on {
			t.Errorf("schedule %v: logged %q", on, logged)
		}
	}
}
