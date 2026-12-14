package schedule

import "net/http"

// SetSecBatch sets secBatch and secBatchRows for a test and returns what puts them back.
func SetSecBatch(records, rows int) (restore func()) {
	oldRecords, oldRows := secBatch, secBatchRows
	secBatch, secBatchRows = records, rows
	return func() { secBatch, secBatchRows = oldRecords, oldRows }
}

// GuardBase is the transport a security client's stall guard sends through.
func GuardBase(c *http.Client) http.RoundTripper { return c.Transport.(*stallGuard).base }

// NamesDue is namesDue.
var NamesDue = namesDue

// SetNamesStep has fn told every step of s's names builds, after the step is recorded. Set it
// before s builds: the field is read by the build without a lock.
func (s *Schedules) SetNamesStep(fn func(step string)) { s.namesStep = fn }

// SetExploitDetailsCap sets maxExploitDetailsBytes for a test and returns what puts it back.
func SetExploitDetailsCap(n int) (restore func()) {
	old := maxExploitDetailsBytes
	maxExploitDetailsBytes = n
	return func() { maxExploitDetailsBytes = old }
}

// NucleiDue is nucleiDue.
var NucleiDue = nucleiDue

// NotKeptNames is notKeptNames; NotKeptNamed and ShownRunes are its bounds.
var NotKeptNames = notKeptNames

const NotKeptNamed, ShownRunes = notKeptNamed, shownRunes
