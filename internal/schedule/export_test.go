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
