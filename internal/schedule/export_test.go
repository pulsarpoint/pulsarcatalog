package schedule

// SetSecBatch sets secBatch and secBatchRows for a test and returns what puts them back.
func SetSecBatch(records, rows int) (restore func()) {
	oldRecords, oldRows := secBatch, secBatchRows
	secBatch, secBatchRows = records, rows
	return func() { secBatch, secBatchRows = oldRecords, oldRows }
}
