package store

// SetBatchRows lowers the rows a replace statement carries; the returned function restores it.
func SetBatchRows(n int) (restore func()) {
	old := batchRows
	batchRows = n
	return func() { batchRows = old }
}

// SecNamesRankWords is secNamesRankWords.
const SecNamesRankWords = secNamesRankWords
