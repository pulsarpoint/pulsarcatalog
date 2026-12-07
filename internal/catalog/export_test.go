package catalog

// SetBeforeRelease installs the seam called between a publish's last check of pending and its
// unlock; the returned function removes it.
func SetBeforeRelease(f func()) (reset func()) {
	beforeRelease = f
	return func() { beforeRelease = nil }
}
