package catalog

import (
	"context"

	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// SetBeforeRelease installs the seam called between a make's last check of pending and its
// unlock; the returned function removes it.
func SetBeforeRelease(f func()) (reset func()) {
	beforeRelease = f
	return func() { beforeRelease = nil }
}

// SetAfterBuild installs the seam called after a make has built its snapshot and before it
// takes a number; the returned function removes it.
func SetAfterBuild(f func()) (reset func()) {
	afterBuild = f
	return func() { afterBuild = nil }
}

// SetBeforeTargetsRead installs the seam called by CheckFirst before it reads the targets; the
// returned function removes it.
func SetBeforeTargetsRead(f func()) (reset func()) {
	beforeTargetsRead = f
	return func() { beforeTargetsRead = nil }
}

// SetNucleiAfterSet installs the seam called after a make has read a source's set and before
// it saves the archive; the returned function removes it.
func SetNucleiAfterSet(f func()) (reset func()) {
	nucleiAfterSet = f
	return func() { nucleiAfterSet = nil }
}

// SetNucleiBeforePack installs the seam called before a source's archive is packed (its error
// fails that source's make); the returned function removes it.
func SetNucleiBeforePack(f func(sourceID int32) error) (reset func()) {
	nucleiBeforePack = f
	return func() { nucleiBeforePack = nil }
}

// SetSecurityBeforeRead installs the seam called just before a make of the security set reads
// its rows; the returned function removes it.
func SetSecurityBeforeRead(f func()) (reset func()) {
	securityBeforeRead = f
	return func() { securityBeforeRead = nil }
}

// SetSecurityAfterPart installs the seam called after each part of a make of the security set
// is kept, with the number kept so far (its error fails the make); the returned function
// removes it.
func SetSecurityAfterPart(f func(kept int) error) (reset func()) {
	securityAfterPart = f
	return func() { securityAfterPart = nil }
}

// SetSecurityRead installs the read a make of the security set uses in place of the store's
// ReadSecuritySet; the returned function puts the store's back.
func SetSecurityRead(f func(ctx context.Context, st *store.Store, rule int, each func(secset.Row) error) (store.SecSetInputs, error)) (reset func()) {
	old := securityRead
	securityRead = f
	return func() { securityRead = old }
}

// SetSecurityBeforeNeeded installs the seam called just before a make of the security set reads
// the stored set to decide whether it is needed; the returned function removes it.
func SetSecurityBeforeNeeded(f func()) (reset func()) {
	securityBeforeNeeded = f
	return func() { securityBeforeNeeded = nil }
}

// SetSecurityBeforePartRead installs the seam called just before a security push reads a part's
// bytes from the store; the returned function removes it.
func SetSecurityBeforePartRead(f func()) (reset func()) {
	securityBeforePartRead = f
	return func() { securityBeforePartRead = nil }
}

// SetSecurityBeforeRecheck installs the seam called after a security push of a new pointer has
// uploaded the parts the target lacked, before it reads the stored set again; the returned
// function removes it.
func SetSecurityBeforeRecheck(f func()) (reset func()) {
	securityBeforeRecheck = f
	return func() { securityBeforeRecheck = nil }
}

// SecurityLine is the line a security push's result is logged with.
func SecurityLine(r PushResult) string { return securityLine(r) }

// SetSecurityBeforeDeliveryRead installs the seam called by SecurityDelivery between its read of
// the inputs and its read of the stored set; the returned function removes it.
func SetSecurityBeforeDeliveryRead(f func()) (reset func()) {
	securityBeforeDeliveryRead = f
	return func() { securityBeforeDeliveryRead = nil }
}

// SetTaskStepHook installs the seam called at every write of a task's progress; the returned
// function removes it.
func SetTaskStepHook(f func()) (reset func()) {
	taskStepHook = f
	return func() { taskStepHook = nil }
}

// Begin starts the record of a run (the unexported begin).
func (s *Service) Begin(ctx context.Context, kind store.TaskKind, targetID int32, targetName, by string) *Run {
	return s.begin(ctx, kind, targetID, targetName, by)
}
