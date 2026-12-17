package protocol

// PathID identifies a multipath packet number space (RFC 10069, section 2.4).
// It is independent of the local path used for address migration.
type PathID uint32
