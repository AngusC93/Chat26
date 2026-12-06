package c2s

// LockOwner takes the owner lock tests check is not held for long.
func (srv *Server) LockOwner(owner string) func() { return srv.locks.lock(owner) }
