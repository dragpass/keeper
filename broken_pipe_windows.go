package main

// handleBrokenPipe has nothing to do on Windows: there is no SIGPIPE, and a
// write to a closed pipe returns an error.
func handleBrokenPipe() {}
