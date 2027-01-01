package localrpc

import "golang.org/x/sys/unix"

// processStatusZombie is SZOMB of sys/proc.h.
const processStatusZombie = 5

func readProcessTable() (map[int]processEntry, error) {
	processes, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	table := make(map[int]processEntry, len(processes))
	for _, process := range processes {
		table[int(process.Proc.P_pid)] = processEntry{parent: int(process.Eproc.Ppid), zombie: process.Proc.P_stat == processStatusZombie}
	}
	return table, nil
}
