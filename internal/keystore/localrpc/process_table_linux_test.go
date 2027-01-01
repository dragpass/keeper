package localrpc

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func readProcessTable() (map[int]processEntry, error) {
	directories, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	table := map[int]processEntry{}
	for _, directory := range directories {
		pid, err := strconv.Atoi(directory.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile("/proc/" + directory.Name() + "/stat")
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			continue // ended since the directory was read
		}
		if err != nil {
			return nil, err
		}
		// pid (name) state parent ...; the name may hold spaces and brackets.
		fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
		if len(fields) < 2 {
			return nil, fmt.Errorf("process %d has no state", pid)
		}
		parent, err := strconv.Atoi(fields[1])
		if err != nil {
			return nil, err
		}
		table[pid] = processEntry{parent: parent, zombie: fields[0] == "Z"}
	}
	return table, nil
}
