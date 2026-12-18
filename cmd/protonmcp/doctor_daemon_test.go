package main

import (
	"strings"
	"testing"
	"time"
)

func TestDaemonLineStartingIsNotAFailure(t *testing.T) {
	state, detail, fix := daemonLine(true, true, 4242, false)
	if state != stateWarn {
		t.Fatalf("state = %v, want warn", state)
	}
	if !strings.Contains(detail, "Touch ID") || !strings.Contains(detail, "4242") {
		t.Fatalf("detail = %q", detail)
	}
	if strings.Contains(detail, "isn't accepting") {
		t.Fatalf("starting daemon used the down message: %q", detail)
	}
	if !strings.Contains(fix, "Touch ID") {
		t.Fatalf("fix = %q", fix)
	}
}

func TestDaemonLineDownDoesNotWaitOrBlameTouchID(t *testing.T) {
	cases := []struct {
		name      string
		installed bool
		loaded    bool
		pid       int
		want      string
	}{
		{"missing", false, false, 0, "not installed"},
		{"not loaded", true, false, 0, "not loaded"},
		{"exited", true, true, 0, "isn't accepting connections"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if startupWaitNeeded(tt.pid, false) {
				t.Fatal("doctor would poll a daemon that is not running")
			}
			state, detail, _ := daemonLine(tt.installed, tt.loaded, tt.pid, false)
			if state != stateFail {
				t.Fatalf("state = %v, want fail", state)
			}
			if !strings.Contains(detail, tt.want) {
				t.Fatalf("detail = %q, want %q", detail, tt.want)
			}
			if strings.Contains(detail, "Touch ID") {
				t.Fatalf("down daemon blamed Touch ID: %q", detail)
			}
		})
	}
}

func TestDaemonLineHealthy(t *testing.T) {
	state, detail, fix := daemonLine(true, true, 7, true)
	if state != stateOK || !strings.Contains(detail, "pid 7") || fix != "" {
		t.Fatalf("state=%v detail=%q fix=%q", state, detail, fix)
	}
}

func TestPollSocketDoesNotUseTheWallClock(t *testing.T) {
	clock := time.Unix(1_000, 0)
	calls := 0
	sleeps := 0
	wall := time.Now()
	up := pollSocket(2*time.Second, 100*time.Millisecond,
		func(d time.Duration) {
			sleeps++
			clock = clock.Add(d)
		},
		func() time.Time { return clock },
		func() bool {
			calls++
			return false
		},
	)
	if up {
		t.Fatal("probe succeeded")
	}
	if time.Since(wall) > 200*time.Millisecond {
		t.Fatal("poll waited on the wall clock")
	}
	if calls < 2 || sleeps < 1 {
		t.Fatalf("calls=%d sleeps=%d", calls, sleeps)
	}
}

func TestPollSocketReturnsWhenTheSocketOpens(t *testing.T) {
	start := time.Unix(2_000, 0)
	clock := start
	calls := 0
	up := pollSocket(2*time.Second, 100*time.Millisecond,
		func(d time.Duration) { clock = clock.Add(d) },
		func() time.Time { return clock },
		func() bool {
			calls++
			return calls == 3
		},
	)
	if !up {
		t.Fatal("probe did not succeed")
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
}

func TestStartupWaitRereadsPIDAfterThePoll(t *testing.T) {
	reads := 0
	pid, up := daemonPIDAfterWait(4242, false, func() bool { return false }, func() int {
		reads++
		return 0
	})
	if reads != 1 || pid != 0 || up {
		t.Fatalf("pid=%d up=%v reads=%d", pid, up, reads)
	}
	state, detail, _ := daemonLine(true, true, pid, up)
	if state != stateFail || !strings.Contains(detail, "isn't accepting") {
		t.Fatalf("exited during poll: state=%v detail=%q", state, detail)
	}
	if strings.Contains(detail, "Touch ID") {
		t.Fatalf("dead process still blamed Touch ID: %q", detail)
	}

	pid, up = daemonPIDAfterWait(4242, false, func() bool { return false }, func() int { return 4242 })
	state, detail, _ = daemonLine(true, true, pid, up)
	if state != stateWarn || !strings.Contains(detail, "4242") {
		t.Fatalf("still alive: state=%v detail=%q", state, detail)
	}

	pid, up = daemonPIDAfterWait(0, false, func() bool {
		t.Fatal("polled a daemon that was already down")
		return false
	}, func() int {
		t.Fatal("reread pid when no wait was needed")
		return 9
	})
	if pid != 0 || up {
		t.Fatalf("already down: pid=%d up=%v", pid, up)
	}
}

func TestStartupWaitOnlyWhileTheProcessIsUp(t *testing.T) {
	if startupWaitNeeded(0, false) || startupWaitNeeded(9, true) {
		t.Fatal("wait condition is inverted")
	}
	if !startupWaitNeeded(9, false) {
		t.Fatal("a live process with no socket should be polled")
	}
}
