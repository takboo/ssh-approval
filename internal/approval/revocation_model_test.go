package approval

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// This finite model starts with one ready task and one owner of proxy shutdown
// (Receive). Each of two clients can use one connection and send one request.
// A copied reply represents completed proxy I/O, not receipt by a peer or a
// guarantee about when the upstream agent performs the signing operation.
type revocationClient uint8

const (
	clientUnused revocationClient = iota
	clientAccepted
	clientDialed
	clientRegistered
	clientSignPending
	clientReplyCopied
	clientSocketsClosed
	clientDone
)

func (c revocationClient) liveInProxy() bool {
	return c == clientRegistered || c == clientSignPending || c == clientReplyCopied
}

type revocationState struct {
	clients        [2]revocationClient
	closeRequested bool
	expired        bool
	sealed         bool
	acceptLoopDone bool
	returned       bool
}

func (s revocationState) drained() bool {
	return s.acceptLoopDone &&
		!slices.ContainsFunc(s.clients[:], func(c revocationClient) bool {
			return c != clientUnused && c != clientDone
		})
}

type revocationFault uint8

const (
	revocationIntact revocationFault = iota
	revocationSkipClosedCheck
	revocationSkipSocketSweep
	revocationSkipWait
)

func (s revocationState) successors(fault revocationFault, emit func(string, revocationState)) {
	if s.returned {
		return
	}
	if !s.closeRequested {
		next := s
		next.closeRequested = true
		emit("close RPC signals Receive", next)
	}
	if !s.expired {
		next := s
		next.expired = true
		emit("hard expiry becomes due", next)
	}
	if !s.sealed && (s.closeRequested || s.expired) {
		// Snapshot at the end of agentProxy.Close's critical section. I/O
		// that completes while sockets are being closed can precede it.
		next := s
		next.sealed = true
		for i, c := range s.clients {
			if fault != revocationSkipSocketSweep && c.liveInProxy() {
				next.clients[i] = clientSocketsClosed
			}
		}
		emit("Close seals proxy, listener and tracked sockets", next)
	}
	if s.sealed && !s.acceptLoopDone {
		next := s
		next.acceptLoopDone = true
		emit("acceptLoop exits", next)
	}
	if s.sealed && (s.drained() || fault == revocationSkipWait) {
		next := s
		next.returned = true
		emit("proxy Close returns", next)
	}
	for i, c := range s.clients {
		advance := func(action string, phase revocationClient) {
			next := s
			next.clients[i] = phase
			emit(fmt.Sprintf("client %d %s", i+1, action), next)
		}
		switch c {
		case clientUnused:
			if !s.sealed {
				advance("accepted", clientAccepted)
			}
		case clientAccepted:
			advance("dials upstream", clientDialed)
			advance("fails upstream check/dial and exits", clientDone)
		case clientDialed:
			if !s.sealed || fault == revocationSkipClosedCheck {
				advance("registers socket pair", clientRegistered)
			} else {
				advance("sees closed proxy and exits", clientDone)
			}
		case clientRegistered:
			advance("forwards sign request", clientSignPending)
			advance("exits and releases sockets", clientDone)
		case clientSignPending:
			advance("copies sign reply", clientReplyCopied)
			advance("exits and releases sockets", clientDone)
		case clientReplyCopied, clientSocketsClosed:
			advance("exits and releases sockets", clientDone)
		}
	}
}

const (
	lateRegistration  = "handler registered sockets after proxy seal"
	liveAfterSeal     = "tracked sockets remained live after proxy seal"
	returnedUndrained = "proxy Close returned before acceptLoop and handlers drained"
)

func revocationViolation(before, after revocationState) string {
	if before.sealed {
		for i, c := range before.clients {
			if c == clientDialed && after.clients[i] == clientRegistered {
				return lateRegistration
			}
		}
	}
	if after.sealed && slices.ContainsFunc(after.clients[:], revocationClient.liveInProxy) {
		return liveAfterSeal
	}
	if after.returned && !after.drained() {
		return returnedUndrained
	}
	return ""
}

type revocationStep struct {
	before revocationState
	action string
}

func checkRevocationModel(fault revocationFault) ([]revocationState, string, []string) {
	initial := revocationState{}
	queue := []revocationState{initial}
	visited := map[revocationState]revocationStep{initial: {}}
	for head := 0; head < len(queue); head++ {
		state := queue[head]
		var violation string
		var trace []string
		state.successors(fault, func(action string, next revocationState) {
			if violation != "" {
				return
			}
			if violation = revocationViolation(state, next); violation != "" {
				trace = []string{action}
				for cursor := state; cursor != initial; {
					step := visited[cursor]
					trace = append(trace, step.action)
					cursor = step.before
				}
				slices.Reverse(trace)
				return
			}
			if _, seen := visited[next]; !seen {
				visited[next] = revocationStep{before: state, action: action}
				queue = append(queue, next)
			}
		})
		if violation != "" {
			return nil, violation, trace
		}
	}
	return queue, "", nil
}

func TestRevocationModel(t *testing.T) {
	states, violation, trace := checkRevocationModel(revocationIntact)
	if violation != "" {
		t.Fatalf("%s: %s", violation, strings.Join(trace, " -> "))
	}
	t.Logf("checked %d reachable states for one ready task and two clients", len(states))
	for _, trigger := range []struct {
		name           string
		closeRequested bool
		expired        bool
	}{
		{name: "explicit close only", closeRequested: true},
		{name: "hard expiry only", expired: true},
	} {
		matchesTrigger := func(s revocationState) bool {
			return s.closeRequested == trigger.closeRequested && s.expired == trigger.expired
		}
		if !slices.ContainsFunc(states, func(s revocationState) bool {
			return matchesTrigger(s) && !s.sealed && slices.Contains(s.clients[:], clientSignPending)
		}) {
			t.Errorf("%s: missing reachable pending signing before proxy seal", trigger.name)
		}
		if !slices.ContainsFunc(states, func(s revocationState) bool {
			return matchesTrigger(s) && s.returned
		}) {
			t.Errorf("%s: missing reachable proxy Close return", trigger.name)
		}
	}
}

func TestRevocationModelRejectsBrokenVariants(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault revocationFault
		want  string
	}{
		{"skip_closed_check", revocationSkipClosedCheck, lateRegistration},
		{"skip_socket_sweep", revocationSkipSocketSweep, liveAfterSeal},
		{"skip_wait", revocationSkipWait, returnedUndrained},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, violation, trace := checkRevocationModel(tc.fault)
			if violation != tc.want {
				t.Fatalf("violation = %q, want %q, trace = %v", violation, tc.want, trace)
			}
			t.Logf("%s: %s", violation, strings.Join(trace, " -> "))
		})
	}
}
