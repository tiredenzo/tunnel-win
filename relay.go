package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type session struct {
	ctx      context.Context
	stop     context.CancelFunc
	client   *ssh.Client
	trust    chan struct{}
	peerPort int
	tls      *tls.Config
}

type Transfer struct {
	Offer
	ID        int
	Direction string
	Done      int64
	Phase     string
	Detail    string
}

type State struct {
	Trust    *RelayPrompt
	Relay    string
	Message  string
	Transfer Transfer
}

type operation struct {
	buffer   [64 * 1024]byte
	ctx      context.Context
	stop     context.CancelFunc
	decision chan string
}

type engine struct {
	mu      sync.Mutex
	workers sync.WaitGroup
	id      *identity
	dir     string
	cfg     Config
	s       *session
	op      *operation
	state   State
}

func newEngine(dir string) (*engine, error) {
	id, err := loadIdentity(dir)
	if err != nil {
		return nil, err
	}
	cfg, err := readConfig(dir)
	if err != nil {
		return nil, err
	}
	return &engine{dir: dir, id: id, cfg: cfg, state: State{Relay: "Offline"}}, nil
}

func (e *engine) snapshot() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

func (e *engine) connect(c Config) error {
	if err := c.validate(); err != nil {
		return err
	}
	peerTLS, err := e.id.peerTLS(c.PeerCode)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.s != nil {
		return errors.New("disconnect before changing settings")
	}
	ctx, stop := context.WithCancel(context.Background())
	s := &session{ctx: ctx, stop: stop, trust: make(chan struct{}), tls: peerTLS}
	e.s = s
	e.state.Relay, e.state.Message = "Connecting", ""
	e.workers.Go(func() {
		err := e.connectRelay(s, c)
		e.mu.Lock()
		defer e.mu.Unlock()
		e.state.Message = ""
		if err != nil && s.ctx.Err() == nil {
			e.state.Message = err.Error()
		}
		s.stop()
		e.state.Trust = nil
		e.s = nil
		e.state.Relay = "Offline"
	})
	return nil
}

func loopback(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }

func (e *engine) runRelay(s *session, c Config, cfg *ssh.ClientConfig) error {
	addr := c.address()
	raw, err := (&net.Dialer{Timeout: 12 * time.Second, KeepAlive: 15 * time.Second}).DialContext(s.ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("relay connection: %w", err)
	}
	defer raw.Close()
	unwatch := context.AfterFunc(s.ctx, func() { raw.Close() })
	defer unwatch()
	raw.SetDeadline(time.Now().Add(15 * time.Second))
	conn, channels, requests, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		return fmt.Errorf("SSH relay: %w", err)
	}
	client := ssh.NewClient(conn, channels, requests)
	defer client.Close()
	// The relay's authorized_keys entry permits exactly one listener for this key.
	const firstPort, secondPort = 43121, 43122
	peerPort := secondPort
	listener, err := client.Listen("tcp4", loopback(firstPort))
	if err != nil {
		listener, err = client.Listen("tcp4", loopback(secondPort))
		if err != nil {
			return fmt.Errorf("cannot open either relay listener (check forwarding permissions and port availability): %w", err)
		}
		peerPort = firstPort
	}
	// Closing the SSH transport also releases its remote listener.
	raw.SetDeadline(time.Time{})
	e.mu.Lock()
	if err := s.ctx.Err(); err != nil {
		e.mu.Unlock()
		return err
	}
	if err := saveConfig(e.dir, c); err != nil {
		e.mu.Unlock()
		return err
	}
	e.cfg = c
	s.client = client
	s.peerPort = peerPort
	e.state.Relay = "Connected"
	e.mu.Unlock()
	// Bound pre-authentication work from other processes on the relay.
	slots := make(chan struct{}, 4)
	for {
		stream, err := listener.Accept()
		if err != nil {
			return fmt.Errorf("relay disconnected: %w", err)
		}
		select {
		case slots <- struct{}{}:
			e.workers.Go(func() { defer func() { <-slots }(); e.incoming(s, stream) })
		default:
			stream.Close()
		}
	}
}

func (e *engine) disconnect() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.s != nil {
		e.state.Trust = nil
		e.state.Relay = "Disconnecting"
		e.s.stop()
	}
}

// Caller holds e.mu. One transfer per device, in either direction.
func (e *engine) begin(s *session, direction string, offer Offer, phase string) (*operation, error) {
	if s == nil || e.s != s || s.ctx.Err() != nil || s.client == nil {
		return nil, errors.New("connect to the relay first")
	}
	if e.op != nil {
		return nil, errors.New("another transfer is active")
	}
	ctx, stop := context.WithCancel(s.ctx)
	op := &operation{ctx: ctx, stop: stop, decision: make(chan string, 1)}
	e.op = op
	e.state.Transfer = Transfer{ID: e.state.Transfer.ID + 1, Direction: direction, Offer: offer, Phase: phase}
	return op, nil
}

func (e *engine) finish(op *operation, err error, detail string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := &e.state.Transfer
	switch {
	case err == nil:
		t.Phase, t.Detail = "Complete", detail
	case errors.Is(err, errDeclined):
		t.Phase, t.Detail = "Declined", ""
	case op.ctx.Err() != nil:
		t.Phase, t.Detail = "Canceled", ""
	default:
		t.Phase, t.Detail = "Failed", err.Error()
	}
	op.stop()
	e.op = nil
}

func (e *engine) phase(phase string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state.Transfer.Phase = phase
}

func (e *engine) cancel(id int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.op != nil && e.state.Transfer.ID == id {
		e.op.stop()
	}
}

func (e *engine) decide(id int, dest string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.op == nil || e.state.Transfer.ID != id || e.state.Transfer.Phase != "Offer" || e.op.ctx.Err() != nil {
		return errors.New("this offer is no longer available")
	}
	e.state.Transfer.Phase = "Responding"
	e.op.decision <- dest
	return nil
}
