package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var errDeclined = errors.New("offer declined")

type Offer struct {
	Name    string
	Size    int64
	Folder  bool
	Entries uint32
}

// File offers retain their original wire encoding. Folder offers set the
// high bit of the name length and append a uint32 entry count after the name.
const folderFlag uint16 = 1 << 15

// Bound UTF-8 wire bytes, leaving room for multibyte filesystem names.
const maxNameBytes = 1024

func validName(s string) bool {
	return s != "" && len(s) <= maxNameBytes && utf8.ValidString(s) && s != "." && s != ".." &&
		!strings.ContainsAny(s, "/\\:") && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) == -1
}

func writeOffer(w io.Writer, o Offer) error {
	if !validName(o.Name) || o.Size < 0 {
		return errors.New("unsupported name or size")
	}
	length := uint16(len(o.Name))
	if o.Folder {
		length |= folderFlag
	}
	header := binary.BigEndian.AppendUint16(nil, length)
	header = binary.BigEndian.AppendUint64(header, uint64(o.Size))
	header = append(header, o.Name...)
	if o.Folder {
		header = binary.BigEndian.AppendUint32(header, o.Entries)
	}
	_, err := w.Write(header)
	return err
}

func readOffer(r io.Reader) (Offer, error) {
	var header [10]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Offer{}, err
	}
	flags := binary.BigEndian.Uint16(header[:])
	length := flags &^ folderFlag
	size := binary.BigEndian.Uint64(header[2:])
	if length == 0 || length > maxNameBytes || size > math.MaxInt64 {
		return Offer{}, errors.New("invalid transfer offer")
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return Offer{}, err
	}
	o := Offer{Name: string(buf), Size: int64(size), Folder: flags&folderFlag != 0}
	if !validName(o.Name) {
		return Offer{}, errors.New("invalid name in offer")
	}
	if o.Folder {
		if err := binary.Read(r, binary.BigEndian, &o.Entries); err != nil {
			return Offer{}, err
		}
		if o.Entries > maxFolderEntries {
			return Offer{}, errors.New("too many entries in folder offer")
		}
	}
	return o, nil
}

func readByte(r io.Reader) (byte, error) {
	var b [1]byte
	_, err := io.ReadFull(r, b[:])
	return b[0], err
}

func expect(r io.Reader, want byte) error {
	b, err := readByte(r)
	if err != nil {
		return err
	}
	if b != want {
		return errors.New("unexpected peer response")
	}
	return nil
}

func (e *engine) send(path string) error {
	src, err := openSource(path)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.s
	phase := "Contacting peer"
	if src.Folder {
		phase = "Preparing folder"
	}
	op, err := e.begin(s, "Send", src.Offer, phase)
	if err != nil {
		src.close()
		return err
	}
	e.workers.Go(func() {
		defer src.close()
		err := e.sendSource(s, op, src)
		e.finish(op, err, "The other device saved the transfer.")
	})
	return nil
}

func (e *engine) sendSource(s *session, op *operation, src *source) error {
	if src.Folder {
		if err := src.prepare(op.ctx); err != nil {
			return err
		}
		e.mu.Lock()
		e.state.Transfer.Offer = src.Offer
		e.state.Transfer.Phase = "Contacting peer"
		e.mu.Unlock()
	}
	ctx, stop := context.WithTimeout(op.ctx, 15*time.Second)
	defer stop()
	stream, err := s.client.DialContext(ctx, "tcp", loopback(s.peerPort))
	if err != nil {
		return fmt.Errorf("cannot reach peer (check that both devices are connected): %w", err)
	}
	defer stream.Close()
	unwatch := context.AfterFunc(op.ctx, func() { stream.Close() })
	defer unwatch()
	conn := tls.Client(stream, s.tls)
	if err := conn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("peer authentication: %w", err)
	}
	if err := writeOffer(conn, src.Offer); err != nil {
		return err
	}
	e.phase("Awaiting acceptance")
	reply, err := readByte(conn)
	if err != nil {
		return fmt.Errorf("peer closed the offer: %w", err)
	}
	switch reply {
	case 'D':
		return errDeclined
	case 'B':
		return errors.New("the other device is busy")
	case 'A':
	default:
		return errors.New("invalid response to offer")
	}
	e.phase("Sending")
	if _, err := conn.Write([]byte{'S'}); err != nil {
		return err
	}
	if src.Folder {
		err = e.sendFolder(op, conn, src)
	} else {
		err = e.copyBytes(op, conn, src.file, src.Size)
	}
	if err != nil {
		return fmt.Errorf("transfer interrupted: %w", err)
	}
	if err := expect(conn, 'K'); err != nil {
		return fmt.Errorf("peer did not confirm saving: %w", err)
	}
	return nil
}

func (e *engine) incoming(s *session, stream net.Conn) {
	defer stream.Close()
	// SSH channels don't implement deadlines. Close the channel if the peer
	// doesn't finish authentication and supply a bounded offer in time.
	timer := time.AfterFunc(15*time.Second, func() { stream.Close() })
	defer timer.Stop()
	conn := tls.Server(stream, s.tls)
	if err := conn.HandshakeContext(s.ctx); err != nil {
		return
	}
	offer, err := readOffer(conn)
	if err != nil || !timer.Stop() {
		return
	}
	e.mu.Lock()
	op, err := e.begin(s, "Receive", offer, "Offer")
	e.mu.Unlock()
	if err != nil {
		conn.Write([]byte{'B'})
		return
	}
	unwatch := context.AfterFunc(op.ctx, func() { stream.Close() })
	defer unwatch()
	detail, err := e.receive(op, conn, offer)
	e.finish(op, err, detail)
}

func (e *engine) receive(op *operation, conn *tls.Conn, offer Offer) (string, error) {
	// Watch for disconnect while the user is deciding. After acceptance,
	// this same read consumes the sender's start marker.
	started := make(chan error, 1)
	go func() { started <- expect(conn, 'S') }()
	var dest string
	select {
	case <-op.ctx.Done():
		return "", op.ctx.Err()
	case err := <-started:
		if err == nil {
			err = errors.New("data arrived before acceptance")
		}
		return "", fmt.Errorf("sender withdrew the offer: %w", err)
	case dest = <-op.decision:
	}
	if dest == "" {
		_, err := conn.Write([]byte{'D'})
		if err != nil {
			return "", err
		}
		return "", errDeclined
	}
	if !filepath.IsAbs(dest) || !filepath.IsLocal(filepath.Base(dest)) {
		return "", errors.New("choose a new local destination")
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return "", errors.New("the destination already exists; choose an unused name")
		}
		return "", err
	}
	var staged string
	var file *os.File
	var err error
	if offer.Folder {
		staged, err = os.MkdirTemp(filepath.Dir(dest), ".tunnel-*.part")
	} else {
		file, err = os.CreateTemp(filepath.Dir(dest), ".tunnel-*.part")
		if err == nil {
			staged = file.Name()
		}
	}
	if err != nil {
		return "", err
	}
	defer func() {
		if staged != "" {
			os.RemoveAll(staged)
		}
	}()
	if file != nil {
		defer file.Close()
	}
	if _, err := conn.Write([]byte{'A'}); err != nil {
		return "", err
	}
	if err := <-started; err != nil {
		return "", err
	}
	e.phase("Receiving")
	if offer.Folder {
		err = e.extractFolder(op, conn, staged, offer)
	} else {
		err = e.copyBytes(op, file, conn, offer.Size)
		if err == nil {
			err = file.Close()
		}
	}
	if err != nil {
		return "", fmt.Errorf("transfer interrupted: %w", err)
	}
	if err := op.ctx.Err(); err != nil {
		return "", err
	}
	if err := renameExclusive(staged, dest); err != nil {
		return "", fmt.Errorf("cannot save transfer: %w", err)
	}
	staged = "" // The published path now belongs to the receiver.
	detail := "Saved to " + dest
	if _, err := conn.Write([]byte{'K'}); err != nil {
		detail += " (sender confirmation failed)"
	}
	return detail, nil
}

func (e *engine) copyBytes(op *operation, dst io.Writer, src io.Reader, size int64) error {
	buf := op.buffer[:]
	for remaining := size; remaining > 0; {
		if err := op.ctx.Err(); err != nil {
			return err
		}
		n, err := io.ReadFull(src, buf[:min(int64(len(buf)), remaining)])
		if err != nil {
			return err
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			return err
		}
		remaining -= int64(n)
		e.mu.Lock()
		e.state.Transfer.Done += int64(n)
		e.mu.Unlock()
	}
	return nil
}
