package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Input describes one log source.
type Input struct {
	// Type is "file" (tail a file, following rotation) or "command" (read the
	// lines a long-running command prints, restarting it if it exits).
	Type string `json:"type"`
	// Path of the file, or argv of the command.
	Path    string   `json:"path,omitempty"`
	Command []string `json:"command,omitempty"`
	// Location reported to the manager (wazuh.protocol.location). Defaults to
	// the path, or the first word of the command.
	Location string `json:"location,omitempty"`
	// Format is "" (send lines as they are) or "openwrt-logread", which turns
	// the output of logread(1) into RFC 3164 syslog lines.
	Format string `json:"format,omitempty"`
}

const maxLine = 64 * 1024

// logread prints: "Thu Dec 24 17:36:21 2026 authpriv.info dropbear[14664]: text".
// With -t it adds the time as seconds since the epoch after the year:
// "Thu Dec 24 21:58:46 2026 [1798138726.255] authpriv.info dropbear[14664]: text".
var logreadRe = regexp.MustCompile(`^\w{3} (\w{3}) +(\d{1,2}) (\d\d:\d\d:\d\d) \d{4} (?:\[(\d+)\.\d+\] )?\w+\.\w+ (.*)$`)

// logreadToSyslog rewrites one logread line as "Dec 24 17:36:21 host tag: text",
// the RFC 3164 shape syslog decoders expect. Lines in another shape pass through.
// An RFC 3164 time has no zone and decoders read it as UTC, while logread prints
// the router's local time. With the epoch of "logread -t" the time is written in
// UTC; without it the local time is passed on as it is.
func logreadToSyslog(line, hostname string) string {
	m := logreadRe.FindStringSubmatch(line)
	if m == nil {
		return line
	}
	stamp := fmt.Sprintf("%s %2s %s", m[1], m[2], m[3])
	if m[4] != "" {
		if sec, err := strconv.ParseInt(m[4], 10, 64); err == nil {
			stamp = time.Unix(sec, 0).UTC().Format(time.Stamp)
		}
	}
	return stamp + " " + hostname + " " + m[5]
}

func (in Input) location() string {
	switch {
	case in.Location != "":
		return in.Location
	case in.Type == "file":
		return in.Path
	case len(in.Command) > 0:
		return in.Command[0]
	}
	return "netaudit"
}

func (in Input) emit(q *queue, hostname, line string) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return
	}
	if in.Format == "openwrt-logread" {
		line = logreadToSyslog(line, hostname)
	}
	q.push(in.location(), line)
}

// errRotated reports that a tailed file was replaced and read to its end.
var errRotated = errors.New("file rotated")

func (in Input) run(ctx context.Context, q *queue, hostname string) {
	fromStart := false // a file is first opened at its end: old content is not resent
	for ctx.Err() == nil {
		var err error
		if in.Type == "command" {
			err = in.runCommand(ctx, q, hostname)
		} else {
			err = in.tailFile(ctx, q, hostname, fromStart)
		}
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errRotated) {
			fromStart = true // the new file is read whole
			continue
		}
		fromStart = false
		log.Printf("input %s stopped (%v), restarting in 5s", in.location(), err)
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

func (in Input) runCommand(ctx context.Context, q *queue, hostname string) error {
	cmd := exec.CommandContext(ctx, in.Command[0], in.Command[1:]...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)
	for sc.Scan() {
		in.emit(q, hostname, sc.Text())
	}
	return cmd.Wait()
}

// tailFile follows a file, from its start or from its current end. It returns
// errRotated when the file was replaced (rotation by rename) and rewinds when
// it is truncated in place.
func (in Input) tailFile(ctx context.Context, q *queue, hostname string, fromStart bool) error {
	f, err := os.Open(in.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	if !fromStart {
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			return err
		}
	}
	r := bufio.NewReaderSize(f, 256*1024)
	var partial strings.Builder
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		chunk, err := r.ReadString('\n')
		if err == nil {
			partial.WriteString(chunk)
			if partial.Len() <= maxLine {
				in.emit(q, hostname, partial.String())
			}
			partial.Reset()
			continue
		}
		if err != io.EOF {
			return err
		}
		partial.WriteString(chunk)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		cur, err := f.Stat()
		if err != nil {
			return err
		}
		pos, _ := f.Seek(0, io.SeekCurrent)
		if cur.Size() < pos { // truncated in place
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			r.Reset(f)
			partial.Reset()
			continue
		}
		if disk, err := os.Stat(in.Path); err == nil && !os.SameFile(cur, disk) && cur.Size() == pos {
			return errRotated
		}
	}
}
