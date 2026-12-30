package dryrun

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/interp"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// Files a run writes, and the shells that run them (#5444).
//
// `cat > x.sh <<'EOF' … EOF; bash x.sh` hands a shell the same text as `cat
// <<'EOF' | bash`, through a file. Before #5444 every write was discarded and
// every file read as Unknown, so a script written and then run in one
// command was never read, and a rule that reads the parsed command (a
// structural rule) never saw it: there, the script is data to cat or echo.
//
// # What the run keeps
//
// What a write would put in a file: a redirection that truncates (`>`, `>|`,
// `&>`) or appends (`>>`, `&>>`), whatever writes through it (echo, printf,
// a nested shell's output), and the two programs that only copy their input
// into such a file (copier): `cat > FILE` with no option, and tee with no
// option but -a, -i or -p, reading a stdin only when it is the statement's
// own. It is kept in session.files, in memory, for this run only: nothing
// outlives the run, and nothing reaches the disk (TestRun_TouchesNothing).
// A file written by another command line is not known here: Shield is
// stateless across calls (ADR-002). What the copier materializes is its own
// count (maxCopyBytes), never the run's budgets.
//
// # Side readings
//
// When a shell runs a file the run wrote (`bash FILE`, `sh FILE`, `zsh FILE`,
// `bash < FILE` with a literal word, `source FILE`, `. FILE`, or the file
// run by its path, `./FILE`, when its #! line names a sh-family shell or it
// has none), the file's text as it stands then is queued. Once
// the run itself has ended, each queued text is returned (ShellFile,
// SourceFile) and interpreted in a shell of its own one level deeper, its
// output discarded, so the texts it hands on are found too.
//
// The run itself is the run before #5444: a written file still reads as
// Unknown there, a shell that runs one prints Unknown, and source reads it
// as Unknown. That is deliberate. What the run believes a file holds can be
// stale (a program it does not model, sed -i or cp, may have changed it), and
// a stale text that fed back into the run's own control flow could steer it
// away from a text it finds today: `[ "$(bash x.sh)" = ok ] || <payload>`.
// So a side reading can add texts and never remove one, and it comes after
// every text the run found (Result.Texts): it cannot spend the budgets those
// texts were found within, and the engine judges it last.
//
// The body of a trap is a side reading too (TrapBody, #5547, ADR-035),
// whatever its signal: the run fires only EXIT and ERR, and finds in them
// only what they hand to another program. Trap bodies come after every
// written file, so they cannot take a place or a budget from one.
//
// Not read: a written file reaching a shell another way (`cat FILE | bash`,
// `eval "$(cat FILE)"`, `bash < $f`), a file a nested shell names relative
// to a directory the command changed to before starting it, the same file
// reached through a symlink (the /private alias and blank padding are one
// key: fileKey), a write the interpreter does not perform (`>& FILE`,
// `1<> FILE`, dd, cp) and a write or a run past maxFiles, maxSideReadings or
// MaxTextBytes.

// writtenFile is what the run wrote into one path, at most MaxTextBytes.
// What it holds is not charged as work: the run before #5444 discarded these
// bytes for free, and its budgets must stop it where they stopped it then.
// maxFiles times MaxTextBytes bounds the memory.
type writtenFile struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	over bool // past MaxTextBytes: what it holds is not known
}

func (f *writtenFile) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.over {
		return len(b), nil
	}
	if f.buf.Len()+len(b) > MaxTextBytes {
		f.over = true
		f.buf = bytes.Buffer{}
		return len(b), nil
	}
	return f.buf.Write(b)
}

func (f *writtenFile) Read([]byte) (int, error) { return 0, io.EOF }
func (f *writtenFile) Close() error             { return nil }

func (f *writtenFile) text() (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.over {
		return "", false
	}
	return f.buf.String(), true
}

// fileKey is the absolute path a run's files are kept under, path read from
// dir as the interpreter's own open handler reads it. ok is false for a path
// no file is kept for: a device, /proc, the session's $TMPDIR (its pipes and
// the interpreter's FIFOs), or a relative path with no directory to start
// from.
//
// Two spellings of one file are one key: blanks around the path (bash
// field-splits an unquoted `>${IFS}x.sh` to `x.sh`; the interpreter hands the
// handler the blanks), and macOS's /private alias of /tmp, /var and /etc
// (`/tmp -> private/tmp`). On Linux /private/tmp is another directory, so
// that can read a file the command did not run: an over-read, and a side
// reading only adds texts.
func (s *session) fileKey(dir, path string) (string, bool) {
	path = strings.Trim(path, " \t\n")
	if path == "" || s.isPipe(path) {
		return "", false
	}
	if !filepath.IsAbs(path) {
		if !filepath.IsAbs(dir) {
			return "", false
		}
		path = filepath.Join(dir, path)
	}
	path = filepath.Clean(path)
	for _, root := range []string{"/private/tmp", "/private/var", "/private/etc"} {
		if path == root || strings.HasPrefix(path, root+"/") {
			path = strings.TrimPrefix(path, "/private")
			break
		}
	}
	for _, p := range []string{"/dev", "/proc", tmpDir} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return "", false
		}
	}
	return path, true
}

// openWrite is a redirection's file opened for writing: kept when the open
// truncates or appends, so what the run writes is what the file holds.
func (s *session) openWrite(dir, path string, flag int) io.ReadWriteCloser {
	key, ok := s.fileKey(dir, path)
	if !ok {
		return nopRWC{}
	}
	switch {
	case flag&os.O_APPEND != 0:
		return s.recordWrite(key, true)
	case flag&os.O_TRUNC != 0:
		return s.recordWrite(key, false)
	}
	// Opened to write over part of it: what it holds after is not known.
	s.forget(key)
	return nopRWC{}
}

// recordWrite is the writer for key: a new, empty file, or with appendTo the
// file as it stands. A file the run did not write starts with an Unknown
// line when appended to: what it held before is not known.
func (s *session) recordWrite(key string, appendTo bool) io.ReadWriteCloser {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.files[key]
	if appendTo && f != nil {
		return f
	}
	if f == nil && len(s.files) >= maxFiles {
		return nopRWC{}
	}
	nf := &writtenFile{}
	if appendTo {
		nf.buf.WriteString(Unknown + "\n")
	}
	if s.files == nil {
		s.files = map[string]*writtenFile{}
	}
	s.files[key] = nf
	return nf
}

// forget drops what the run knows of key's file.
func (s *session) forget(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.files, key)
}

// writtenAt is what the run wrote into path, read from dir; ok is false for
// a file it did not write, or whose text it does not know.
func (s *session) writtenAt(dir, path string) (string, bool) {
	key, ok := s.fileKey(dir, path)
	if !ok {
		return "", false
	}
	s.mu.Lock()
	f := s.files[key]
	s.mu.Unlock()
	if f == nil {
		return "", false
	}
	return f.text()
}

// sideReading is a written file a shell ran: its text when it ran, and
// where.
type sideReading struct {
	text, named string
	reach       Reach
	dir         string
	depth       int  // the level of the shell that ran it
	nest        bool // a sh-family shell ran it: interpret it a level deeper
}

// queueSide queues r, a written file a shell ran, for a side reading. A file
// that holds nothing a shell could run (empty, or only Unknown lines) is
// not queued, nor any past maxSideReadings.
func (s *session) queueSide(r sideReading) {
	if strings.TrimSpace(r.text) == "" || onlyUnknown(r.text) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.side) >= maxSideReadings {
		return
	}
	s.side = append(s.side, r)
}

// queueTrap queues the body of a trap (#5547). It has a queue of its own,
// read when no written file is left to read, so a trap never takes the place
// of a text the run finds without it.
func (s *session) queueTrap(r sideReading) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.traps) < maxSideReadings {
		s.traps = append(s.traps, r)
	}
}

// queuePiped queues a text cat or tee copied into the pipe a shell reads as
// its script. Its queue is read after every other, so it never takes the
// place, or the budget, of a text the run finds without it.
func (s *session) queuePiped(r sideReading) {
	if strings.TrimSpace(r.text) == "" || onlyUnknown(r.text) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.piped) < maxSideReadings {
		s.piped = append(s.piped, r)
	}
}

// keepUnreadTraps adds the bodies of the traps a stopped run set and did not
// read, uninterpreted: the text of a `bash -c` found before the stop is
// returned too. The caller holds s.mu.
func (s *session) keepUnreadTraps() {
	if s.sideStart < 0 {
		s.sideStart = len(s.texts)
	}
	if s.trapStart < 0 {
		s.trapStart = len(s.texts)
	}
	for _, r := range s.traps {
		key := strings.TrimSpace(r.text)
		if key != "" && !s.seen[key] && len(r.text) <= MaxTextBytes && len(s.texts) < MaxTexts {
			s.seen[key] = true
			s.texts = append(s.texts, Text{Text: r.text, Reach: r.reach})
		}
	}
}

// sideFull reports whether no more side readings can be queued. Callers ask
// it before writtenAt, which copies the file's text (#5459 pass 2, S2: a
// loop running one written file by its path copied up to 64 KiB a call
// after the queue was full).
func (s *session) sideFull() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.side) >= maxSideReadings
}

// sideReadings returns, after the run itself has ended, each queued written
// file a shell ran, then each trap body, then what cat and tee copied into a
// shell's stdin, and interprets it a level deeper
// with its output discarded. A side reading may queue more; each is bounded by the run's
// budgets, and a run that stopped early (a bound, a refusal) reads none.
func (s *session) sideReadings(ctx context.Context) {
	s.mu.Lock()
	s.sideStart = len(s.texts)
	s.mu.Unlock()
	for file := 0; ; {
		var r sideReading
		s.mu.Lock()
		on := s.stop == "" && !s.closed
		switch {
		case on && file < len(s.side):
			r = s.side[file]
			file++
		case on && len(s.traps) > 0:
			if s.trapStart < 0 {
				s.trapStart = len(s.texts)
			}
			r, s.traps = s.traps[0], s.traps[1:]
		case on && len(s.piped) > 0:
			if s.trapStart < 0 {
				s.trapStart = len(s.texts)
			}
			if s.pipedStart < 0 {
				s.pipedStart = len(s.texts)
			}
			r, s.piped = s.piped[0], s.piped[1:]
		default:
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		if !s.add(Text{Text: r.text, Reach: r.reach, Named: r.named}) {
			return
		}
		if r.nest && r.depth+1 < MaxDepth {
			s.run(ctx, r.text, r.dir, strings.NewReader(""), io.Discard, r.depth+1)
		}
	}
}

// queueRunByPath queues a side reading when a call runs, by its path, a
// file this run wrote: the command word as written, and past exec wrappers
// (sudo, nohup, env). A path is a word with a slash: a bare name is looked up
// on PATH, not in the directory.
func (s *session) queueRunByPath(hc interp.HandlerContext, args []string, pos *positions, depth int) {
	words := shellparse.StripExecWrappers(args)
	for i, name := range []string{args[0], firstWord(words)} {
		if !strings.Contains(name, "/") || i == 1 && name == args[0] || s.sideFull() {
			continue
		}
		text, ok := s.writtenAt(hc.Dir, name)
		if !ok || !runsAsShellScript(text) {
			continue
		}
		named := ""
		if w, ok := pos.get(keyOf(hc.Pos)); ok {
			named = w.named
		}
		s.queueSide(sideReading{text: text, named: named, reach: ShellFile, dir: hc.Dir, depth: depth, nest: true})
	}
}

func firstWord(words []string) string {
	if len(words) == 0 {
		return ""
	}
	return words[0]
}

// runsAsShellScript reports whether a file holding text, run by its path, is
// run by a sh-family shell: its #! line names one, directly or through env,
// or it has no #! line (execve fails with ENOEXEC and the calling shell runs
// the file as a script).
func runsAsShellScript(text string) bool {
	if !strings.HasPrefix(text, "#!") {
		return true
	}
	line, _, _ := strings.Cut(text[2:], "\n")
	f := strings.Fields(line)
	if len(f) == 0 {
		return false
	}
	prog := f[0]
	if filepath.Base(prog) == "env" {
		prog = ""
		for _, w := range f[1:] {
			if strings.HasPrefix(w, "-") || strings.Contains(w, "=") {
				continue // an option of env's (-S, -i) or an assignment
			}
			prog = w
			break
		}
	}
	return prog != "" && posixShell(filepath.Base(prog))
}

// copier runs cat and tee where what they copy lands in a file the run
// keeps, so that file holds what the command put there (#5444): `cat >
// FILE` with no option, its input stdin, "-" or files (a file this run
// wrote is what it wrote, any other one Unknown line), and tee with no
// option but -a, -i or -p and at least one file operand. Its output
// anywhere else (a pipe, the terminal, a command substitution) is one
// Unknown line, as before #5444, so the run's own control flow sees what it
// saw then; into a pipe, what they copied is also kept beside it, for a shell
// at the other end to read on the side (pipeBuf.copied). echo and printf run
// as programs (`/usr/bin/printf`, `sudo echo`, `nohup printf`) print into a
// kept file, or beside a pipe, what the builtins print, so a wrapper does not
// change what the file or the shell gets. It reports false for any
// other program or spelling, which prints one Unknown line as before.
//
// cat and tee read their stdin only when ownStdin says no later command
// could read it (positions). With a stdin they share, they read nothing, as
// before #5444: in bash a failed output redirection (`{ cat > /; $SHELL; }
// <<'EOF'`) means cat never runs and the shell reads the text, and what a
// redirection would do is not modelled here (#5459 review, C1).
//
// What it materializes is charged to its own count, maxCopyBytes, never to
// the run's work, and once that count is spent it reports false: the run
// stops where it stopped before #5444 (C2, C3).
func (s *session) copier(ctx context.Context, words []string, hc interp.HandlerContext, ownStdin bool) bool {
	if len(words) == 0 || strings.Contains(words[0], "/") && !filepath.IsAbs(words[0]) {
		return false
	}
	if s.copied.Load() >= maxCopyBytes {
		return false
	}
	switch name := filepath.Base(words[0]); name {
	case "echo", "printf":
		pipe, piped := hc.Stdout.(*pipeBuf)
		if _, file := hc.Stdout.(*writtenFile); !file && !piped {
			return false
		}
		if name == "printf" {
			// -v assigns a variable in the run: not modelled. A width costs
			// no text, so the builtin's bound is applied here as in call,
			// and the width is charged to the copier's own count.
			size := printfSize(words[1:])
			if len(words) > 1 && words[1] == "-v" || size > maxPrintfBytes || !s.copy(size) {
				return false
			}
		}
		// The builtin prints to the kept file. Its status is not the run's:
		// the program before #5444 exited 0, and so does this one.
		emit := func() { _ = hc.Builtin(ctx, append([]string{name}, words[1:]...)) }
		if piped {
			if name == "printf" || s.copy(len(strings.Join(words[1:], " "))) {
				pipe.beside(emit)
			}
			return false // the run reads one Unknown line, as before
		}
		emit()
		return true
	case "cat":
		switch out := hc.Stdout.(type) {
		case *writtenFile:
			return s.cat(words[1:], hc, out, ownStdin)
		case *pipeBuf:
			s.cat(words[1:], hc, &out.copied, ownStdin)
		}
		return false // the run reads one Unknown line, as before
	case "tee":
		if !ownStdin {
			return false // tee reads its stdin: shared, so not read
		}
		return s.tee(words[1:], hc)
	}
	return false
}

// copy charges n bytes to the copier's own count (maxCopyBytes). It reports
// false once that count is spent; it never stops the run.
func (s *session) copy(n int) bool {
	return s.copied.Add(int64(n)) <= maxCopyBytes
}

// readInput reads a program's stdin, at most MaxStdin bytes, charged to the
// copier's own count. ok is false when there was more, the count is spent,
// or the run stopped: what the program copies is then not known.
func (s *session) readInput(r io.Reader) (string, bool) {
	if r == nil {
		return "", true
	}
	b, _ := io.ReadAll(io.LimitReader(r, MaxStdin+1))
	if !s.copy(len(b)) || len(b) > MaxStdin || s.halted() {
		return "", false
	}
	return string(b), true
}

func (s *session) cat(operands []string, hc interp.HandlerContext, out *writtenFile, ownStdin bool) bool {
	for _, a := range operands {
		if strings.HasPrefix(a, "-") && a != "-" {
			return false // an option: not modelled
		}
		if a == "-" && !ownStdin {
			return false // reads a stdin a later command shares: not read
		}
	}
	if len(operands) == 0 {
		if !ownStdin {
			return false
		}
		operands = []string{"-"}
	}
	var b strings.Builder
	readStdin := false
	for _, a := range operands {
		if a == "-" {
			if readStdin {
				continue // stdin is at its end
			}
			readStdin = true
			text, ok := s.readInput(hc.Stdin)
			if !ok {
				text = Unknown + "\n"
			}
			b.WriteString(text)
			continue
		}
		// A file operand this run wrote is copied too, so it is charged to
		// the copier's count like stdin: checked before the text is copied,
		// and once spent cat is not modelled, as before #5444 (#5459 pass 2,
		// N1: 600 operands of a 64 KiB file, uncharged, ran the dry run into
		// its wall-clock bound before the payload).
		if s.copied.Load() >= maxCopyBytes {
			return false
		}
		if text, ok := s.writtenAt(hc.Dir, a); ok {
			if !s.copy(len(text)) {
				return false
			}
			b.WriteString(text)
			if b.Len() > MaxTextBytes {
				break // the output is past what a kept file holds: not known
			}
			continue
		}
		b.WriteString(Unknown + "\n")
	}
	_, _ = out.Write([]byte(b.String()))
	return true
}

func (s *session) tee(operands []string, hc interp.HandlerContext) bool {
	appendTo, options := false, true
	var keys []string
	for _, a := range operands {
		switch {
		case options && a == "--":
			options = false
		case options && a == "--append":
			appendTo = true
		case options && a == "--ignore-interrupts":
		case options && len(a) > 1 && a[0] == '-':
			if strings.Trim(a[1:], "aip") != "" {
				return false // an option: not modelled
			}
			appendTo = appendTo || strings.Contains(a, "a")
		case a == "-":
			// GNU tee copies to stdout again: no file.
		default:
			if key, ok := s.fileKey(hc.Dir, a); ok {
				keys = append(keys, key)
			}
		}
	}
	if len(keys) == 0 {
		return false
	}
	text, ok := s.readInput(hc.Stdin)
	for i, key := range keys {
		// Each destination past the first is one more copy, charged to the
		// copier's count (#5459 pass 2, S1).
		if !ok || i > 0 && !s.copy(len(text)) {
			s.forget(key)
			continue
		}
		_, _ = s.recordWrite(key, appendTo).Write([]byte(text))
	}
	if f, isFile := hc.Stdout.(*writtenFile); isFile && ok {
		_, _ = f.Write([]byte(text))
	} else {
		if p, isPipe := hc.Stdout.(*pipeBuf); isPipe && ok {
			_, _ = p.copied.Write([]byte(text))
		}
		_, _ = io.WriteString(hc.Stdout, Unknown+"\n")
	}
	return true
}
