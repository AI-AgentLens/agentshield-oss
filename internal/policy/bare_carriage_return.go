package policy

// bareCarriageReturn returns the byte offset of the first carriage return in
// a shell command that does not end a line, or -1 (#5342).
//
// # Why it blocks
//
// To sh, bash and zsh a carriage return is an ordinary character. To the
// parser the engine reads commands with, it is a blank. So in
//
//	<CR>#; <any command>
//
// the shell sees a word made of the carriage return and the hash, fails to
// find a command of that name, and runs what follows the semicolon, while the
// parser sees a comment and nothing else: the structural rules, the path
// check and self-protection had no command to judge, and the text rules saw a
// "bash comment". Measured on main, that prefix turned BLOCK into AUDIT with
// no rule named for a password-file read, a download piped to a shell, a
// delete of the root and a delete of AgentShield's own directory.
//
// The scanner in internal/unicode leaves the carriage return out of its
// control-character check on purpose, for Windows line endings. This keeps
// that: a carriage return that is followed by a line feed, or that stands at
// the very end of the text (a last line whose line feed was trimmed), is a
// line ending and is not reported. Any other one is reported under the same
// rule id as the other control characters, unicode-control-char, with the
// same decision. It is the threat that check exists for, too: a terminal
// that prints the command moves back to the start of the line and draws over
// what came before.
//
// Shell commands only. The shared scanner is also run over tool arguments,
// tool descriptions and server responses, where a lone carriage return is
// data (an old Mac line ending, a progress line), so the check lives here and
// not in the scanner.
func bareCarriageReturn(command string) int {
	end := len(command)
	for end > 0 && (command[end-1] == '\r' || command[end-1] == '\n') {
		end--
	}
	for i := 0; i < end; i++ {
		if command[i] == '\r' && command[i+1] != '\n' {
			return i
		}
	}
	return -1
}
