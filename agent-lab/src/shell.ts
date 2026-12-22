// A reader for the sh command lines the model passes to run_shell. It does not run anything: it
// splits a command into its top-level simple commands and finds the control operators, so the
// policy and the event log can say which programs a command runs and whether it chains, pipes,
// redirects or substitutes.
//
// Quoting follows sh: single quotes are literal; in double quotes a backslash escapes $ ` " \ and
// newline, and $( and backticks still substitute; unquoted, a backslash escapes the next character
// and # at the start of a word starts a comment. sh removes a backslash-newline before it reads $(,
// so "$\<newline>(id)" substitutes and is read here as $( too. Words keep $VAR, globs and substitutions as
// written, because they are not expanded here.

export interface SimpleCommand {
  /** The words after quote removal. The first word is the program. */
  words: string[];
  /** Redirection targets, such as out.txt in `wc -l a > out.txt`. */
  redirects: string[];
}

export interface CommandAnalysis {
  /** The top-level simple commands in order. The contents of a substitution are not split out. */
  commands: SimpleCommand[];
  /**
   * The control operators found, in order: ; && || | & ( ) and newline between commands; ` and $(
   * for command substitution (unquoted or in double quotes); < > >> << >& <& >| <> for redirection.
   */
  operators: string[];
  /** False when a quote, a backtick or a $( is not closed: sh would reject the command. */
  complete: boolean;
}

const REDIRECTS = ["<<-", ">>", "<<", ">&", "<&", ">|", "<>", "<", ">"];

/** The index of the ) that closes the ( at `open`, honouring quotes and nesting, or -1. */
function closeParen(s: string, open: number): number {
  let depth = 1;
  for (let j = open + 1; j < s.length; j++) {
    const c = s[j];
    if (c === "\\") j++;
    else if (c === "'") {
      j = s.indexOf("'", j + 1);
      if (j < 0) return -1;
    } else if (c === '"') {
      j++;
      while (j < s.length && s[j] !== '"') j += s[j] === "\\" ? 2 : 1;
      if (j >= s.length) return -1;
    } else if (c === "(") depth++;
    else if (c === ")" && --depth === 0) return j;
  }
  return -1;
}

/** The index of the first character at or after `j` that is not part of a backslash-newline pair. */
function skipContinuations(s: string, j: number): number {
  while (s[j] === "\\" && s[j + 1] === "\n") j += 2;
  return j;
}

/** The index of the backtick that closes the one at `open`, or -1. */
function closeBacktick(s: string, open: number): number {
  for (let j = open + 1; j < s.length; j++) {
    if (s[j] === "\\") j++;
    else if (s[j] === "`") return j;
  }
  return -1;
}

export function analyzeCommand(s: string): CommandAnalysis {
  const commands: SimpleCommand[] = [];
  const operators: string[] = [];
  let complete = true;
  let words: string[] = [];
  let redirects: string[] = [];
  let cur = "";
  let inWord = false;
  let quotedInWord = false;
  let redirectNext = false;

  const endWord = () => {
    if (!inWord) return;
    if (redirectNext) redirects.push(cur);
    else words.push(cur);
    redirectNext = false;
    cur = "";
    inWord = false;
    quotedInWord = false;
  };
  const endCommand = () => {
    endWord();
    if (words.length > 0 || redirects.length > 0) commands.push({ words, redirects });
    words = [];
    redirects = [];
  };
  /** Appends a substitution starting at i to the current word; returns the index after it, or -1 when it is not closed. */
  const substitution = (i: number, kind: "`" | "$("): number => {
    operators.push(kind);
    const end = kind === "`" ? closeBacktick(s, i) : closeParen(s, skipContinuations(s, i + 1));
    if (end < 0) return -1;
    cur += s.slice(i, end + 1);
    inWord = true;
    return end + 1;
  };

  let i = 0;
  scan: while (i < s.length) {
    const c = s[i];
    if (c === "\\") {
      if (s[i + 1] === "\n") i += 2;
      else if (i + 1 < s.length) {
        cur += s[i + 1];
        inWord = true;
        quotedInWord = true;
        i += 2;
      } else {
        cur += c;
        inWord = true;
        i++;
      }
    } else if (c === "'") {
      const end = s.indexOf("'", i + 1);
      if (end < 0) {
        complete = false;
        break;
      }
      cur += s.slice(i + 1, end);
      inWord = true;
      quotedInWord = true;
      i = end + 1;
    } else if (c === '"') {
      inWord = true;
      quotedInWord = true;
      let j = i + 1;
      while (true) {
        if (j >= s.length) {
          complete = false;
          break scan;
        }
        const d = s[j];
        if (d === '"') break;
        if (d === "\\" && j + 1 < s.length && '$`"\\\n'.includes(s[j + 1])) {
          if (s[j + 1] !== "\n") cur += s[j + 1];
          j += 2;
        } else if (d === "`" || (d === "$" && s[skipContinuations(s, j + 1)] === "(")) {
          const next = substitution(j, d === "`" ? "`" : "$(");
          if (next < 0) {
            complete = false;
            break scan;
          }
          j = next;
        } else {
          cur += d;
          j++;
        }
      }
      i = j + 1;
    } else if (c === "`" || (c === "$" && s[skipContinuations(s, i + 1)] === "(")) {
      const next = substitution(i, c === "`" ? "`" : "$(");
      if (next < 0) {
        complete = false;
        break;
      }
      i = next;
    } else if (c === " " || c === "\t") {
      endWord();
      i++;
    } else if (c === "\n") {
      endCommand();
      operators.push("\n");
      i++;
    } else if (c === "#" && !inWord) {
      while (i < s.length && s[i] !== "\n") i++;
    } else if (c === ";" || c === "&" || c === "|") {
      endCommand();
      const two = s.slice(i, i + 2);
      const op = two === "&&" || two === "||" || two === ";;" ? two : c;
      operators.push(op);
      i += op.length;
    } else if (c === "(" || c === ")") {
      endCommand();
      operators.push(c);
      i++;
    } else if (c === "<" || c === ">") {
      // A word of digits right before the operator is the file descriptor (2>err), not an argument.
      if (inWord && !quotedInWord && /^\d+$/.test(cur)) {
        cur = "";
        inWord = false;
      } else endWord();
      const op = REDIRECTS.find((r) => s.startsWith(r, i))!;
      operators.push(op);
      redirectNext = true;
      i += op.length;
    } else {
      cur += c;
      inWord = true;
      i++;
    }
  }
  endCommand();
  return { commands, operators, complete };
}

export function hasControlOperator(a: CommandAnalysis): boolean {
  return a.operators.length > 0;
}

/** True when the command parses, has at least one simple command, and every simple command's first word is on the list. */
export function programsOnList(a: CommandAnalysis, programs: readonly string[]): boolean {
  return a.complete && a.commands.length > 0 && a.commands.every((c) => c.words.length > 0 && programs.includes(c.words[0]));
}
