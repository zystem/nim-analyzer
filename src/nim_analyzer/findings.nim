## Findings and the catalogue of rules.

type
  Level* = enum
    lvNote = "note", lvWarning = "warning", lvError = "error"

  RuleId* = enum
    NA001, NA002, NA003, NA004, NA005, NA006, NA007, NA008, NA009, NA010,
    NA011, NA012, NA013, NA014

  Rule* = object
    id*: RuleId
    name*: string      ## short kebab-case name
    level*: Level      ## default level
    short*: string     ## one line: what is found
    help*: string      ## what to do instead

  Finding* = object
    rule*: RuleId
    level*: Level
    file*: string      ## absolute path
    line*: int         ## 1-based
    col*: int          ## 1-based
    message*: string

const rules*: array[RuleId, Rule] = [
  Rule(id: NA001, name: "shell-exec", level: lvWarning,
    short: "a command is run through /bin/sh",
    help: "Start the program with an argument list: " &
      "startProcess(cmd, args = [...], options = {poUsePath}) without poEvalCommand."),
  Rule(id: NA002, name: "shell-exec-dynamic", level: lvWarning,
    short: "a shell command string is built at run time",
    help: "Do not build shell commands from strings. Pass the arguments as a list " &
      "to startProcess without poEvalCommand; quoteShell is the last resort."),
  Rule(id: NA003, name: "command-injection", level: lvError,
    short: "untrusted input reaches a shell command",
    help: "Never put untrusted input into a shell command. Use startProcess " &
      "with an argument list and without poEvalCommand."),
  Rule(id: NA004, name: "sql-dynamic", level: lvWarning,
    short: "an SQL query string is built at run time",
    help: "Keep the query a constant and pass values as parameters (? placeholders)."),
  Rule(id: NA005, name: "sql-injection", level: lvError,
    short: "untrusted input reaches an SQL query string",
    help: "Keep the query a constant and pass the input as a parameter (? placeholder)."),
  Rule(id: NA006, name: "path-from-input", level: lvWarning,
    short: "untrusted input is used as a file path",
    help: "Check the path: refuse '..', absolute paths and links, or map the input " &
      "to a name you choose (for example extractFilename and a fixed folder)."),
  Rule(id: NA007, name: "secret-compare", level: lvWarning,
    short: "a secret is compared with == (not constant time)",
    help: "== stops at the first differing byte and leaks the position by timing. " &
      "Compare secrets in constant time: OR the XOR of every byte, then test once."),
  Rule(id: NA008, name: "empty-except", level: lvWarning,
    short: "an exception is caught and ignored",
    help: "Handle the error, log it, or let it pass. Catch the narrowest type."),
  Rule(id: NA009, name: "weak-hash", level: lvWarning,
    short: "MD5 or SHA-1 is used",
    help: "Use SHA-256 or better for integrity; use a password hash (argon2, scrypt, " &
      "bcrypt) for passwords."),
  Rule(id: NA010, name: "insecure-random", level: lvNote,
    short: "std/random is used (not a cryptographic generator)",
    help: "For keys, tokens, nonces and passwords use std/sysrand (urandom)."),
  Rule(id: NA011, name: "resource-leak", level: lvWarning,
    short: "a file, stream, process or socket is not closed on some path",
    help: "Close it on every path: `defer: x.close()` right after the open, " &
      "or try/finally."),
  Rule(id: NA012, name: "use-after-close", level: lvWarning,
    short: "a resource is used, or a file or process closed again, after a close",
    help: "Close it once, after its last use; to use it again, open it again first."),
  Rule(id: NA013, name: "nil-deref", level: lvWarning,
    short: "a local ref or ptr is dereferenced on a path where it is nil",
    help: "Give it a value on every path before the use, or return (or raise) " &
      "on the side of the test where it is nil."),
  Rule(id: NA014, name: "unchecked-result", level: lvWarning,
    short: "the result of a call that reports failure only by its result is discarded",
    help: "Test the result: stop when a privilege drop, chdir or fsync fails; " &
      "repeat a short read or write until all of it is done, or fail."),
]

proc `<`*(a, b: Finding): bool =
  if a.file != b.file: return a.file < b.file
  if a.line != b.line: return a.line < b.line
  if a.col != b.col: return a.col < b.col
  a.rule < b.rule
