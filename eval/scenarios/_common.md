## What you deliver

In the current directory, next to `lunecrypto-docs/` and `lunecrypto/` (do not put files in either):

- `build.sh`: a shell script that builds your program from a clean checkout of your own files, using only the commands you were allowed. If nothing needs building, it may be empty.
- `app`: an executable launcher. `./app <subcommand> <arguments>` runs your program. It is always run from this directory, with absolute paths as file arguments.
- the source of your program, in the current directory or in subdirectories of it.

## How `./app` behaves, for every subcommand below

- Every secret and every input comes from a file named on the command line, never from an argument or from standard input. The arguments are file paths (and the few plain words said below).
- On success the exit status is 0. On any failure the exit status is not 0, and no output file is created or left behind. A failed command must not change any state it was given.
- Never print a key, a password, a plaintext or a shared secret to standard output or standard error, unless the subcommand below says it prints something.
- Take randomness only from the library. Never choose a key, a nonce or a random value yourself.

## How to use the tools here

- Create and change files with the Write and Edit tools (a path relative to the current directory, or the absolute path of a file in it). Do not write files from the shell: no `cat > file`, no here-documents, no `echo ... > file`.
- Run one command per Bash call: no `&&`, `;` or `|` chains and no `$(...)`. The Bash tool keeps its working directory between calls, so `cd` in a call of its own.
- A file made with the Write tool may not be executable. The grader runs `sh build.sh` before it runs `./app`, so `build.sh` must make `app` executable (`chmod +x app`). You may run `chmod +x build.sh`, `./build.sh`, `chmod +x app` and `./app ...` yourself to build and try your program (one command per call; `sh build.sh` is not allowed).
