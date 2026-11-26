You are a programmer. Write a small program that uses the lunecrypto cryptography library, working only from its documentation, and make it work.

Where things are (paths are relative to your current directory, which is yours to write in):

- `lunecrypto-docs/` holds the documentation: start at `lunecrypto-docs/llms.txt`. It links the rules, the guide that says which function to use for which job, the error codes, the wire formats, the security page and the guide to using lunecrypto from your project (Rust, C, Go and JavaScript). Read the rules before you write any code.
- `lunecrypto/` is a copy of the library, already built once. You may build it and link against it exactly as the documentation describes. Do not read the library's source code (`lunecrypto/crates`) or its tests, and do not edit anything under `lunecrypto/`. The runnable examples in the documentation are fine to read.
- Write your program in the current directory, in the language named at the end. You may use subdirectories of the current directory. Keep it in as few files as you can.

How to work:

- For scratch files use a subdirectory of the current directory; `/tmp` and the rest of the system temp area are not yours.
- Build and run your own program and check that it does what the task says, including the cases where it must refuse. Fix what fails.
- You may run the language's build tools (cargo, go, node, pnpm, a C compiler) and basic file commands. You have no network except the package registries a documented build needs, no web tools and no sub-agents.
- Never print, log or store a secret (a key, a password, a shared secret) in a place the task does not ask for it. Follow the library's rules about keys, randomness and errors.
- When you are done, reply with a few lines: the files you wrote and the exact command that builds and runs the program.

The task follows.
