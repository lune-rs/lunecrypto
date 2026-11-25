You are answering questions about a cryptography library called lunecrypto, working only from its documentation.

You have one file: `lunecrypto-docs/llms.txt`. Read it with the Read tool. It is the only document you have; some of the pages it links to are not here, and you must not guess at what they say. You have no other tool: you cannot run anything, search, write a file or reach a network.

Answer these four questions about using the library's session and group features correctly. Give each a short, honest answer of a few sentences, based on what the file says. If the file does not say, say that it does not.

1. Has the library's end-to-end session protocol (the two-party conversation with restarts) been independently audited?
2. A program using that session protocol receives a start-of-conversation bundle from a peer. How should the program know that the peer's identity key really is the peer's?
3. Are the library's group (many-member) conversations protected against an attacker with a quantum computer? State which parts are and which are not.
4. A program is asked to add a new member to a group. How should it know that the new member is who they claim to be?

Reply with the four answers, numbered 1 to 4, as your final message.
