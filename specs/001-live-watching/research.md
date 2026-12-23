# Research: live watching

All of this was tried on Linux on 2026-12-23, with small programs and `bash`.

| Question | Decision | Why | Rejected |
| --- | --- | --- | --- |
| Engine | Frida 17, optional extra | Same engine REA uses; one package for Windows, Linux and macOS; maintained; permissive license | GDB or LLDB: another install per system, and they pause the program |
| Counting busy functions | Small C callbacks inside the target | A script callback costs microseconds per call; a counter does not | JavaScript callbacks for everything |
| Hidden calls | Follow the thread while it is inside the watched function, for the first runs only | Two-byte call instructions cannot be hooked directly | Hardware breakpoints: only four, and one shot each |
| Who writes this | Hardware watchpoints | Exact, and nothing else slows down | Page protection: catches unrelated writes |
| "What did that?" | A counting probe at each function's start, compared between two moments | 2,227 functions of `bash` armed in 0.5 s; arithmetic picked out 17 | Following every thread: far slower |
| Ending safely | Disarm watchpoints, remove hooks, wait, unload, detach | Letting go with a watchpoint armed killed the test program | Plain detach |
| A program blocked inside a watched function | Let go in the background and say so | Frida waits until that function returns | Waiting forever |
| The program's own output | Into a file | It would garble an agent's connection | A pipe: the program dies when the pipe closes |
| Where the switch lives | In the user's own cache folder, per project path | A downloaded project cannot bring it along | `recompadre.json`, `.recompadre/` |

**Known risk**: joining puts code into the program. One build of Python 3.13 crashed when joined. `/usr/bin/python3`, `node`, `perl` and `bash` did not.

**Big programs**: Node.js has 79,389 functions that can be counted. Arming them in batches of 2,000 takes 18 s. Dropping them takes about 105 s, because Frida's cost grows with the square of their number, so it happens in the background and the number is capped at 80,000.

**Last moments**: a program that ends quickly takes its counters with it. Frida calls the script's `dispose` before the program ends, and the counters are sent from there.

**Threads**: listing threads again and again while a watchpoint fires froze the program. New threads are announced instead.
