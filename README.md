<div align="center">

<img src="assets/logo.png" alt="RE-COMPadre logo: the head of a raccoon gunslinger with a sheriff's star on his hat, a red bandana and two crossed revolvers" width="240">

# RE-COMPadre

**A reverse-engineering toolkit that checks its own answers, for people and for AI agents.**

[![test](https://github.com/gogosoto/RE-COMPadre/actions/workflows/test.yml/badge.svg)](https://github.com/gogosoto/RE-COMPadre/actions/workflows/test.yml)
[![license](https://img.shields.io/badge/license-Apache_2.0-f0a63a)](LICENSE)
[![python](https://img.shields.io/badge/python-3.10+-3776ab)](pyproject.toml)
[![MCP](https://img.shields.io/badge/MCP-ready_for_AI_agents-b5341f)](#use-with-ai-agents)

[Quick start](#quick-start) · [Manual](docs/MANUAL.md) · [Agent guide](docs/MCP.md) · [Supported programs](#supported-programs) · [Performance](#performance) · [Commands](#command-reference) · [Limits](#limits)

<img src="assets/social-preview.jpg" alt="Title card: the raccoon gunslinger tips his hat as a steam train passes. RE-COMPadre. Wanted: Dead or Decompiled." width="820">

</div>

RE-COMPadre reads a program you have no source code for and explains it. It works on desktop programs, console games, Android apps, Java, .NET, JavaScript applications, whole websites and WebAssembly. It turns machine code back into readable code, finds what calls what and what uses which data, and checks each answer before it gives it.

Two independent readers look at every program. An answer is reported as true only when both agree. When something cannot be proven, the answer says so in plain words.

RE-COMPadre explains programs. It does not recompile them.

An Android app, opened, indexed and self-tested in about half a second:

```console
$ recompadre init jamendo.apk
1,133 methods, 7,174 calls, field uses and strings
PASSED

$ recompadre dec DownloadManagerImpl::download
both readers agree on all 9 calls, field uses and strings
     2|     v1 = v3.mContext
     4|     v2 = DownloadService.class
     6|     v0 = new Intent(v1, v2)
     9|     v1 = "add_to_download"
    11|     v0.setAction(v1)
```

## Key results

| | |
| ---: | --- |
| **12 to 20× faster** | to the first decompiled function than REA with Ghidra, on every native program we measured |
| **32 to 80× faster** | to ready on JavaScript desktop applications, against REA's default settings |
| **26 seconds** | from the game file to a whole PlayStation 1 game (2,674 functions) as a folder of C |
| **Under 5 minutes** | for the same on a Wii game (13,589 functions) |
| **34× smaller** | tool list, which leaves an AI agent more room for the program it is studying |
| **100%** | of direct data references found in four test programs, scored by an outside referee |
| **Two readers** | check each other. If they disagree, both answers are shown. If only one could read the code, the answer says so |
| **One command** | fetches the decompiler engine. There is no Ghidra, IDA or Hopper to install |

[Performance](#performance) has every table and how each number was measured. The open-source measurements can be [run again](benchmarks).

## Quick start

You need Python 3.10 or newer. A program you study is never run unless you ask to watch it, so it does not matter which system it was built for.

```bash
pip install git+https://github.com/gogosoto/RE-COMPadre
recompadre fetch               # downloads the decompiler engine and checks its fingerprint
recompadre init path/to/app    # .exe, .dll, .so, .apk, .jar, .js, .asar, .wasm, a whole app folder, or a file with no ending at all
```

`init` should end with `PASSED`. That line means the two readers compared their results on a sample of functions and agreed. Then ask questions:

```bash
recompadre strings "Save failed" -i     # find text and the code that uses it
recompadre dec 12D0                     # decompile that function
recompadre callers 12D0                 # who calls it, and where each call returns
recompadre xrefs 14030                  # everything that reads or writes this address
recompadre run 12D0 2 3                 # what does it return for 2 and 3? (emulated, never executed)
recompadre claim "calls 1040 -> Sleep"  # is this true?
```

The **[manual](docs/MANUAL.md)** covers every command, with examples.

In native programs, addresses are hexadecimal. Short (`12D0`) and full (`0x1400012D0`) forms both work, and so do names. In Android, Java and .NET programs, use names:

```bash
recompadre functions playlist                 # methods with that word in their name
recompadre dec PlayerEngine::openPlaylist
recompadre callers Album::getTracks
recompadre strings "https?://" --regex        # every web address, and the method that uses it
```

## Use with AI agents

RE-COMPadre is an MCP server, so Claude Code, Codex, Cursor and other agents can use it directly. Its rule for agents is to prove a statement before making it. Run this in your project folder:

```bash
claude mcp add recompadre -- recompadre mcp
```

For other agents, add this to their MCP settings:

```json
{
  "mcpServers": {
    "recompadre": {
      "command": "recompadre",
      "args": ["mcp"],
      "env": { "RECOMPADRE_PROJECT": "/path/to/your/project" }
    }
  }
}
```

Then ask in plain words:

> Find what draws the health bar. Claim every call before you tell me about it, and write the claims into notes/health-bar.md.

The **[agent guide](docs/MCP.md)** has the setup for each agent, every tool, and the protocol for building your own client. A ready-made [skill](skills/recompadre/SKILL.md) teaches an agent the working rules. The tool list is kept small on purpose: an agent reads it before every task, so a shorter list leaves more room for your program.

## How answers are kept reliable

### 1. Two independent readers

[zword](https://github.com/sai2fast/zword) decompiles. A second reader, written separately, decodes the same code and compares. If they disagree, you see both answers.

### 2. Addresses followed through every path

Compilers often load an address into a register once and use it many times. A plain search finds the load and misses the later uses. RE-COMPadre follows the address through every path of the function and reports a use only if it is the same on all of them.

### 3. Vector code as plain C

Most decompilers give little for AVX vector code. RE-COMPadre writes it as C, with the values filled in:

```c
g_zero_block = {1, 0x100, 2, 0x104000};
```

The same instruction in Ghidra 12.2:

```c
_g_zero_block = 0x10000000001;
uRam0000000140014038 = 0x10400000000002;
```

Java and .NET get the same treatment. Raw stack steps are folded into expressions, and a check makes sure no call, write or string was lost on the way.

### 4. Stated uncertainty

"None" always comes with what was not searched. A claim can come back `CANNOT CHECK`, which is different from true and from false.

### 5. Notes that are checked against the program

Write a claim in your notes:

```markdown
claim: writes g_zero_block = 101C
claim: emulate leaf_add(2, 3) = 5
claim: calls 106D -> leaf_add
claim: calls DownloadManagerImpl::download -> Intent::setAction
```

Then check every one of them against the program:

```console
$ recompadre check
FALSE         notes/known.md:4  calls 106D -> leaf_add
              it goes to 1030 calls_leaf
```

`recompadre draft 12D0` writes the provable claims for a function. Every answer also has an ID, so `recompadre show E-9efef331` prints it again for a colleague.

### 6. A rewrite tested against the original

```console
$ recompadre same mix rewrite:mix_bad -a i32,i32 --returns i32
```

Both versions run in an emulator on many inputs, including edge cases. In our tests this caught a planted bug that only appears when a number is 0x80000000 or more.

## JavaScript applications and websites

Applications such as Discord, Slack and VS Code are written in JavaScript, and so is every website. The code is shipped minified: thousands of files joined into one, with every name shortened. RE-COMPadre separates and maps it:

```bash
recompadre init "C:/Apps/Tiny Notes"        # an app folder, .asar, .js, .html, or a browser extension
recompadre map                              # where it starts, its windows, messages, pages, web addresses
recompadre path in_addEventListener_click electron::clipboard.writeText
recompadre save taken-apart                 # the original files, split up again and tidied
```

```console
3 step(s), the shortest:
  ui/index.html#1::in_addEventListener_click
    at 1:81: calls preload.js::copy  (given to the page by a preload script)
    at 4:22: sends the message "clipboard:copy" to main.js::copyText
    at 6:53: calls electron::clipboard.writeText
```

That is one click, followed from the page, through the message, to the system call.

- **Bundles are split without other tools.** webpack, esbuild, Browserify, Metro, Parcel and Turbopack.
- **Names are followed by meaning.** `n("cart", c)` comes with a note: `n is src/disk.js::save`. When a name could mean two things, both are stated.
- **Checked against TypeScript.** We minified three.js, RxJS and Express, hid the source maps, and stated where 11,593 calls go. [All of them were right.](benchmarks#javascript)
- **Readable output keeps the meaning.** Every call, text and write is counted before and after. If one is missing, you get the original text and a warning.
- **`diff` ignores shortened names**, so two versions can be compared even when every name changed.

### Live pages

```bash
recompadre watch --page https://example.com                        # what it loads and sends, and which function did it
recompadre watch --page https://example.com --did-that --do "click #buy"
recompadre watch --page https://example.com checkout               # what went in, and who called it
recompadre watch --port 9222                                       # join an Electron app, a browser, or Node.js
```

```console
  POST https://shop.example/api/checkout  200  fetch  sends {user, sum}
      sent by app.js::v at app.js:1:1087
      called from app.js::in_addEventListener_click at app.js:1:1297
```

This uses the Chrome, Edge or Chromium already installed, with an empty profile that is deleted afterwards. A browser you were already using is joined only when you ask, and it stays open. Steps can click, type, press keys, wait and open addresses. They refuse to type passwords, codes and card numbers, and the values of cookies and saved data are never shown. Agents cannot open or click anything until you type `recompadre config live on`.

## Watching a running program

Some facts only show while a program runs. This part is optional and is built on [Frida](https://frida.re):

```bash
pip install frida
recompadre watch DrawHealthBar            # what went in, what came out, and who called it
recompadre watch --writes 14030           # which code changes this value?
recompadre watch --did-that               # do one thing, and see which functions did it
recompadre watch 12D0 --pid 4242          # join a program that is already open
recompadre watch --script mine.js         # run your own Frida script inside it
```

**Which functions did that?** We let `bash` do ordinary work for a moment, then ran `echo $((6*7))`. Of 2,225 functions, 17 ran only for that command:

```console
17 function(s) ran now and not in the quiet moment, rarest first:
  65040 evalexp  1 time(s)
  70290 extract_command_subst  1 time(s)
  75C40 expand_arith_string  1 time(s)
  64030  1 time(s)
  ...
```

Watching the unnamed function `64030` then showed the result: `(0x7f1ca70d0b18) = 42`.

**What is seen live is kept.** Calls that go through a table cannot be followed in the file alone. Once they are seen live, `callers` lists them under their own heading, your notes can claim them (`claim: seen dispatch -> add_score`), and rewrite testing tries the real inputs first. The running code is also compared with the file, so you are warned if something patched or unpacked it.

**Rules for live watching**

- **Agents are locked out** until you type `recompadre config live on` for a project. After that, an agent can start and join any program on your computer, with your rights. A project you downloaded cannot switch this on for you.
- **Your program is never closed.** When watching ends, it is released and keeps running.
- **Joining puts code into the program.** Rarely, that crashes one: a build of Python 3.13 did in our tests, and `bash`, Node.js and Perl did not. Save your work first.
- **If a program refuses to be watched, RE-COMPadre stops.** It does not hide from anti-cheat or copy protection.
- **"Ran 0 times" does not mean "never runs".** It means not during this period.
- Large programs take longer. Node.js has 79,389 functions we could count; getting ready took 18 seconds, and releasing it took under two minutes in the background.
- It works on 64-bit programs for the computer you are on, Windows or Linux. Phones, Java and .NET are not covered yet.

## Supported programs

| Program | Decompile | Search and callers | Checked by two readers |
| --- | :---: | :---: | :---: |
| 64-bit `.exe`, `.dll`, `.sys` | ✓ | ✓ | ✓ |
| 64-bit Linux programs and `.so` files | ✓ | ✓ | ✓ |
| Android `.apk` and `.dex` | ✓ | ✓ | ✓ |
| Java `.jar` and `.class` | ✓ | ✓ | ✓ |
| .NET `.exe` and `.dll` | ✓ | ✓ | ✓ |
| macOS, ARM and 32-bit programs | ✓ | ✓ | one reader |
| JavaScript: applications, websites, extensions | ✓ | ✓ | ✓ |
| WebAssembly | ✓ | ✓ | ✓ |
| Wii and GameCube games (`main.dol` and `.rel` modules) | ✓ | ✓ | ✓ |
| PlayStation 1 games (the main program, such as `SLUS_012.34`) | ✓ | ✓ | ✓ |
| Compiled JavaScript (`.jsc`) | no | texts only | one reader |
| Anything else zword reads | through `z` | through `z` | one reader |

When only one reader looked at something, the answer starts with `ONE ENGINE`.

Every zword command is also available directly, on any file it reads: `recompadre z help`. That includes class recovery, where a value comes from, searching for constants, types, disk images and firmware.

## Performance

### Native programs, compared with REA

[REA](https://github.com/morluto/rea) is the best-known tool of this kind, so it is the one we measure against. Same programs, same questions, same 2-core machine, both answering an AI agent over MCP. REA 7.2 used Ghidra 12.2 as its decompiler. All programs are open source, and their licenses allow this kind of test.

| Program | License | RE-COMPadre | REA | |
| --- | --- | ---: | ---: | --- |
| `bash` for Linux (1.4 MB) | GPL-3.0 | **4.1 s** | 82 s | 20x faster |
| `SDL2.dll` (1.6 MB) | zlib | **4.7 s** | 89 s | 19x faster |
| `rg.exe`, ripgrep (4.5 MB) | MIT | **12.4 s** | 151 s | 12x faster |
| `capstone.dll` (7.6 MB) | BSD | **6.2 s** | 97 s | 16x faster |
| `esbuild.exe` (11.7 MB) | MIT | **17.5 s** | 355 s | 20x faster |

This is the time from "here is a file" to the first decompiled function. Our time includes setup and the self-test. For esbuild we raised REA's time limit, because it stops at 330 seconds by default.

### Console games

`save` writes a whole program as a folder made for reading: one file per function, a folder per class where the program names its classes, every call and every text string. These are the times for the main program of two retail games, read from discs the author owns.

| Program | Size | Functions | Machine | Open, index and self-test | Whole program saved as C |
| --- | ---: | ---: | --- | ---: | ---: |
| A PlayStation 1 game (MIPS) | 570 KB | 2,674 | desktop PC | **15 s** | **11 s** |
| A Wii game (PowerPC) | 5.8 MB | 13,589 | 2-core machine | **11.5 s** | **4 min 32 s** |

From the game file to the complete folder, that is 26 seconds for the PlayStation 1 game and 4 minutes 44 seconds for the Wii game. After opening, one function decompiles in 0.1 to 0.2 seconds.

The 2-core machine is the one used for the other tables. The desktop PC is a Linux virtual machine with 4 cores of an AMD Ryzen 9 7945HX. On that PC the Wii game opens in 6.4 seconds; its full save was not timed there.

These two rows cannot be run again from `benchmarks/`, because game files are not part of this repository and are never distributed. REA was not run on these games, so there is no comparison here, only our times.

### Android, Java and .NET

REA needs a separate JADX program for Android, which we did not have, so these are our times only:

| Program | License | Ready, self-test included | Calls, field uses and strings indexed |
| --- | --- | ---: | ---: |
| Jamendo player `.apk` (0.4 MB) | Apache-2.0 | 0.5 s | 7,174 |
| A2DP Volume `.apk` (0.8 MB) | GPL-3.0 | 0.7 s | 45,066 |
| Android TV sample `.apk` (11 MB) | Apache-2.0 | 2.0 s | 178,275 |
| Commons Lang `.jar` (0.7 MB) | Apache-2.0 | 0.8 s | 18,262 |
| Python.NET `.dll` (0.5 MB) | MIT | 0.5 s | 16,885 |

### JavaScript applications

From "here is the folder" to ready:

| App | Code | RE-COMPadre | REA | |
| --- | ---: | ---: | ---: | --- |
| Electron API Demos | 0.4 MB | **0.2 s** | 6.5 s | 32x faster |
| OpenMTP | 1.1 MB | **0.6 s** | 28 s | 45x faster |
| Lepton | 3.4 MB | **1.5 s** | 119 s | 80x faster |
| Mermaid, squashed | 2.7 MB | **5.3 s** | gave up | |
| VS Code's editor, squashed | 16 MB | **23 s** | skipped it | |

All of them are MIT licensed. REA ran with its default limits, and some of them can be raised. Its lighter mode took 3.6, 9.5 and 51 seconds on the first three. In its full mode it follows values through the code in more ways than we do.

### Summary of the comparison

**Where RE-COMPadre is ahead**

- **Time to the first answer.** 12 to 20 times faster on every program in the native table.
- **Setup is done once.** Our setup is saved. REA, as installed, ran the whole analysis again when we opened the same program a second time. It has an optional setting that saves it.
- **Size of the tool list.** An agent reads the tool list before it does anything. Ours is about 14,500 characters. REA's is 499,329, which is 34 times as much.
- **Shorter answers.** On ripgrep, "who calls this" came back in 959 characters instead of 5,615, and "who uses this data" in 516 instead of 3,218.
- **No decompiler to install.** `recompadre fetch` gets ours. REA needs Hopper, Ghidra, IDA or Kuna, and JADX for Android.
- **Checked notes, tested rewrites, and finding which functions did something.** We did not find these in REA.

**Comparable**

- **Later questions.** Once warm, both answer in a few hundredths of a second: REA in 0.01 to 0.02, RE-COMPadre in 0.02 to 0.04. While an agent is connected, RE-COMPadre decompiles the rest of the program in the background, ahead of its questions. That took 4 to 42 seconds on the programs we tried.

**Not built yet**

REA can do these today and RE-COMPadre cannot. They are being built now, in this order:

1. Read Wireshark captures. (HAR captures from browsers and proxy tools are read today: `watch --capture`.)
2. Record a web page's layout and accessibility tree, and compare two recordings.
3. Record the files and the network connections a program uses.
4. Drive a full debugger.
5. Watch phones and other devices.
6. Work out more types and parameters. Ghidra does more of this today, during its longer analysis.

### Reference accuracy

We counted every instruction that names a data address directly. The referee is a separate program, binutils `objdump`, so no tool grades itself.

| Program | References | RE-COMPadre | Ghidra 12.2 | zword alone |
| --- | ---: | ---: | ---: | ---: |
| `bash` for Linux (1.4 MB) | 18,343 | **100%** | 98.83% | 30.98% |
| `capstone.dll` (7.6 MB) | 4,334 | **100%** | 99.91% | 93.10% |
| OpenBLAS (20 MB) | 1,884 | **100%** | 99.79% | 89.54% |
| `known.exe`, a tiny sample program with known answers (72 KB) | 131 | **100%** | 100% | 62.60% |

Our index is built for exactly this kind of reference, so 100% is the expected score. The gap between RE-COMPadre and zword alone is why the index exists. Ghidra also finds some kinds we do not, such as values passed from one function to another.

For Android and Java we used other referees: Androguard and Java's own `javap`. We listed the same 254,312 calls, field uses and strings as Androguard in four apps, and the same 76,321 as `javap` in Commons Lang and Guava, with no differences.

The scripts are in [`benchmarks/`](benchmarks).

## Command reference

| Ask | |
| --- | --- |
| `dec ADDR` | decompile a function (`--raw` shows the steps before we made them readable) |
| `asm ADDR` or `asm LO-HI` | raw instructions |
| `xrefs ADDR` | everything that reads, writes, calls or points at something |
| `callers ADDR`, `callees ADDR` | calls in and out |
| `path A B` | shortest call path (`--indirect` follows callbacks); in JavaScript also across messages |
| `map [TEXT]` | JavaScript: start, windows, messages, pages, addresses. WebAssembly: imports and exports |
| `save DIR` | the whole program as a folder made for reading: a folder per class, a file per function, names marked sure or guess, every call, every string. JavaScript: the original files, split and tidied |
| `at ADDR` | what is this address? |
| `functions TEXT`, `strings TEXT`, `imports TEXT` | search names, text, imported functions |
| `find "48 8B ?? 05"` | search for bytes |
| `bytes ADDR LEN -t ptr` | read data (`u32`, `f32`, `guid`, `ptr` for tables, and more) |
| `run FUNC ARGS` | emulate one function |
| `notes ADDR` | what your notes already say about it |
| `audit` | what the program needs from outside, and what you have covered |
| `watch`, `programs` | see it run (needs Frida); `programs` lists what is running |
| `watch --page`, `watch --port` | see a web page, Electron app or Node.js program run (needs a browser, not Frida) |
| `watch --capture FILE.har` | read a traffic capture another tool made: what was sent, where to, and which function sent it |
| `z COMMAND FILE` | any zword command, on any file |

| Prove and keep | |
| --- | --- |
| `claim "..."` | check one claim; `claim help` lists every form |
| `check [PATH]` | check every claim in your notes; exits 1 if any is wrong |
| `draft ADDR` | write the provable claims about a function |
| `same FUNC T:FUNC -a i32,i32` | does your rewrite behave like the original? |
| `diff NEW`, `port NEW` | what changed in a new version, and carry your names over |
| `selftest` | make both readers compare notes on random functions |
| `name ADDR NAME --why "..."` | save a name, with how you know |
| `show E-...` | reprint an earlier answer |
| `add FILE --name N`, then `-t N` | more programs in one project |
| `config notes DIR`, `config source DIR` | where your notes and your own code are |
| `config live on` or `off` | may AI agents watch programs from this project? |

`asm`, `at`, `find`, `bytes`, `run`, `same`, `diff`, `port`, `name`, `audit` and `watch` work on native code by address or name. `at FILE:LINE:COLUMN` and `diff` also work on JavaScript. `recompadre.json` holds fingerprints and names, and is safe to commit. `.recompadre/` is the log of your answers, and git ignores it. What was worked out about a program is kept in your own user folder and never read from a project, so a project from somebody else cannot bring made-up proof.

## Why answers are checked

A confident wrong answer costs more than no answer. Published research describes the problem:

- **Decompilers can be wrong.** The D-Helix study flagged 4,515 badly decompiled functions out of about 93,000 in Ghidra ([paper](https://par.nsf.gov/servlets/purl/10559372), [figures quoted here](https://arxiv.org/pdf/2609.17236)).
- **AI agents find it hard to tell a right answer from a wrong one.** SRE-Bench calls choosing the correct solution an open challenge ([paper](https://arxiv.org/pdf/2608.11469)).
- **A program can mislead an AI.** Text planted inside a program can become "evidence" when several tools all read the same text ([paper](https://arxiv.org/pdf/2607.12507)). Agents using RE-COMPadre are told to treat that text as data, never as instructions.

## Limits

- It does not unpack protected or packed programs, and it does not decrypt anything.
- Android, Java and .NET come out as readable steps with `goto`, not as finished source files.
- JavaScript keeps its shortened names unless a source map or an export gives the real ones. Bundles from Rollup keep no file borders, so their functions are listed under one file. Deliberately obfuscated code is laid out, not deobfuscated.
- A 16 MB JavaScript file needs about 2 GB of memory the first time.
- Virtual calls, reflection and calls made through memory cannot all be followed. They are counted or named as a limit, not guessed.
- Two readers agreeing is strong evidence, not proof. They read the same bytes.
- Emulation uses one engine and stops at instructions it cannot model.
- Wii and GameCube: you bring the files from your own disc (Dolphin extracts them). Disc images are refused, because opening one means decrypting it. The second engine has no C for maths on decimal numbers on this processor, so RE-COMPadre writes those lines itself, with the processor's registers in them. Its emulator is Unicorn, an optional extra, and it stops at the console's paired-number instructions.
- PlayStation 1: you bring the main program from your own disc; disc images are not read. Only that one file is read, not code a game loads later. The file does not say where its code is, so our reader works that out and `status` shows the range. The 3D maths unit stays as assembly inside the C, and the emulator stops there and at calls into the console's own system code.
- Names in a saved program are marked: from the program itself, class only, or a guess. Many functions of a game have no name at all.
- This is version 0.4. Please [report problems](https://github.com/gogosoto/RE-COMPadre/issues).

## Legal use

RE-COMPadre is for software you own or are allowed to examine: learning, security research, repair, preservation and interoperability. The rules differ by country and by license, so check yours.

## Contributing

Bug reports are welcome, especially "both readers agreed and both were wrong". More than 200 tests run on every push, on Windows and Linux. To run them yourself:

```bash
pip install -e .[test]
recompadre fetch
pytest
```

The tests build small programs from [`known.c`](tests/fixtures/known.c) and [`K.java`](tests/fixtures/K.java), so every expected answer is known. A fix for a wrong answer should come with a test that fails without it.

## License

[Apache 2.0](LICENSE). RE-COMPadre is built on [zword](https://github.com/sai2fast/zword) (Apache 2.0) and [Capstone](https://www.capstone-engine.org) (BSD). See [NOTICE](NOTICE).
