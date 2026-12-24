<div align="center">

<img src="assets/logo.png" alt="RE-COMPadre logo: the head of a raccoon gunslinger with a sheriff's star on his hat, a red bandana and two crossed revolvers" width="240">

# RE-COMPadre

### Wanted: Dead or Decompiled.

**Any program. If it runs, we'll make it talk.**

[![test](https://github.com/gogosoto/RE-COMPadre/actions/workflows/test.yml/badge.svg)](https://github.com/gogosoto/RE-COMPadre/actions/workflows/test.yml)
[![license](https://img.shields.io/badge/license-Apache_2.0-f0a63a)](LICENSE)
[![python](https://img.shields.io/badge/python-3.10+-3776ab)](pyproject.toml)
[![MCP](https://img.shields.io/badge/MCP-ready_for_AI_agents-b5341f)](#give-your-ai-agent-a-partner)

[Get started](#get-started) · [Manual](docs/MANUAL.md) · [Agent guide](docs/MCP.md) · [For AI agents](#give-your-ai-agent-a-partner) · [Six-Gun Sorcery](#six-gun-sorcery) · [The showdown](#the-showdown-re-compadre-vs-rea) · [All commands](#all-commands)

<img src="assets/social-preview.jpg" alt="Title card: the raccoon gunslinger tips his hat as a steam train passes. RE-COMPadre. Wanted: Dead or Decompiled." width="820">

</div>

**Decompilers bluff. AI agents bluff with a straight face. RE-COMPadre makes them both show their cards.**

Hand it a program you have no source code for: a desktop app, a game, an Android app, Java, .NET, JavaScript, a whole website, WebAssembly. It turns the machine code back into something you can read, tracks down who calls what, and backs its claims with proof. When it can't prove something, it says so out loud.

It is your **RE compadre**. It explains programs. It does not recompile them.

Here is a whole Android app, opened, searched and self-tested in about half a second:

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

## The numbers on the poster

| | |
| ---: | --- |
| **12 to 20× faster** | to the first decompiled function than REA with Ghidra, on every native program we raced |
| **32 to 80× faster** | to ready on JavaScript desktop apps, against REA's default settings |
| **34× smaller** | tool list, so your AI agent keeps its room to think |
| **100%** | of direct data references found in four test programs, scored by an outside referee |
| **Two readers** | check each other. If they disagree, you see both. If only one could read it, the answer says so |
| **One command** | fetches the decompiler engine. No Ghidra, IDA or Hopper to install |

These come from our own races on open-source programs. [The showdown](#the-showdown-re-compadre-vs-rea) has every table, including the rounds REA wins, and you can [rerun all of it](benchmarks).

## Get started

Three commands and you're in the saddle. You need Python 3.10 or newer. Nothing you study ever runs unless you ask to watch it, so it doesn't matter which system it was made for.

```bash
pip install git+https://github.com/gogosoto/RE-COMPadre
recompadre fetch               # downloads the decompiler engine and checks its fingerprint
recompadre init path/to/app    # .exe, .dll, .so, .apk, .jar, .js, .asar, .wasm, a whole app folder, or a file with no ending at all
```

`init` should end with `PASSED`. That is the two readers shaking hands. Now make it talk:

```bash
recompadre strings "Save failed" -i     # find text and the code that uses it
recompadre dec 12D0                     # decompile that function
recompadre callers 12D0                 # who calls it, and where each call returns
recompadre xrefs 14030                  # everything that reads or writes this address
recompadre run 12D0 2 3                 # what does it return for 2 and 3? (emulated, never executed)
recompadre claim "calls 1040 -> Sleep"  # is this true?
```

The full guide is the **[manual](docs/MANUAL.md)**: every command, with examples.

In native programs, addresses are hex. Short (`12D0`) or full (`0x1400012D0`) both work, and so do names. In Android, Java and .NET programs, use names:

```bash
recompadre functions playlist                 # methods with that word in their name
recompadre dec PlayerEngine::openPlaylist
recompadre callers Album::getTracks
recompadre strings "https?://" --regex        # every web address, and the method that uses it
```

## Give your AI agent a partner

AI agents are quick on the draw and loose with the truth. RE-COMPadre is an MCP server, so Claude Code, Codex, Cursor and other agents can use it directly, and its first rule for them is simple: prove it before you say it. Run this in your project folder:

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

The **[agent guide](docs/MCP.md)** has the setup for each agent, every tool, and the protocol for building your own. There is also a ready-made [skill](skills/recompadre/SKILL.md) that teaches an agent the house rules. And the tool list is small on purpose: an agent reads it before every job, so every character we save is room for it to think about your program.

## Six-Gun Sorcery

Six tricks, one per chamber. Each one exists because we got burned without it.

### 1. The Standoff

*No answer rides alone.*

Two readers, and neither trusts the other. [zword](https://github.com/sai2fast/zword) decompiles. A second reader, written separately, decodes the same code and compares. If they disagree, you see both answers.

### 2. The Shakedown

*Finds the thirty-nine uses a plain search misses.*

Compilers love to load an address into a register once and use it forty times. A plain search finds the load and misses the other thirty-nine. The Shakedown follows the address through every path of the function and reports a use only if it is the same on all of them.

### 3. The Translation

*Vector code, in plain C.*

Most decompilers go quiet when they meet AVX vector code. We turn it into C, with the values filled in:

```c
g_zero_block = {1, 0x100, 2, 0x104000};
```

The same instruction in Ghidra 12.2:

```c
_g_zero_block = 0x10000000001;
uRam0000000140014038 = 0x10400000000002;
```

Java and .NET get the same treatment. Raw stack steps are folded into real expressions, and a check makes sure no call, write or string got lost on the way.

### 4. The Tell

*It tells you when it doesn't know.*

Every good bluffer has a tell. Ours is printed on purpose. "None" always comes with what was not searched, and a claim can come back `CANNOT CHECK`, which is not the same as true or false.

### 5. The Paper Trail

*Notes that can't quietly go wrong.*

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

One wrong address in a team's notes had been copied into file after file before we built this. `recompadre draft 12D0` writes the provable claims for you. Every answer also has an ID, so `recompadre show E-9efef331` prints it again for a teammate.

### 6. The Duel

*Your rewrite against the original, at ten paces.*

Rewrote a function? Make it face the original:

```console
$ recompadre same mix rewrite:mix_bad -a i32,i32 --returns i32
```

Both versions run in an emulator on many inputs, including the nasty ones. In our tests it caught a planted bug that only shows up when a number is 0x80000000 or more.

## The Unmasking

Apps like Discord, Slack and VS Code are JavaScript in a trench coat. So is every website. The code ships squashed: thousands of files glued into one, every name cut down to a letter. We take the coat off:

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

One click, followed from the page, through the message, to the system.

- **It splits bundles by itself.** webpack, esbuild, Browserify, Metro, Parcel and Turbopack. No other tool to install.
- **It follows names, not spelling.** `n("cart", c)` comes with a note: `n is src/disk.js::save`. When a name could mean two things, we say so instead of picking one.
- **TypeScript was the judge.** We squashed three.js, RxJS and Express, hid the maps, and claimed to know where 11,593 calls go. [All of them were right.](benchmarks#javascript)
- **Readable means the same.** Every call, text and write is counted before and after. If one is missing, you get the original text and a warning.
- **`diff` ignores squashed names**, so two versions can be compared even when every letter changed.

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

It uses the Chrome, Edge or Chromium you already have, with an empty profile that is deleted afterwards. A browser you were already using is only joined when you ask, and it stays open. Steps can click, type, press keys, wait, and open addresses. They refuse to type passwords, codes and card numbers, and the values of cookies and saved data are never shown. The same lock applies: agents can't open or click anything until you type `recompadre config live on`.

## The Stakeout

Some secrets only come out when the program is running. This part is optional, and it is built on [Frida](https://frida.re):

```bash
pip install frida
recompadre watch DrawHealthBar            # what went in, what came out, and who called it
recompadre watch --writes 14030           # which code changes this value?
recompadre watch --did-that               # do one thing, and see which functions did it
recompadre watch 12D0 --pid 4242          # join a program that is already open
recompadre watch --script mine.js         # run your own Frida script inside it
```

**What did that?** We let `bash` do ordinary things for a moment, then ran `echo $((6*7))`. Out of 2,225 functions, 17 ran only for that command:

```console
17 function(s) ran now and not in the quiet moment, rarest first:
  65040 evalexp  1 time(s)
  70290 extract_command_subst  1 time(s)
  75C40 expand_arith_string  1 time(s)
  64030  1 time(s)
  ...
```

Then we watched the nameless `64030`, and there was the answer: `(0x7f1ca70d0b18) = 42`.

**What it learns stays learned.** Calls that go through a table can't be followed in the file alone. Once they are seen live, `callers` lists them under their own heading, your notes can claim them (`claim: seen dispatch -> add_score`), and The Duel tries the real inputs first. The running code is also compared with the file, so you are warned if something patched or unpacked it.

**House rules**

- **Agents are locked out** until you type `recompadre config live on` for a project. After that, an agent can start and join any program on your computer, with your rights. A project you downloaded can't switch it on for you.
- **We never close your program.** When watching ends, it is let go and keeps running.
- **Joining puts code into the program.** Rarely, that crashes one: a build of Python 3.13 did in our tests, and `bash`, Node.js and Perl did not. Save your work first.
- **If a program refuses to be watched, we stop.** We don't hide from anti-cheat or copy protection.
- **"Ran 0 times" is not "never runs".** It means not in this time.
- Big programs take longer. Node.js has 79,389 functions we could count, and getting ready took 18 seconds. Letting go took under two minutes in the background.
- It works on 64-bit programs for the computer you are on, `.exe` or Linux. Phones, Java and .NET are not covered yet.

## What it can open

Bring whatever you've got.

| Program | Decompile | Search and callers | Checked by two readers |
| --- | :---: | :---: | :---: |
| 64-bit `.exe`, `.dll`, `.sys` | ✓ | ✓ | ✓ |
| 64-bit Linux programs and `.so` files | ✓ | ✓ | ✓ |
| Android `.apk` and `.dex` | ✓ | ✓ | ✓ |
| Java `.jar` and `.class` | ✓ | ✓ | ✓ |
| .NET `.exe` and `.dll` | ✓ | ✓ | ✓ |
| macOS, ARM and 32-bit programs | ✓ | ✓ | one reader |
| JavaScript: apps, websites, extensions | ✓ | ✓ | ✓ |
| WebAssembly | ✓ | ✓ | ✓ |
| Wii and GameCube games (`main.dol` and `.rel` modules) | ✓ | ✓ | ✓ |
| PlayStation 1 games (the main program, such as `SLUS_012.34`) | ✓ | ✓ | ✓ |
| Compiled JavaScript (`.jsc`) | no | texts only | one reader |
| Anything else zword reads | through `z` | through `z` | one reader |

When only one reader looked at something, the answer starts with `ONE ENGINE`. No fine print, ever.

Want an engine with no wrapper? Everything zword can do is one word away, on any file it reads: `recompadre z help`. That includes class recovery, where a value comes from, searching for constants, types, disk images and firmware.

## The showdown: RE-COMPadre vs REA

[REA](https://github.com/morluto/rea) is the big name in this town, so we called it out at high noon. Same programs, same questions, same 2-core machine, both answering an AI agent over MCP. REA 7.2 was using Ghidra 12.2 as its decompiler. All programs are open source, and their licenses allow this kind of test.

| Program | License | RE-COMPadre | REA | |
| --- | --- | ---: | ---: | --- |
| `bash` for Linux (1.4 MB) | GPL-3.0 | **4.1 s** | 82 s | 20x faster |
| `SDL2.dll` (1.6 MB) | zlib | **4.7 s** | 89 s | 19x faster |
| `rg.exe`, ripgrep (4.5 MB) | MIT | **12.4 s** | 151 s | 12x faster |
| `capstone.dll` (7.6 MB) | BSD | **6.2 s** | 97 s | 16x faster |
| `esbuild.exe` (11.7 MB) | MIT | **17.5 s** | 355 s | 20x faster |

That is the time from "here is a file" to the first decompiled function. Ours includes setup and the self-test. For esbuild we had to raise REA's time limit, because it stops at 330 seconds by default.

Android, Java and .NET programs are quicker still. REA needs a separate JADX program for Android, which we didn't have, so there is no race here, only our times:

| Program | License | Ready, self-test included | Calls, field uses and strings indexed |
| --- | --- | ---: | ---: |
| Jamendo player `.apk` (0.4 MB) | Apache-2.0 | 0.5 s | 7,174 |
| A2DP Volume `.apk` (0.8 MB) | GPL-3.0 | 0.7 s | 45,066 |
| Android TV sample `.apk` (11 MB) | Apache-2.0 | 2.0 s | 178,275 |
| Commons Lang `.jar` (0.7 MB) | Apache-2.0 | 0.8 s | 18,262 |
| Python.NET `.dll` (0.5 MB) | MIT | 0.5 s | 16,885 |

JavaScript apps, from "here is the folder" to ready:

| App | Code | RE-COMPadre | REA | |
| --- | ---: | ---: | ---: | --- |
| Electron API Demos | 0.4 MB | **0.2 s** | 6.5 s | 32x faster |
| OpenMTP | 1.1 MB | **0.6 s** | 28 s | 45x faster |
| Lepton | 3.4 MB | **1.5 s** | 119 s | 80x faster |
| Mermaid, squashed | 2.7 MB | **5.3 s** | gave up | |
| VS Code's editor, squashed | 16 MB | **23 s** | skipped it | |

All of them are MIT licensed. REA ran with its default limits, and some of them can be raised. Its lighter mode took 3.6, 9.5 and 51 seconds on the first three. In its full mode it follows values through the code in more ways than we do.

**Where we win**

- **Time to the first answer.** 12 to 20 times faster on every program in the table.
- **You only wait once.** Our setup is saved. REA, as installed, ran the whole analysis again when we opened the same program a second time. It has an optional setting that saves it.
- **Room for your agent to think.** An agent reads the tool list before it does anything. Ours is about 14,500 characters. REA's is 499,329, which is 34 times as much.
- **Shorter answers.** On ripgrep, "who calls this" came back in 959 characters instead of 5,615, and "who uses this data" in 516 instead of 3,218.
- **No decompiler to install.** `recompadre fetch` gets ours. REA needs Hopper, Ghidra, IDA or Kuna, and JADX for Android.
- **Notes that get checked, rewrites that get tested, and "What did that?"** We didn't find any of them in REA.

**Too close to call**

- **Later questions.** Once warm, both answer in a few hundredths of a second: REA in 0.01 to 0.02, us in 0.02 to 0.04. While an agent is connected, we quietly decompile the rest of the program ahead of its questions. That took 4 to 42 seconds on the programs we tried.

**Where REA wins** (we print our losses too)

- It can watch phones and other devices, record the files and network a program uses, and drive full debuggers. We can't yet.
- It can record a web page's layout and accessibility tree, compare two recordings, and read traffic captures from other tools. We can't yet.
- Ghidra works out more types and parameters during that long wait.

### Finding every reference

We counted every instruction that names a data address directly. The referee is a separate program, binutils `objdump`, so no tool grades itself.

| Program | References | RE-COMPadre | Ghidra 12.2 | zword alone |
| --- | ---: | ---: | ---: | ---: |
| `bash` for Linux (1.4 MB) | 18,343 | **100%** | 98.83% | 30.98% |
| `capstone.dll` (7.6 MB) | 4,334 | **100%** | 99.91% | 93.10% |
| OpenBLAS (20 MB) | 1,884 | **100%** | 99.79% | 89.54% |
| `known.exe`, a tiny sample program with known answers (72 KB) | 131 | **100%** | 100% | 62.60% |

Our index is built for exactly this kind of reference, so 100% is what it should score. The gap between us and zword alone is why it exists. Ghidra also finds some kinds we don't, such as values passed from one function to another.

For Android and Java we used other referees: Androguard and Java's own `javap`. We listed the same 254,312 calls, field uses and strings as Androguard in four apps, and the same 76,321 as `javap` in Commons Lang and Guava. No differences.

Run it all yourself: [`benchmarks/`](benchmarks).

## All commands

| Ask | |
| --- | --- |
| `dec ADDR` | decompile a function (`--raw` shows the steps before we made them readable) |
| `asm ADDR` or `asm LO-HI` | raw instructions |
| `xrefs ADDR` | everything that reads, writes, calls or points at something |
| `callers ADDR`, `callees ADDR` | calls in and out |
| `path A B` | shortest call path (`--indirect` follows callbacks); in JavaScript also across messages |
| `map [TEXT]` | JavaScript: start, windows, messages, pages, addresses. WebAssembly: imports and exports |
| `save DIR` | the whole program as a new folder: C for every function, every call, every string. JavaScript: the original files, split and tidied |
| `at ADDR` | what is this address? |
| `functions TEXT`, `strings TEXT`, `imports TEXT` | search names, text, imported functions |
| `find "48 8B ?? 05"` | search for bytes |
| `bytes ADDR LEN -t ptr` | read data (`u32`, `f32`, `guid`, `ptr` for tables, and more) |
| `run FUNC ARGS` | emulate one function |
| `notes ADDR` | what your notes already say about it |
| `audit` | what the program needs from outside, and what you have covered |
| `watch`, `programs` | see it run (needs Frida); `programs` lists what is running |
| `watch --page`, `watch --port` | see a web page, Electron app or Node.js program run (needs a browser, not Frida) |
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

## Why so strict?

Because a confident wrong answer is the most expensive thing a tool can give you. The research backs the worry:

- **Decompilers can be plain wrong.** The D-Helix study flagged 4,515 badly decompiled functions out of about 93,000 in Ghidra ([paper](https://par.nsf.gov/servlets/purl/10559372), [figures quoted here](https://arxiv.org/pdf/2609.17236)).
- **AI agents struggle to tell a right answer from a wrong one.** SRE-Bench calls choosing the correct solution an open challenge ([paper](https://arxiv.org/pdf/2608.11469)).
- **A program can lie to your AI.** Text planted inside a program can become "evidence" when several tools all read the same text ([paper](https://arxiv.org/pdf/2607.12507)). Agents using RE-COMPadre are told to treat that text as data, never as instructions.

## Straight talk: the limits

No tool does everything. Here is exactly where this one stops.

- It does not unpack protected or packed programs, and it does not decrypt anything.
- Android, Java and .NET come out as readable steps with `goto`, not as finished source files.
- JavaScript keeps its squashed names unless a source map or an export gives the real ones. Bundles from Rollup keep no file borders, so their functions are listed under one file. Deliberately scrambled code is laid out, not unscrambled.
- A 16 MB JavaScript file needs about 2 GB of memory the first time.
- Virtual calls, reflection and calls made through memory can't all be followed. They are counted or named as a limit, not guessed.
- Two readers agreeing is strong evidence, not proof. They read the same bytes.
- Emulation uses one engine and stops at instructions it can't model.
- Wii and GameCube: you bring the files from your own disc (Dolphin extracts them). Disc images are refused, because opening one means decrypting it. The second engine has no C for maths on decimal numbers on this processor, so those lines stay as assembly inside the C. Its emulator is Unicorn, an optional extra, and it stops at the console's paired-number instructions.
- PlayStation 1: you bring the main program from your own disc; disc images are not read. Only that one file is read, not code a game loads later. The file does not say where its code is, so our reader works that out and `status` shows the range. The 3D maths unit stays as assembly inside the C, and the emulator stops there and at calls into the console's own system code.
- This is version 0.4. Expect rough edges, and please [report them](https://github.com/gogosoto/RE-COMPadre/issues).

## Use it legally

RE-COMPadre is for software you own or are allowed to examine: learning, security research, fixing, preservation, and making things work together. The rules differ by country and by license, so check yours.

## Contributing

Bug reports are gold, especially "both readers agreed and both were wrong". More than 200 tests run on every push, on Windows and Linux. To run them yourself:

```bash
pip install -e .[test]
recompadre fetch
pytest
```

The tests build small programs from [`known.c`](tests/fixtures/known.c) and [`K.java`](tests/fixtures/K.java), so every expected answer is known. A fix for a wrong answer should come with a test that fails without it.

## License

[Apache 2.0](LICENSE). RE-COMPadre stands on [zword](https://github.com/sai2fast/zword) (Apache 2.0) and [Capstone](https://www.capstone-engine.org) (BSD). See [NOTICE](NOTICE).

<div align="center">

**Now go make it talk.**

</div>
