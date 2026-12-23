<div align="center">

<img src="assets/logo.svg" alt="RE-COMPadre logo: a raccoon outlaw in a wide-brim hat, two crossed blades behind him" width="220">

# RE-COMPadre

**Strict reverse engineering for 64-bit Windows programs.**<br>
Two engines check each other, and your notes get checked against the real bytes.

[![test](https://github.com/gogosoto/RE-COMPadre/actions/workflows/test.yml/badge.svg)](https://github.com/gogosoto/RE-COMPadre/actions/workflows/test.yml)
[![license](https://img.shields.io/badge/license-Apache_2.0-f0a63a)](LICENSE)

</div>

RE-COMPadre helps you, or your AI agent, understand a `.exe` or `.dll` when you don't have its source code. It decompiles functions, finds who calls what, and tells you when an answer can't be trusted.

It is your **RE compadre**. It explains programs. It does not recompile them.

## Notes that can't lie

This is the part we haven't found anywhere else. Write a claim in your notes:

```markdown
calls_calls_leaf calls calls_leaf: `claim: calls 106D -> calls_leaf`.
claim: writes g_zero_block = 101C
claim: emulate leaf_add(2, 3) = 5
claim: calls 106D -> leaf_add
```

Then check every claim against the program:

```console
$ recompadre check
FALSE         notes/known.md:4  calls 106D -> leaf_add
              it goes to 1030 calls_leaf
4 claim(s): 3 TRUE, 1 FALSE
```

A wrong note fails the check, with the right answer beside it. We learned why this matters the hard way: one wrong address in a team's notes had been copied into file after file. Run `recompadre check` before you share notes, and that stops.

## Get started

You need Python 3.10 or newer. Windows, Linux and macOS all work, because the program you study never runs.

```bash
pip install git+https://github.com/gogosoto/RE-COMPadre
recompadre fetch                 # downloads the decompiler engine and checks its fingerprint
recompadre init path/to/app.exe  # starts a project here and tests both engines on your program
```

`init` must end with `PASSED`. Until it does, every answer starts with `DO NOT RELY ON THIS`.

Now ask it something:

```bash
recompadre strings "Save failed" -i     # find text and the code that uses it
recompadre dec 12D0                     # decompile that function
recompadre callers 12D0                 # who calls it, and where each call returns
recompadre run 12D0 2 3                 # what does it return for 2 and 3? (emulated, never executed)
recompadre claim "calls 1040 -> Sleep"  # is this true?
```

Addresses are hex. Short (`12D0`) or full (`0x1400012D0`) both work, and so do the names of exports, imports and names you saved.

## Use it with an AI agent

RE-COMPadre is an MCP server, so Claude Code, Codex, Cursor and other agents can use it directly. Run this in your project folder:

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

There is also a ready-made [skill](skills/recompadre/SKILL.md) that teaches an agent the rules.

## The secret sauce: anal-retentive analysis

Yes, that's the technical term. Every answer is built to be hard to fool:

1. **Two engines, and the bytes win.** [zword](https://github.com/sai2fast/zword) decompiles. A second index, decoded separately from the raw code, checks it. If they disagree, you see both answers.
2. **No blanks.** When the decompiler can't model an instruction, you get the real instruction in its place, and a `!!` if a decision depends on it:
   ```console
   $ recompadre dec vector_write
   WARNING: 2 instruction(s) zword cannot model are shown as `asm { }`: exact, but their effect is NOT carried into the C around them

      1014|     asm { vmovaps xmm0, xmmword ptr [E000] }   // = 01000000 00010000 02000000 00401000
      101C|     asm { vmovaps xmmword ptr [14030], xmm0 }   // g_zero_block
   ```
3. **It says what it doesn't know.** "None" always comes with what was not searched. A claim can come back `CANNOT CHECK`, which is not the same as true or false.
4. **The wrong file is refused.** Your program is pinned by SHA-256, so notes about version 1 can't quietly be used on version 2.
5. **Every answer has an ID.** `recompadre show E-9efef331` prints it again for a teammate or a reviewer.
6. **It tests itself on your program,** not only on ours: random functions, both engines, every time the tool changes.
7. **Text inside the program is treated as data.** A program can contain text written to trick an AI. Agents are told never to follow it, and never to count one string seen in two places as two pieces of evidence.

### Why these rules

They come from published research, not taste:

- Decompilers can be plain wrong. The D-Helix study flagged 4,515 badly decompiled functions out of about 93,000 in Ghidra ([paper](https://par.nsf.gov/servlets/purl/10559372), [figures quoted here](https://arxiv.org/pdf/2609.17236)).
- AI agents find it hard to tell a right answer from a wrong one. SRE-Bench calls choosing the correct solution an open challenge ([paper](https://arxiv.org/pdf/2608.11469)).
- Planted text in a program can become "evidence" when several tools all read the same text ([paper](https://arxiv.org/pdf/2607.12507)).

## How it compares

We measured references: every instruction that names a data address directly. The referee is a third program, binutils `objdump`, so no tool grades itself.

| Program | Direct references | RE-COMPadre | Ghidra 12.2 | zword alone |
| --- | ---: | ---: | ---: | ---: |
| Our test program (72 KB) | 131 | 100% | 100% | 62.60% |
| capstone.dll (7.6 MB) | 4,334 | 100% | 99.91% | 93.10% |
| OpenBLAS (20 MB) | 1,884 | 100% | 99.79% | 89.54% |

| Time until you can ask questions | RE-COMPadre, self-test included | Ghidra 12.2, default analysis |
| --- | ---: | ---: |
| capstone.dll | 6 s | 90 s |
| OpenBLAS | 19 s | 375 s |

So Ghidra is excellent at finding references, and we barely beat it there. It also does more during its analysis, such as working out types. What you get here is speed, answers that carry their own warnings, and claims. Run it yourself: [`benchmarks/`](benchmarks).

| | RE-COMPadre | [REA](https://github.com/morluto/rea) |
| --- | --- | --- |
| Good at | Depth on 64-bit Windows programs | Breadth: Android, JavaScript, .NET, web, firmware and native |
| Decompiler | zword, downloaded for you | Bring your own: Hopper, Ghidra, IDA or Kuna |
| Checks notes against the bytes | Yes, `claim` and `check` | Not that we found |
| Watches a running program | No | Yes |

Need to look inside a phone app or a website? Use REA. It's good.

## All commands

| Ask | |
| --- | --- |
| `dec ADDR` | decompile the function |
| `asm ADDR` or `asm LO-HI` | raw instructions |
| `xrefs ADDR` | everything that reads, writes, calls or points at an address |
| `callers ADDR`, `callees ADDR` | calls in and out, with return addresses |
| `path A B` | shortest call path (`--indirect` follows callbacks) |
| `at ADDR` | what is this address? |
| `strings TEXT`, `imports TEXT`, `find "48 8B ?? 05"` | search text, imported functions, bytes |
| `bytes ADDR LEN -t ptr` | read data (`u32`, `f32`, `guid`, `ptr` for tables, and more) |
| `run FUNC ARGS` | emulate one function |
| `notes ADDR` | what your notes already say about it |
| `audit` | what the program needs from outside, and what you have covered |

| Prove and keep | |
| --- | --- |
| `claim "..."` | check one claim; `claim help` lists every form |
| `check [PATH]` | check every claim in your notes; exits 1 if any is wrong |
| `selftest` | test both engines on random functions |
| `name ADDR NAME --why "..."` | save a name, with how you know |
| `show E-...` | reprint an earlier answer |
| `add FILE --name N`, then `-t N` | more programs in one project |
| `config notes DIR`, `config source DIR` | where your notes and your own code are |

`recompadre.json` holds fingerprints and names, and is safe to commit. `.recompadre/` is a local cache.

## Limits

- 64-bit x86 Windows programs only (`.exe`, `.dll`, `.sys`). No ARM, no 32-bit, no .NET code, no Linux or macOS programs yet.
- It does not unpack protected or packed programs, and it does not decrypt anything.
- Register calls and virtual calls can't be followed from the bytes alone. They are counted and marked, not guessed.
- Two engines agreeing is strong evidence, not proof. They read the same bytes.
- Emulation uses one engine and stops at instructions it can't model.
- Version 0.1. Expect rough edges, and please [report them](https://github.com/gogosoto/RE-COMPadre/issues).

## Use it legally

RE-COMPadre is for software you own or are allowed to examine: learning, security research, fixing, preservation, and making things work together. The rules differ by country and by license, so check yours.

## Contributing

Bug reports are gold, especially "both engines agreed and both were wrong". To run the tests:

```bash
pip install -e .[test]
recompadre fetch
pytest
```

The tests build a small program from [`known.c`](tests/fixtures/known.c), so every expected answer is known. A fix for a wrong answer should come with a test that fails without it.

## License

[Apache 2.0](LICENSE). RE-COMPadre stands on [zword](https://github.com/sai2fast/zword) (Apache 2.0) and [Capstone](https://www.capstone-engine.org) (BSD). See [NOTICE](NOTICE).
