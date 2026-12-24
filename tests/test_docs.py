"""The manuals must not fall behind the tool."""
import argparse
import os

from recompadre import cli, mcp

DOCS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs")


def read(name):
    with open(os.path.join(DOCS, name), encoding="utf-8") as f:
        return f.read()


def test_the_manual_names_every_command_and_the_agent_guide_every_tool():
    commands = next(a for a in cli.parser()._actions if isinstance(a, argparse._SubParsersAction)).choices
    manual, guide = read("MANUAL.md"), read("MCP.md")
    assert not [c for c in commands if f"recompadre {c}" not in manual and f"`{c}" not in manual]
    assert not [t for t in mcp.TOOLS if f"| `{t}` |" not in guide]
    assert f"gets {len(mcp.TOOLS)} tools" in guide
