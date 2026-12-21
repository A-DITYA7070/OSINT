"""Start osint-mcp's tools as an MCP server over stdio, with each tool's real parameters.

osint-mcp 0.1.1 registers every tool with a catch-all `**kwargs` handler, so a client sees one
untyped `kwargs` argument and never learns the parameter names. Each tool class does carry a proper
`input_schema`; this entry point serves the same tool objects with that schema. The package's code
is used as published, nothing in it is patched, and its installer is never called.
"""

# mypy: ignore-errors
# (runs inside the image against the 1.x MCP library, not the one this project is type-checked with)
import asyncio

import mcp.types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server
from osint_mcp.installer.auto import ensure_extended_path
from osint_mcp.tools.registry import get_all_tools

ensure_extended_path()  # the venv's own bin directory, where pip-installed tools live
TOOLS = {t.name: t for t in get_all_tools()}
server = Server("osint-mcp")


@server.list_tools()
async def list_tools() -> list[types.Tool]:
    return [types.Tool(name=t.name, description=t.description,
                       inputSchema=getattr(t, "input_schema", None) or {"type": "object", "properties": {}})
            for t in TOOLS.values()]


@server.call_tool()
async def call_tool(name: str, arguments: dict | None) -> list[types.TextContent]:
    tool = TOOLS.get(name)
    if tool is None:
        raise ValueError(f"unknown tool {name}")
    return [types.TextContent(type="text", text=str(await tool(arguments or {})))]


async def main() -> None:
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
