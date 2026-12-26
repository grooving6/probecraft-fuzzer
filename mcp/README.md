# probecraft MCP server

Lets an MCP client run probecraft and read the results as JSON. Like probecraft itself, it only reaches loopback and private addresses.

## Setup

[Build probecraft](../README.md#build-on-windows) first, then install the Python package:

```cmd
pip install -r requirements.txt
```

Add the server to your MCP client's configuration:

```json
{
  "mcpServers": {
    "probecraft": {
      "command": "python",
      "args": ["C:\\path\\to\\probecraft\\mcp\\probecraft_mcp.py"]
    }
  }
}
```

It uses `build\probecraft.exe` from this repository. Set the `PROBECRAFT_BIN` environment variable to use another one.

## Tools

| Tool | Purpose |
|---|---|
| `describe_packets`, `describe_packet` | List all packets, or show the fields of one |
| `run_spec` | Send one test spec to a running server |
| `campaign` | Fuzz a server for a limited time |
| `clientfuzz` | Fuzz the client-side packet decoder, without a server |
| `report` | Rank the findings |
| `replay`, `minimize` | Confirm a finding and shrink its input |
| `server_hash`, `nbt_bomb` | Small helpers |

Pass the same `state_dir` to every `campaign` and `clientfuzz` call. Each run then continues from the last one and reports only new findings.
