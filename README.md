# probecraft

A protocol fuzzer for Minecraft Java Edition servers. It sends malformed packets to a server, separates normal rejections from real faults, and shrinks a fault to the smallest input that triggers it.

## Commands

| Command | Purpose |
|---|---|
| `describe` | List packets and their fields |
| `login`, `send`, `send-raw`, `run` | Join a server and send chosen packets |
| `probe` | Test one input and classify the result |
| `mutate`, `fuzz`, `campaign` | Fuzz one packet, or all packets a client can send |
| `diff` | Compare how two servers react to the same inputs |
| `clientfuzz` | Fuzz the client-side packet decoder, without a server |
| `proxy` | Change a packet between your own client and server |
| `minimize`, `replay`, `report` | Shrink, reproduce and rank findings |

The [MCP server](mcp/README.md) lets an AI client run these commands.

## Build on Windows

You need Visual Studio with the C++ x64 tools and CMake support.

```cmd
scripts\build.cmd
build\probecraft.exe version
```

The default target is Minecraft 1.21.8. Pass `-DPROBECRAFT_GAME_VERSION=<version>` to `build.cmd` for another version.

## Quick start

Set `online-mode=false` on your test server. `campaign` starts and stops the server itself.

```cmd
build\probecraft.exe campaign --server-dir <dir> --java <java.exe> ^
    --state-dir state --duration-sec 60 --out-dir findings
build\probecraft.exe report --state-dir state --findings-dir findings
```

Use the same `--state-dir` again to continue a run. Create a file named `STOP` in that folder to end one early.

## License

GPL-3.0, see [LICENSE](LICENSE). probecraft includes a modified copy of protocolCraft from [Botcraft](https://github.com/adepierre/Botcraft), and zlib. See [third_party/README.md](third_party/README.md) for versions and changes.

probecraft is not affiliated with Mojang or Microsoft.
