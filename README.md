# Copilot Studio MCP shim for Arcade (retired)

**You no longer need this shim.** Microsoft Copilot Studio now connects straight to an Arcade MCP gateway, including gateways with a user source, once you turn on the gateway's **client compatibility** setting.

Follow [Use Arcade in Microsoft Copilot Studio](https://docs.arcade.dev/en/get-started/mcp-clients/copilot-studio) in the Arcade docs. In short:

1. In the [Arcade Dashboard](https://api.arcade.dev/dashboard/mcp-gateways), open the gateway, go to **Advanced settings**, and under **Client compatibility** turn on **Accept authorization requests without a resource indicator**. Save the gateway. Clients that follow the MCP spec, such as Claude and Cursor, keep working on the same gateway.
2. In Copilot Studio, add a **Model Context Protocol** tool with the server URL `https://api.arcade.dev/mcp/<YOUR-GATEWAY-SLUG>/` (keep the trailing `/`), authentication **OAuth 2.0**, type **Dynamic discovery**.

## If you run the shim today

1. Turn on client compatibility on the gateway the shim fronts.
2. In Copilot Studio, remove the tool that points at the shim and add it again with the server URL `https://api.arcade.dev/mcp/<YOUR-GATEWAY-SLUG>/`. Each user creates a new connection and signs in again.
3. Shut the shim down and remove its DNS record.

This repository is archived and read-only. The code stays here for reference; the previous README, with the shim's design and deployment notes, is in the git history.

> This is an [Arcade Labs](https://github.com/arcadeai-labs) project: shared as-is, without support or an SLA.
