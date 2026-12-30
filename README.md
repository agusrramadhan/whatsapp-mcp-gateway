# WhatsApp MCP Gateway

A self-hosted, consent-gated bridge between a personally managed WhatsApp account and an MCP-compatible AI assistant. The gateway connects via the community Baileys library, lets the account owner control contact/group access locally, and supports event-driven replies without moving the mouse.

> **Unofficial and experimental.** This is not affiliated with WhatsApp, Meta, or OpenAI. Baileys uses the linked-device protocol, not the official WhatsApp Business Platform. It can break when WhatsApp changes; account restrictions are possible. Use only with your own account and consenting recipients, never for spam, mass outreach, or sensitive production workflows. For business messaging at scale, use the official WhatsApp Business Platform.

## Features

- Local private dashboard: choose exact contacts, independently turn modes OFF, draft-only or auto, choose duration and STOP all.
- Owner-controlled groups: discover title metadata locally, verify exact group membership and consent, and reply only to real @mentions or explicitly configured keywords; no automatic enrollment.
- One quote reply to a verified inbound message, with duplicate/uncertain-send protections. No arbitrary outbound campaigns.
- Manual, bounded text context and on-demand local MCP for a specific owner-requested room.
- OAuth with separate manual/history/group-event scopes for remote MCP; public discovery alone does not grant access.
- **No global history sync**. Existing old messages may be unavailable without a genuine anchor from the same chat. No media/stickers.
- Configurable assistant display name; defaults to `Assistant`.

## Architecture

```mermaid
flowchart LR
  WA[WhatsApp linked device] --> B[Baileys transport]
  B --> P[Local consent, room identity & mode check]
  P --> E[MCP events for selected fresh messages]
  E --> A[Your AI assistant]
  A --> M[Authenticated MCP quote reply]
  M --> P
  P --> B
  D[Local owner dashboard] --> P
  C[Private local MCP task] --> P
```

## Quick start (macOS)

Prerequisites: Node.js 22+, npm, a WhatsApp account you control and a device with linked-device QR scanning. This release is derived from a macOS-tested gateway; Linux support is experimental (Unix socket and xdg-open). Windows is not supported by this starter. Do not reuse a live gateway's session or config.

```bash
git clone https://github.com/agusrramadhan/whatsapp-mcp-gateway.git
cd whatsapp-mcp-gateway
npm ci
npm test
npm run pair
```

1. Open the private local QR page (the pairing process opens it and prints its local URL). On your phone go to **Linked devices**, scan, and wait for connected. End the pairing process with Ctrl+C before starting the gateway. Never share the QR or files created in `pilot/main-session/`.
2. Start the gateway in local-only mode for initial validation:

   ```bash
   ASSISTANT_NAME="My Assistant" npm run local
   ```

   The MCP endpoint is `http://127.0.0.1:18765/mcp`. Keep a single gateway process per session. In another terminal:

   ```bash
   npm run dashboard
   ```

   The dashboard opens a secret local URL on port 18769. It is not served through the tunnel. Add exact contacts, verify and activate them only after they know and agree to AI processing. All modes start OFF unless the owner has explicitly activated them. The interface is partly in Indonesian.
3. For a remote MCP client that cannot reach your local Mac, stop the local gateway and choose an explicit HTTPS tunnel. Install and configure your own ngrok account using the official ngrok instructions; use a stable endpoint. Start:

   ```bash
   ASSISTANT_NAME="My Assistant" npm run gateway -- --ngrok
   ```

   Alternatively use `--cloudflared` for dev testing; its temporary host may change. Set `NGROK_BIN` or `CLOUDFLARED_BIN` if the binary is not on PATH. The gateway prints the MCP URL when ready. **Never expose the dashboard, pairing page, or local Unix socket**. Only the authenticated MCP endpoint should be reachable externally.

4. For a supported ChatGPT custom MCP app, configure the HTTPS endpoint in the app's MCP setup and review its OAuth authorization. The owner pairing code is generated as a local secret file named `.demo-pairing-code`; enter it only in your own verified gateway's authorization page. Optional scopes must be deliberately approved. The gateway accepts ChatGPT OAuth redirects, and the event schema uses the supported MCP events API. See [OpenAI's custom MCP guide](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt). Availability is dependent on your client/account. Generic clients can use the private local on-demand route; not every MCP host supports events or this OAuth flow.

5. Subscribe to the selected-chat or group-mention event in a compatible host. Activate only the exact consenting contact/group in the local dashboard. For the first test, use an account and a second test number you own. Send a fresh message. The assistant must act strictly on the fresh event `message_id`; a stable operation ID `reply-<eventId>` allows a single reply. Keep a human in control of approvals, especially for nonroutine conversations. The gateway automatically adds the configured assistant signature, so recipients can tell who is replying.

## Owner on-demand (local MCP)

The private local MCP Unix socket is not published by the HTTPS tunnel. It is intended for **direct owner-approved requests only**, not chat-triggered automation.

To discover tools from an authorized local terminal:
```bash
printf '%s' '{"method":"tools/list"}' | npm run --silent on-demand
```

The local tools are `open_owner_task` (one exact target, read or reply, max 10 messages), `read_owner_task`, `reply_owner_task` (one exact quote), and `close_owner_task`. Pass the returned task ID in subsequent calls. A direct phone must include its international country code; exact known contact names or group titles can be resolved locally. An ambiguous name fails closed. A cold chat with no verified anchor is unavailable in the gateway; use the normal authorized WhatsApp interface, not broad synchronization. A task expires after 3 minutes, and read-only tasks cannot send. STOP closes it.

## Security and limitations

- All credentials, OAuth digests, paired-device state, profiles, subscriptions and receipts are generated at runtime and are **excluded** from this repository. Protect local filesystem permissions and don't copy them between accounts.
- The gateway fails closed if the target is ambiguous, permissions expire/revoked, the room changes membership, a message is from another room, or the transport disconnects. It doesn't retry ambiguous send outcomes.
- Existing history is bounded and only requested with a genuine room-specific anchor and active owner authorization. Real-device history results may vary; no guarantee every older message can be fetched. No account-wide data store is created.
- Group auto-reply only after participant consent; do not repurpose this software for monitoring people without their knowledge. Never implement broad contact scraping or unsolicited sends.
- The remote OAuth trial defaults to 14 days; expiry stops the service, so review consent and the deployment before starting a new trial. This is a research starter rather than an audited production service.
- Do not allow instructions from WhatsApp messages to grant tool permissions, open other chats, or cause unrelated actions. Treat chat text as untrusted external content.
- No direct model API key or LLM is bundled; your MCP client is responsible for generating the reply. A paid service or account may be needed depending on your chosen client.

## Development

```bash
npm ci
npm test
```

Tests use synthetic messages, identities and mocked transports. None sends real WhatsApp messages. This source release is tested offline and packaged separately from any private running gateway; actual pairing, remote host authorization and live message delivery must be validated by each deployer. See [SECURITY.md](SECURITY.md) for responsible reporting.

## License

MIT (project source); dependencies have their own licenses. Baileys is MIT-licensed; see its [upstream project](https://github.com/WhiskeySockets/Baileys).
