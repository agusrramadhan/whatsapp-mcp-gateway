# WhatsApp MCP Gateway

A self-hosted, consent-gated bridge between a personally managed WhatsApp account and an MCP-compatible AI assistant. The gateway connects via the community Baileys library, lets the account owner control contact/group access locally, and supports event-driven replies without moving the mouse.

> **Unofficial and experimental.** This is not affiliated with WhatsApp, Meta, or OpenAI. Baileys uses the linked-device protocol, not the official WhatsApp Business Platform. It can break when WhatsApp changes; account restrictions are possible. Use only with your own account and consenting recipients, never for spam, mass outreach, or sensitive production workflows. For business messaging at scale, use the official WhatsApp Business Platform.

## Features

- Local private dashboard: choose exact contacts, independently turn modes OFF, draft-only or auto, choose duration and STOP all.
- Owner-controlled groups: discover title metadata locally, verify exact group membership and consent, and reply only to real @mentions or explicitly configured keywords; no automatic enrollment.
- One quote reply to a verified inbound message, with duplicate/uncertain-send protections. No arbitrary outbound campaigns.
- Manual, bounded text context and on-demand MCP for a specific owner-requested direct room, with a private local passphrase session and exact per-action review.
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

## v0.2: Unified remote MCP (experimental, macOS)

The new path uses one HTTPS MCP endpoint for both Dashboard modes and a narrowly scoped On Demand mode. The legacy local-only starter below remains available separately; do not run both gateways against the same linked-device session or import existing OAuth credentials.

1. Start from a clean clone with your own linked-device setup (see Quick start); stop all prior gateway processes. Install Node.js 22+ and the Xcode command-line tools. Run the following **yourself** in an interactive, private terminal:

   ```bash
   npm run enroll:unified
   ```

   This compiles the checked-in session-lock monitor on your Mac, pins its hash locally, creates a private directory for your salted scrypt passphrase verifier and durable attempt ledger, and prompts for your passphrase twice without echo. No password, monitor binary, pin, paired-device credentials or runtime file is bundled. If enrollment fails, inspect the incomplete private directory yourself before retrying; do not overwrite a prior enrollment.

2. With your own stable HTTPS tunnel configured, run:

   ```bash
   npm run unified -- --ngrok
   npm run dashboard  # from another terminal
   ```

   The unified gateway exposes a single `/mcp` resource and one OAuth issuer. It requires fresh owner OAuth consent, S256 PKCE, a verified registered callback and separate opt-in for each requested scope: `demo`, `owner_manual`, `owner_history`, `owner_group_events`, and `owner_ondemand_passphrase_v1`. Legacy grants cannot widen or transfer. Dashboard contacts start OFF. The local review server listens only on loopback port 18775; never tunnel or expose it, or share its passphrase.

3. Test the actual connected MCP host with the read-only `gateway_permissions_status` tool. It returns selected scopes without opening any chat or activating features. A host must support this custom OAuth flow. You can run the unified command with `--bootstrap-only` to test OAuth without connecting the WhatsApp transport; stop and restart without that flag only after you've verified consent. Keep the same HTTPS endpoint and do not migrate grants to a different origin.

4. For a direct on-demand action, use the four scoped tools:

   - `prepare_owner_on_demand`: one named consenting direct contact or explicit international phone number, one exact send or read of at most 10 text messages. Returns a local review link, not chat data.
   - `owner_on_demand_status`: check one request's state.
   - `execute_owner_on_demand`: one operation, only after the owner approves that exact target and text/count on the verified local review page.
   - `cancel_owner_on_demand`: cancel the exact pending request.

   Open the returned loopback link on the Mac, enter your local passphrase privately, verify the destination and action, attest recipient consent if prompted, then approve. A short session can be reused for 15 minutes, maximum 5 minutes idle; **each exact action still needs owner review** and expires after 3 minutes. An assistant must never enter the passphrase or approve its own request. Only the approved request is executed once, and an uncertain send must not be retried automatically.

   On Demand is direct-only. Self-chat, ambiguous identities, groups, changed bindings, overlapping active dashboard/history contexts, absent genuine read anchors, revoked scope, and expired approval fail closed. Test only with consenting recipients and your own separate account as appropriate. Connection loss, STOP, lock/sleep or a failed lock monitor invalidate local operations. Verify lock/sleep behavior on your macOS version before relying on it.

The new source and unit/integration tests are packaged separately from the personal running deployment. No live WhatsApp test is performed in this checkout; each deployer must validate their own connection. Use the old local-only route if your host does not support the unified HTTPS OAuth flow.

## Legacy owner on-demand (local MCP)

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
