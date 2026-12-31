#!/bin/bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
[[ "$(uname -s)" == Darwin && -t 0 && -t 1 ]] || { echo 'Use a local interactive macOS terminal.' >&2; exit 1; }
[[ ! -e .unified-owner && ! -L .unified-owner ]] || { echo 'Existing enrollment; do not overwrite.' >&2; exit 1; }
mkdir -m 700 .unified-owner
mkdir -m 700 .unified-owner/ledger
xcrun clang -fobjc-arc -framework Foundation -framework AppKit -framework CoreGraphics session-lock-monitor.m -o .unified-owner/session-lock-monitor
chmod 700 .unified-owner/session-lock-monitor
node --input-type=module -e 'import {readFileSync,writeFileSync} from "node:fs";import {createHash} from "node:crypto";const sha256=createHash("sha256").update(readFileSync(".unified-owner/session-lock-monitor")).digest("hex");writeFileSync(".unified-owner/monitor-pin.json",JSON.stringify({sha256}),{mode:0o600,flag:"wx"});'
echo 'Create a strong private passphrase (18–256 characters). Never share it with the assistant.'
read -rsp 'Passphrase: ' first; echo
read -rsp 'Repeat: ' second; echo
[[ "$first" == "$second" ]] || { unset first second; echo 'Mismatch; enrollment incomplete.' >&2; exit 1; }
printf '%s' "$first" | node --input-type=module -e 'import {readFileSync} from "node:fs";import {resolve} from "node:path";import {deriveCredential,enrollCredential} from "./passphrase-auth.mjs";const credential=await deriveCredential(readFileSync(0,"utf8"));enrollCredential(resolve(".unified-owner/credential.json"),credential);console.log("Private enrollment created. No WhatsApp connection or messages.");'
unset first second
