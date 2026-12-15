---
name: windows-network
description: Run commands and transfer files on the configured authorized remote Windows host with pinned noninteractive OpenSSH from this skill's local ignored .env. Use for that host's smoke, tool and transfer checks.
---

# Windows Network Operations

Use the authorized DNS or IPv4 host and local Windows account in the ignored sibling `.env`.
Keep every operation within the user's existing permissions for that host and account.

## Configuration

- The operator initializes a missing `.env` from the commented `.env.example`. Routine operations
  leave the file alone. Use Node 24 `util.parseEnv` to read it as data and keep values private.
- Consume only its eight `WINDOWS_*` keys. Require nonblank values except for
  `WINDOWS_SFTP_SERVER`. Require `WINDOWS_SSH_PORT` to be an integer from 1 to 65535.
- Before connecting, fail closed if the key or `known_hosts` pin is missing, unreadable or empty.
  The key stays outside the checkout with owner-only permissions.

## Connect

Share the options below between `ssh` and `sftp` without a local shell. Pass each flag and its
operand as separate arguments. Use `-F none` and the agent and forwarding settings below to
isolate the connection from inherited config. Set `IdentityFile` with `IdentitiesOnly=yes` to
keep only the configured key. For SSH, append `-p <port> -- <host> <command>` to the shared options.

```js
import { spawnSync } from "node:child_process";

const [host, port, user] = ["windows.example.invalid", "22", "synthetic-user"];
const [identity, pin] = ["/synthetic/id key", "/synthetic/pin file"];
const quoted = (value) => `"${value}"`;
const path = (value) => quoted(value.replaceAll("%", "%%"));
const fixed = `BatchMode=yes IdentitiesOnly=yes IdentityAgent=none
StrictHostKeyChecking=yes GlobalKnownHostsFile=none UpdateHostKeys=no
ForwardAgent=no ForwardX11=no ClearAllForwardings=yes`.split(/\s+/u);
const settings = [
  ...fixed,
  `IdentityFile=${path(identity)}`,
  `UserKnownHostsFile=${path(pin)}`,
  `User=${quoted(user)}`,
];
const shared = ["-F", "none", ...settings.flatMap((s) => ["-o", s])];
const script = "whoami; $env:COMPUTERNAME";
const encoded = Buffer.from(script, "utf16le").toString("base64");
const command = `powershell.exe -NoProfile -NonInteractive -EncodedCommand ${encoded}`;
const result = spawnSync("ssh", [...shared, "-p", port, "--", host, command]);
```

## Literal values

Require values that the forms below can represent literally.

- OpenSSH expands `%` tokens, `${VAR}` and leading `~` in `IdentityFile` and `UserKnownHostsFile`.
  Use absolute paths and double every `%` in those two paths. For both paths and the `User`
  value, reject `"`, `\`, `${` and control characters before double-quoting each value within
  its option argument. Reject `%` in `User` because OpenSSH clients can interpret it differently.
- When embedding data in PowerShell scripts, use single-quoted literals and double every `'`.
  Reject typographic single quotes and control characters. Keep those data values separate from
  script syntax. Use `-LiteralPath` where supported and pass an exact tool path to the
  call operator as `& '<exact tool path>' <args>`.
- In an SFTP batch, express `C:/work/...` as the server-absolute `/C:/work/...` form. Use the
  native `C:/work/...` form in PowerShell and for the fallback executable. Double-quote each
  batch pathname and exclude `"`, `\`, `*`, `?`, `[`, `]` and control characters.

## Host keys

On setup or a key change, collect the candidate key for the configured host and port into a
temporary file only. Compare its SHA-256 fingerprint with one obtained independently from the
host's operator or console, then write only that verified key to the dedicated pin under the bare
host for port 22 or `[host]:port` otherwise. Never accept a changed key automatically.

## Remote work and checks

- Send structured scripts with `powershell.exe -NoProfile -NonInteractive -EncodedCommand <b64>`.
  Encode the script as UTF-16LE base64 as shown above.
- Call exact executables under `WINDOWS_TOOLS_ROOT`, scope any `$env:Path` changes to that
  script session and work only under `WINDOWS_WORK_ROOT`.
- For the smoke check, require `whoami` to match the returned computer name and configured
  `WINDOWS_SSH_USER` in `<computer-name>\<user>` form, comparing both parts case-insensitively.
- Check tools separately. Invoke each exact executable with its version flag and record the
  verified version.
- Check transfer separately with the same host, account, port, key and pin. Give `sftp` the
  shared options followed by `-P <port> -b - -- <host>` and supply the batch on stdin.
- Use the explicit SFTP fallback only if the standard subsystem is unavailable and the operator
  has verified native cmd.exe-based OpenSSH. Add `-s` and one Windows-quoted
  `WINDOWS_SFTP_SERVER` operand before `-- <host>`, such as `"C:/synthetic/sftp-server.exe"`.
  Require a drive-absolute path with forward slashes and exclude `"`, `\`, `%`, `!` and control
  characters. cmd.exe can expand `%` and `!` inside quotes.
- Compare each copied file's `node:crypto` SHA-256 with the remote
  `Get-FileHash -Algorithm SHA256 -LiteralPath` digest, case-insensitively.
- Use uniquely named run-owned temporary files under the work root and remove only those.
- Limit reports to pass or fail, a match result or a verified tool version. Keep hosts, users,
  paths, fingerprints, key material and raw output private.
