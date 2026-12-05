# TunnelPair

Transfer files and folders behind NAT through your SSH relay with end-to-end encryption.

## Connect and send

1. Download the client for your platform from the [latest release](https://github.com/tiredenzo/tunnel-win/releases/latest).
   - On Apple Silicon running macOS 13+, unzip `TunnelPair-macos-arm64.zip` and open `TunnelPair.app`.
   - On Windows x64 with WebView2 Runtime, open `TunnelPair.exe`.
   - On Debian 12 desktop, download the tarball matching `dpkg --print-architecture` (arm64 or amd64) and extract it. Install `libgtk-3-0` and `libwebkit2gtk-4.1-0`, then run `./TunnelPair-linux-$(dpkg --print-architecture)`.
2. Give each device’s SSH public key to the relay administrator. Exchange pairing codes over an authenticated channel. Enter the other device’s code.
3. Enter the relay host, port and account. Click **Connect to relay**. On first use, verify the endpoint and SHA256 fingerprint with the administrator before choosing **Trust this relay**.
4. Drop one file or folder. The receiver accepts and chooses an unused filename or a parent directory for the new folder.

Keep both apps connected and the source unchanged. Resend after interruption. Folders need space for one copy. Maximum 100,000 regular files and directories. Links, reparse points and special files are rejected. Permissions, timestamps and extended attributes aren’t copied.

## Relay setup

Use a dedicated non-admin `tunnelpair` account. Expose only SSH. Append this block to `sshd_config`.

```text
Match User tunnelpair
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    MaxSessions 0
    GatewayPorts no
    AllowTcpForwarding yes
    AllowStreamLocalForwarding no
    PermitTunnel no
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    PermitListen 127.0.0.1:43121 127.0.0.1:43122
    PermitOpen 127.0.0.1:43121 127.0.0.1:43122
```

In `~/.ssh/authorized_keys`, insert one complete public key per device, in either order.

```text
restrict,port-forwarding,permitlisten="127.0.0.1:43121",permitopen="127.0.0.1:43122" <one device’s SSH public key>
restrict,port-forwarding,permitlisten="127.0.0.1:43122",permitopen="127.0.0.1:43121" <other device’s SSH public key>
```

Set `tunnelpair` as owner, `.ssh` to `700` and `authorized_keys` to `600`. Run `sshd -t` before reloading sshd. Share the Ed25519 fingerprint from a trusted console.

```sh
ssh-keygen -E sha256 -lf /etc/ssh/ssh_host_ed25519_key.pub
```

**Changed relay key.** Confirm the rotation with the administrator. Quit the app, remove the pin named in the error, reconnect and verify the new fingerprint.

**Revoke a device.** Remove its `authorized_keys` entry and close its SSH sessions. Quit the other app and delete `relay.json` in `~/Library/Application Support/TunnelPair` (macOS), `%LOCALAPPDATA%\TunnelPair` (Windows), or `$XDG_CONFIG_HOME/TunnelPair` (Linux, default `~/.config/TunnelPair`). Keep `device.keys` private.

## Build and test

Requires Go 1.26+.

```sh
# macOS (Xcode Command Line Tools)
./build-mac.sh
```

```powershell
# Windows (PowerShell)
go build -tags desktop,production -trimpath -ldflags="-H windowsgui" -o build/bin/TunnelPair.exe .
```

```sh
# Debian 12 (build on the target architecture)
sudo apt install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev
go build -tags desktop,production,webkit2_41 -trimpath -o "build/bin/TunnelPair-linux-$(go env GOARCH)" .
```

```sh
go test -tags webkit2_41 ./...
# macOS or Linux (requires /usr/sbin/sshd and free loopback ports 43121 and 43122)
go test -race -tags webkit2_41,integration -v ./...
```

## Publish a release

Push a new version tag (for example, `git tag v0.2.0 && git push origin v0.2.0`). GitHub Actions runs the unit tests on all four targets, builds the clients and attaches them to a GitHub Release.
