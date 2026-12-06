# UDNS

UDNS is a self-hosted DNS server and web panel. It can forward selected domains through your own nodes and resolve everything else normally.

## Install from source

Run on an amd64 or arm64 Linux VPS with systemd. Use root or `sudo`. On Debian/Ubuntu and Fedora/RHEL-family systems, setup installs missing system packages and fetches Go, Node.js and npm as needed.

```sh
curl -fsSL https://raw.githubusercontent.com/UDPING/UDNS/main/setup.sh -o udns-setup.sh && bash udns-setup.sh
```

Already cloned? Run `git pull --ff-only && bash setup.sh`. The installer prints the panel URL and sign-in details. To update, run the same command again. Existing data in `/etc/udns` is kept.

Moving from an earlier deployment? Back it up and stop the old service first. UDNS uses a new service and data directory; setup does not migrate old deployments.

## Use it

- Restrict access with your firewall or the panel's **Whitelist** mode, then point your device or router at the server's DNS address.
- For a relay, add a node under **Nodes**, then create a **DNS** group for the hostnames to forward. Layer 4 forwards specified TCP/UDP ports through an IPv4 pool; Layer 7 forwards HTTP/TLS by hostname. Without a published release, remote nodes need the same CPU architecture as the panel.
- For games, start with direct routing and compare it with a relay in the same region. DNS can speed up connection setup; it does not lower in-match ping. See the [benchmark results](docs/performance.md).

Run `sudo udns` for service controls or `sudo journalctl -u udns -f` for logs.

See [LICENSE](LICENSE) for the license terms and required copyright notice.
