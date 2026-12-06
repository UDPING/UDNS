# UDNS

UDNS is a self-hosted DNS server and web panel. It can forward selected domains through your own nodes and resolve everything else normally.

## Install from source

Use an amd64 or arm64 Linux server with systemd, Bash, Git, curl, Go 1.27.4 or newer, Node.js and npm. You need root or `sudo` for installation; the build itself does not need root.

```sh
git clone https://github.com/UDPING/UDNS.git && cd UDNS && bash setup.sh
```

Already in the checkout? Run `bash setup.sh`. The installer prints the panel URL and sign-in details. To update a source install, pull the changes and run it again. The installer keeps existing data in `/etc/dns-ui`.

## Use it

- Restrict access with your firewall or the panel's **Whitelist** mode, then point your device or router at the server's DNS address.
- For a relay, add a node under **Nodes**, then create a **DNS** group for the hostnames to forward. Layer 4 forwards specified TCP/UDP ports through an IPv4 pool; Layer 7 forwards HTTP/TLS by hostname. Without a published release, remote nodes need the same CPU architecture as the panel.
- For games, start with direct routing and compare it with a relay in the same region. DNS can speed up connection setup; it does not lower in-match ping. See the [benchmark results](docs/performance.md).

Run `sudo dns-ui` for service controls or `sudo journalctl -u dns-ui -f` for logs.

Based on [DNS-UI by Sir-MmD](https://github.com/Sir-MmD/dns-ui). The original [PolyForm Perimeter License and required notice](LICENSE) apply.
