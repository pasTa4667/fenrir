# Running Fenrir as a service

For Debian or Raspberry Pi OS (64-bit) with systemd. Commands run on the Pi unless they say otherwise.

## Install

1. **Build and copy** (on your computer; one-time setup in SPEC §4):

   ```bash
   cargo zigbuild --release --target aarch64-unknown-linux-musl -p fenrir
   scp target/aarch64-unknown-linux-musl/release/fenrir deploy/fenrir.toml deploy/fenrir.service pi@<pi-ip>:
   ```

2. **Put the files in place:**

   ```bash
   sudo apt install -y ca-certificates   # to check the upstream's certificate
   # A time server by IP address, see below. If your router is one, use its address.
   sudo mkdir -p /etc/systemd/timesyncd.conf.d
   printf '[Time]\nNTP=162.159.200.1\n' | sudo tee /etc/systemd/timesyncd.conf.d/fenrir.conf
   sudo systemctl restart systemd-timesyncd
   sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin fenrir
   sudo install -m 755 fenrir /usr/local/bin/fenrir
   sudo install -D -m 644 fenrir.toml /etc/fenrir/fenrir.toml
   sudo install -m 644 fenrir.service /etc/systemd/system/fenrir.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now fenrir
   ```

   A Pi has no clock that runs while it's off. With a wrong time, encrypted DNS fails, and without DNS a
   time server's *name* can't be found. An address breaks that circle (this one is Cloudflare's).

3. **Check it:** `sudo fenrir status`. If it isn't running, `journalctl -u fenrir` says why. "Address in
   use" means that another DNS server has port 53, often `systemd-resolved` or `dnsmasq`
   (`sudo ss -lnup 'sport = :53'`). Stop that one, or set `listen` to the Pi's own address.

## First list

```bash
sudo fenrir adlist add https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
sudo fenrir gravity update      # waits until it's loaded
dig @127.0.0.1 doubleclick.net  # 0.0.0.0
```

`sudo` is needed because only root and Fenrir itself may read the access token. From another computer:
`ssh pi sudo fenrir status`. All commands: `fenrir --help`.

## Use it for the whole network

Give the Pi a fixed address in the router. Then enter that address as the **DNS server in the router's
DHCP settings** ("local DNS server" on a FRITZ!Box), not as the router's own upstream. Devices pick it
up when they reconnect. Don't add a second DNS server as a backup: devices would use both, and ads get
through.

For IPv6, let the router announce the Pi's address that starts with `fd` as DNS server (RDNSS).

To see device names in the log, send local names to the router:
`sudo fenrir route add fritz.box 192.168.178.1`

## Change settings

```bash
sudoedit /etc/fenrir/fenrir.toml
fenrir check-config
sudo systemctl reload fenrir     # [upstream] and [blocking]; restart for the rest
```

## The encrypted upstream

Fenrir asks Quad9 over an encrypted connection (DNS over HTTPS). It never falls back to plaintext: if the
connection fails, names don't resolve, and `sudo fenrir status` says why.

- **"Check this machine's clock":** the time is wrong, so certificates look invalid. That's what the time
  server in step 2 is for. Once the time is right, Fenrir recovers by itself.
- **Another resolver, or plaintext:** set `servers` in `/etc/fenrir/fenrir.toml`, which has examples.

## Upgrade

```bash
sudo install -m 755 fenrir /usr/local/bin/fenrir && sudo systemctl restart fenrir
```

## Back up

`/etc/fenrir` and `/var/lib/fenrir/fenrir.db` are everything you set. Copy them while Fenrir is stopped:

```bash
sudo systemctl stop fenrir
sudo tar czf fenrir-backup.tar.gz /etc/fenrir /var/lib/fenrir/fenrir.db
sudo systemctl start fenrir
```

To restore, stop Fenrir, unpack the archive in `/`, and start it again.

## Remove

Set the router's DNS server back first, or the network has no DNS.

```bash
sudo systemctl disable --now fenrir
sudo rm -r /usr/local/bin/fenrir /etc/systemd/system/fenrir.service /etc/fenrir /var/lib/fenrir
sudo userdel fenrir && sudo systemctl daemon-reload
```
