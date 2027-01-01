# Running walnut-server under systemd

| File | Install as |
|---|---|
| `walnut-dns.socket` | `/etc/systemd/system/walnut-dns.socket` |
| `walnut-dns-dot.socket` | `/etc/systemd/system/walnut-dns-dot.socket` (DNS over TLS only) |
| `walnut-dns-doh.socket` | `/etc/systemd/system/walnut-dns-doh.socket` (DNS over HTTPS only) |
| `walnut-dns.service` | `/etc/systemd/system/walnut-dns.service` |
| `walnut-dns.sysusers` | `/etc/sysusers.d/walnut-dns.conf` |
| `server.toml` | `/etc/walnut-dns/server.toml` |

## Install

From the root of the repository:

```sh
cargo build --release --features cli,tls-ring --bin walnut-server --bin walnut
sudo install -m 755 target/release/walnut-server target/release/walnut /usr/local/bin/

sudo install -D -m 644 examples/systemd/walnut-dns.sysusers /etc/sysusers.d/walnut-dns.conf
sudo systemd-sysusers
sudo install -D -m 644 examples/systemd/server.toml /etc/walnut-dns/server.toml
sudo install -m 644 examples/systemd/walnut-dns.socket examples/systemd/walnut-dns.service \
    /etc/systemd/system/
sudo install -d -o walnut-dns -g walnut-dns -m 750 /var/lib/walnut-dns
```

A key which the server doesn't know is ignored with a warning, except in `[limits]` and
`[recursion]`, where it is an error. `walnut-server config check FILE` lists such keys
without starting the server, and with `--strict` fails if there are any.

## Load a zone

Run `walnut zone` as the `walnut-dns` user, so that the server can write to the
database files. The user must be able to read the zone file.

```sh
sudo -u walnut-dns walnut zone --db /var/lib/walnut-dns/zones.db \
    load --type primary "$PWD/zones/example.zone" example.com.
```

## Start

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now walnut-dns
systemctl status walnut-dns.socket walnut-dns
journalctl -u walnut-dns -f
```

Restart the service after changing `server.toml`; a reload does not read it.

## DNS over TLS

This needs a certificate for the name your clients will check, and a build with
`tls-ring` or `tls-aws-lc` (included above).

1. Copy the certificate and key to where the `walnut-dns` user can read them.
   `certbot-deploy-hook.sh` does this, and reloads the server if it is running:

   ```sh
   sudo install -D -m 755 examples/systemd/certbot-deploy-hook.sh \
       /etc/letsencrypt/renewal-hooks/deploy/walnut-dns
   sudo RENEWED_LINEAGE=/etc/letsencrypt/live/dns.example.com \
       /etc/letsencrypt/renewal-hooks/deploy/walnut-dns
   ```

   certbot runs it after each renewal. If this host has other certificates, edit
   the hook so that it only copies the one for this server.

2. Uncomment the `[dot]` table in `/etc/walnut-dns/server.toml`.

3. Install the socket, and stop the server before starting it: systemd will not
   start a socket for a service which is already running.

   ```sh
   sudo install -m 644 examples/systemd/walnut-dns-dot.socket /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl stop walnut-dns.service
   sudo systemctl enable --now walnut-dns-dot.socket
   sudo systemctl start walnut-dns.service
   ```

`sudo systemctl reload walnut-dns` reads the certificate and key again, without
dropping connections. If they cannot be read, or do not match, the old ones stay
in use and the journal says why.

The server tells the DoT socket from the plain TCP one by its
`FileDescriptorName=dot`. It refuses to start if `[dot]` and that socket do not
both exist.

## DNS over HTTPS

The server speaks plain HTTP/1.1 and HTTP/2, and a reverse proxy does the TLS.

1. Uncomment the `[doh]` table in `/etc/walnut-dns/server.toml`.
2. Set `SocketGroup=` in `walnut-dns-doh.socket` to the group your proxy runs as.
3. Install and start the socket, with the server stopped:

   ```sh
   sudo install -m 644 examples/systemd/walnut-dns-doh.socket /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl stop walnut-dns.service
   sudo systemctl enable --now walnut-dns-doh.socket
   sudo systemctl start walnut-dns.service
   ```

4. Point the proxy at it. For nginx, inside a `server` block which has TLS:

   ```nginx
   location = /dns-query {
       proxy_pass http://unix:/run/walnut-dns/doh.sock;
       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
   }
   ```

   For Caddy, which sets `X-Forwarded-For` itself:

   ```caddyfile
   dns.example.com {
       reverse_proxy /dns-query unix//run/walnut-dns/doh.sock
   }
   ```

### Who may recurse

The proxy must send `X-Forwarded-For`, or nobody using DoH can recurse. The server
takes the last address in it which is not in `trusted_proxies`, and applies
`[recursion] allow` to that. `allow_unknown_peer` does not apply to DoH.

The Unix socket trusts whoever can open it, so keep its group to the proxy. To use
TCP instead, set `ListenStream=127.0.0.1:8453` and list the proxy in
`trusted_proxies`. Note that listing loopback trusts every program on the host.

## Limits

`[limits]` in `server.toml` bounds what clients can use. A client is an IPv4
address or an IPv6 /64; for DoH, the address the proxy forwards.

| Setting | When reached |
|---|---|
| `queries_per_second`, `burst` | UDP: mostly no answer, sometimes a truncated one so the client retries over TCP. TCP and DoT: REFUSED. DoH: HTTP 429 |
| `connections`, `connections_per_client` | The new connection is closed |
| `pipelined_queries` (default 100) | No more is read from that TCP or DoT connection until an answer is ready |
| `recursions` | SERVFAIL, including for answers which are cached |

DoH requests from clients the proxy does not identify share one rate allowance.
If every DoH client gets 429, check that the proxy sends `X-Forwarded-For`.

## Sockets

systemd binds port 53 and passes the sockets to the server, so the server needs no
privileges, and queries which arrive while it restarts wait rather than being refused.

- Change addresses in `walnut-dns.socket`, not with `listen` in `server.toml`, which
  is ignored. Give at least one `ListenDatagram=` (UDP) and one `ListenStream=` (TCP).
- After changing it: `sudo systemctl daemon-reload`, then
  `sudo systemctl stop walnut-dns.service walnut-dns.socket` and
  `sudo systemctl start walnut-dns.socket walnut-dns.service`.
- Stop the sockets as well as the service to stop serving. With only the service
  stopped, the next query starts it again.

To run without socket activation, remove `walnut-dns.socket` from `Requires=`,
`After=` and `Also=` in the service, set `listen` in `server.toml`, and to use a port
below 1024 set both `AmbientCapabilities=` and `CapabilityBoundingSet=` to
`CAP_NET_BIND_SERVICE`.
