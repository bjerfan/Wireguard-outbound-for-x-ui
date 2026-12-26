# Wireguard outbound for x-ui

Manage native Windscribe WireGuard tunnels on an Ubuntu host running x-ui or 3x-ui. Each managed tunnel has its own Linux interface, IPv4 routing table and source protection rule. The manager prints a Freedom outbound for Xray. You control when to apply it in the panel.

## Run on the VPS

Use a root shell on Ubuntu with systemd, Python 3, iproute2, curl and kernel WireGuard support. The manager installs missing WireGuard tools with apt. Review [the script](./windscribe-3xui.py) before running as root.

```bash
curl -fsSL https://raw.githubusercontent.com/bjerfan/Wireguard-outbound-for-x-ui/main/windscribe-3xui.py -o /root/windscribe-3xui.py && python3 -I /root/windscribe-3xui.py
```

To reopen the installed copy, run `python3 -I /root/windscribe-3xui.py`.

## Manage tunnels

- **1 · Add** a first or additional tunnel. Enter the path to a Windscribe WireGuard file or a directory containing exactly one `.conf`. Give each active tunnel a unique keypair and IPv4 address.
- **2 · Switch** the selected tunnel to another profile. Connections on that tunnel may drop. Update `sendThrough` in the panel if the address changes.
- **3 · Restore** a previous profile for the selected tunnel. Check the printed JSON against the panel.
- **5 · List and manage tunnels** shows each interface, service state, address, tag, schedule and endpoint. Select a tunnel by number to open its actions.
- **6 · Remove** one tunnel. First detach its routes and outbound in the panel. Type the interface name to confirm. Private backups remain under `/etc/wireguard/.windscribe-removed/`.

### Option 5 · Selected tunnel

| Action | Effect |
| --- | --- |
| 1 · Restart now | Restart this tunnel and check routing, source protection, exit IP and handshake. This interrupts its active connections and preserves its schedule. |
| 2 · Schedule restart | Choose an interval of 1–10080 minutes, a daily time in 24-hour `HH:MM` on the server clock, or disable scheduling. |
| 3 · Show 3x-ui JSON | Print the selected tunnel’s Freedom outbound for the panel. |
| 4 · Watchdog | Enable, run a diagnostic check, view recent logs or disable automatic recovery for this tunnel. |
| 0 · Back | Return to the list to select another tunnel. Enter 0 again to return to the main menu. |

## Automatic recovery

Choose **5 → tunnel number → 4**. Option **2** runs an immediate diagnostic without restarting. Option **1** installs or updates that tunnel’s systemd watchdog and enables it at boot. Option **3** shows logs and **4** disables monitoring. After downloading an updated manager, choose Enable or update again to refresh the watchdog’s private worker copy.

The first check runs after about 15 seconds. Subsequent checks run about 60 seconds after the last check finishes. The worker checks the source guard, key and route before sending HTTPS requests from the tunnel IPv4 address to Cloudflare (1.1.1.1) and, if needed, checkip.amazonaws.com. Either successful probe counts as healthy. These services see the requesting public address. On failure it logs handshake age and host UDP counters, checks ordinary HTTPS without the tunnel binding and checks VPN endpoint DNS.

Three consecutive failed rounds with healthy ordinary connectivity and endpoint DNS trigger a final probe. If that still fails, the worker tries to restart just the selected active tunnel and checks HTTPS again. Automatic attempts are limited to one every 15 minutes per tunnel. They interrupt sessions on that tunnel. A stopped service, missing source protection, changed identity or unhealthy host requires investigation. Scheduled restarts are independent. Disable fixed schedules if you only want failure-based recovery.

The watchdog tests the native tunnel, not Xray rules or individual sites. Inspect a tunnel with `journalctl -u windscribe-watch-wg-usa.service -n 40 --no-pager` or `systemctl list-timers windscribe-watch-wg-usa.timer`. Replace `wg-usa` with its actual name. Switching profiles keeps monitoring enabled. Removing a tunnel removes its worker and timer.

## Automatic DNS protection

Run this version once on an existing installation. At startup it checks managed profiles, backs up profiles containing DNS directives under `/etc/wireguard/.windscribe-dns-backups/`, removes those directives and clears managed link DNS overrides in systemd-resolved. Custom configurations that cannot be validated are skipped with a warning. The migration does not restart the tunnel.

Each managed wg-quick systemd service also strips DNS directives before starting and requests that systemd-resolved exclude its interface from default DNS routing. This covers boot, scheduled and manual systemd starts. Direct invocations of wg-quick bypass the systemd guard. Host DNS stays with the system resolver and may use the VPS provider. Other network managers, unrelated profiles and upstream outages can still affect DNS.

## Scheduled restarts

Schedules are off by default. Option 7 displays the server clock and the selected timer. Each schedule uses its own systemd timer and survives reboot. Interval timing starts from timer activation and repeats after each run finishes. Missed daily runs are skipped. Switching profiles keeps the schedule. Removing the tunnel removes its timer.

A restart interrupts that tunnel's active connections. Stagger timers across tunnels. The job checks endpoint IPv4 resolution before restarting, avoids overlapping manager operations on that tunnel and leaves manually stopped tunnels stopped. A successful DNS check cannot guarantee a successful reconnect. Check the last result with `journalctl -u windscribe-restart-wg-usa.service -n 20 --no-pager`, substituting your interface name.

## Connect to 3x-ui

In **Xray Settings → Outbounds**, append the printed JSON as a separate outbound. Keep the existing default first and check balancer tag prefixes. Test one client before moving production traffic. The script does not edit the panel database.

## Scope and precautions

- Supports one peer with a preshared key and a Windscribe IPv4 /32 address in 100.64.0.0/10. Imported hooks, IPv6 and DNS settings are ignored.
- The guard applies to traffic sourced from the tunnel's IPv4 address. It does not cover unrelated DNS queries or other source addresses.
- Verification contacts api.ipify.org or checkip.amazonaws.com to compare ordinary and tunnel exit IPs. Setup attempts rollback on failure. Keep a second SSH session open.
- Keep profiles and backups private. Never commit VPN credentials. The manager has been tested with simulated Linux commands. Verify on a test host before production use.
