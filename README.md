<img src="logo.png" alt="" width="96">

# Gluetun AutoSwitch

A plugin for [Dispatcharr](https://github.com/Dispatcharr/Dispatcharr).

Moves [Gluetun](https://github.com/qdm12/gluetun) to another VPN exit when a stream stays too slow, a provider keeps rejecting VOD or refuses it on this exit, a login is refused, a live source shows Cloudflare's block page, a scheduled speed test falls below your minimums, or a new exit fails the quick test that follows every switch. It remembers which exits worked for each account and checks VOD again right after a move.

Tested on Dispatcharr 0.33.0 and 0.34.1.

Works with [M3U Failover](https://github.com/Brxdy22/Dispatcharr-M3U-Failover) and [Failover Manager](https://github.com/Brxdy22/Dispatcharr-Failover-Manager-Plugin). All three together cover provider URL failover, account failover for VOD, and VPN exit switching.

See [Dispatcharr Failover Stack](https://github.com/Brxdy22/Dispatcharr-Failover-Stack) to install all three side by side.

## Install

Copy this repository's files into `/data/plugins/gluetun_autoswitch` in your Dispatcharr data folder, then enable **Gluetun AutoSwitch** on the Plugins page.

Or download `gluetun_autoswitch-1.10.zip` from Releases and import it on the Plugins page. Use that zip rather than GitHub's source zip, because Dispatcharr names the plugin after the zip's top folder.

## Use

1. Dispatcharr must run through Gluetun, with Gluetun's control server reachable from Dispatcharr.
2. Give the plugin a Gluetun API key, as shown under [Gluetun API key](#gluetun-api-key).
3. To fill the country and city lists, mount Gluetun's `servers` folder read-only at `/gluetun-servers` in Dispatcharr.
4. Set the Gluetun URL and Gluetun API key, and pick your allowed countries and cities in the plugin settings. At least one Allowed country is required. After changing Allowed countries, save and refresh the page to update the city and server lists.
5. Use **Check status** to confirm it can reach Gluetun, then turn on Auto switch.

Exits a provider refused are listed under **Blocked exits** for 30 days, with the account that refused them, and are never picked while listed. Untick one and save to allow it again.

## Gluetun API key

The plugin reads and changes Gluetun's settings, so Gluetun needs a role that allows both. Add this to Gluetun's auth file, `/gluetun/auth/config.toml`, with your own long random key, then restart Gluetun:

```toml
[[roles]]
name = "dispatcharr"
routes = ["GET /v1/vpn/settings", "PUT /v1/vpn/settings"]
auth = "apikey"
apikey = "your-long-random-key"
```

Put the same key in **Gluetun API key** in the plugin settings.

Keep this key private: `GET /v1/vpn/settings` returns your VPN private key. For the same reason, don't allow these routes with `auth = "none"` or a default role of `none` unless only trusted containers can reach Gluetun's control server.

## Second tunnel (optional)

Some accounts can use their own exit. Run a second Gluetun with its HTTP proxy on, send those accounts through it with [M3U Failover](https://github.com/Brxdy22/Dispatcharr-M3U-Failover) 1.6 or later (`egress`), and fill in the four **Second tunnel** settings:

| Setting | Example |
|---|---|
| Second tunnel: Gluetun URL | `http://<gluetun-b-ip>:8000` |
| Second tunnel: API key | the second Gluetun's control server key |
| Second tunnel: proxy URL | `http://<user>:<password>@<gluetun-b-ip>:8888` |
| Second tunnel: accounts | M3U account names, comma separated |

Each tunnel is then handled on its own: exit, checks, limits, blocked exits and moves. A move on one never closes streams of the other. Accounts not listed stay on the main tunnel. Leave the fields empty to use one tunnel.

The second Gluetun needs its own WireGuard key, a control server role as under [Gluetun API key](#gluetun-api-key), and no published ports. A complete example is in [Dispatcharr Failover Stack](https://github.com/Brxdy22/Dispatcharr-Failover-Stack).

## Notes

- **Remember which exits work for each account** (`exit_health`, on by default): records OK or failed per account and exit for 7 days, in a `health.json` file the plugin creates in its data folder, and prefers exits with a better record when picking the next one. Shown in **Check status**.
- **Check VOD right after a move** (`canary_after_move`, on by default): about 10 seconds after a move, each account's VOD canary is asked through M3U Failover, with a second look 35 seconds later. If one is refused, the hunt below takes over.
- **Move when one provider's live streams stay slow** (`slow_live_check`, on by default): if every live channel of one provider delivers under half of real time for `slow_live_seconds` (default 90) while someone watches, that provider is marked failed on this exit in exit health and the exit moves, unless every other exit it tried also failed. Other providers staying fast does not stop it. A "Provider slow" pop-up is shown. It follows the hourly limit and cooldown.
- A failed exit check or canary skips the hourly switch limit, but never a hard cap of 6 switches an hour.
- One provider refusing logins while the others log in is treated as that provider's problem, not the exit's, unless its VOD canary also failed. Repeated refusals are logged once per change, not every round.

- Exit checks and the relay list use Mullvad's public endpoints, so it is built for Mullvad.
- VOD rejection detection reads the attempts logged by [Failover Manager](https://github.com/Brxdy22/Dispatcharr-Failover-Manager-Plugin).
- After a switch it asks [M3U Failover](https://github.com/Brxdy22/Dispatcharr-M3U-Failover) 1.1.0 or later to close dead live connections, so streams reconnect sooner. Without it, streams wait for Dispatcharr's read timeout.
- Switching at the first refused VOD and the background VOD check need [M3U Failover](https://github.com/Brxdy22/Dispatcharr-M3U-Failover) 1.2 or later in front of the account. It finds the refusal and asks this plugin to move, on `127.0.0.1:9733`.
- Closing streams just before a switch needs [M3U Failover](https://github.com/Brxdy22/Dispatcharr-M3U-Failover) 1.2.1 or later. Update it first, because older versions pass that request on to your provider.
- Drag to reorder and search in the Allowed countries and cities lists come from [Clean Titles](https://github.com/Brxdy22/Dispatcharr-Clean-Titles-Plugin). Without it the lists still work.
- A refused account starts a hunt: the exit for it is blocked and the plugin moves until the account passes, up to 8 moves an hour, then waits an hour. It never moves while working playback is open.
- If the tunnel stays dead, however it got there, the plugin moves to another exit (up to 5 tries, then an hour off).
- One move for a slow VOD is allowed per hour. If the VOD still fails after it, a "VOD still failing" pop-up says so once and the exit stays.
- A provider's connection limit (HTTP 458 or 460) never moves the exit, even if picked in the rejection codes. A 458 still marks that account as refusing for 30 minutes.
- A player app can report a stalling VOD with `POST /vod-slow` on `127.0.0.1:9733` (`{"account", "title", "vod", "sources", "others", "refused"}`). The exit moves only when no other account can serve the title, the account is not refusing and no exit moved in the last hour. Exits that passed for that account are preferred. `GET /vod-accounts` is read-only and lists the accounts that are refusing or blocked on this exit.
- Run the tests with `python3 -m unittest test_plugin`.

## More by Brxdy22

- [M3U Failover](https://github.com/Brxdy22/Dispatcharr-M3U-Failover): Proxy that gives an M3U account several provider URLs and fails over between them. Docker image: [brxdy22/m3u-failover](https://hub.docker.com/r/brxdy22/m3u-failover).
- [Failover Manager](https://github.com/Brxdy22/Dispatcharr-Failover-Manager-Plugin): Retries a failed VOD stream on the next provider account that carries the title.
- [Clean Titles](https://github.com/Brxdy22/Dispatcharr-Clean-Titles-Plugin): Renames VOD movies and series to their official TMDB titles and tidies provider categories.
- [Teamarr Assistant](https://github.com/Brxdy22/Dispatcharr-Teamarr-Assistant-Plugin): Tags regional sports networks with their teams and starts Teamarr generations when new streams appear.

## Release notes

See [Releases](https://github.com/Brxdy22/Dispatcharr-Gluetun-AutoSwitch-Plugin/releases/latest).

## Credits

The refusal checks are ported from [Gluetun Rotate](https://github.com/PilaScat/gluetun-rotate) by Filippo Scatigna (MIT). Its notice is in `THIRD_PARTY_NOTICES.txt`.

## Licence

MIT
