"""Gluetun AutoSwitch: move Gluetun to another exit when streams stay too slow, or
when a provider keeps rejecting VOD on the current exit.

Dispatcharr only measures speed through FFmpeg, so channels on the Proxy profile
report nothing and this plugin measures for itself, without opening any extra
provider connection:

- Live: PCR timestamps in the newest buffered chunk give media seconds per wall
  second, which is the true playback speed.
- VOD: bytes sent against the title's average bitrate. Players read at their own
  pace, so a low rate alone proves nothing; unread data queued on a socket means
  the player, not the network, is holding things up, and such a window is ignored.

Refusals are ported from Gluetun Rotate (MIT, PilaScat): a login check that costs no
stream connection, and Cloudflare's block page behind a live 403. Unlike Rotate, local
proxies count as the provider, because every account here sits behind one. These two
wait for viewers to leave, and for VOD_END_GRACE_SECONDS after a VOD was last open;
slow streams and VOD rejections do not, as someone is already affected.

Rejections come from the attempts Failover Manager already logs, so no extra logins
reach the provider. Only answers a new address can fix count: a 404 (title missing)
or 458 (connection limit) says nothing about the exit.

Switches use PUT /v1/vpn/settings, whose body holds the WireGuard private key, so
the settings are never logged or written to disk. Measured against a real Gluetun:
null leaves a field as it was, only [] clears it, and a selection equal to the
current one answers 200 "settings left unchanged" without reconnecting.
"""
import base64
import contextlib
import http.client
import http.server
import ipaddress
import json
import logging
import os
import random
import re
import socket
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque, namedtuple

logger = logging.getLogger("plugins.gluetun_autoswitch")

PLUGIN_KEY = "gluetun_autoswitch"
# Gluetun's own server list, mounted read-only into Dispatcharr.
SERVERS_FILE = "/gluetun-servers/mullvad.json"
# Dispatcharr's web workers keep the plugin's lists from load time; see refresh_lists.
LIST_LISTENER = "gluetun_autoswitch_lists"
SAVE_ORIGINAL = "_gluetun_autoswitch_update_settings"
LIST_PATHS = ("/api/plugins/plugins/", "/api/plugins/plugins/gluetun_autoswitch/settings/")
REJECT_CODE_OPTIONS = [401, 403, 451, 502, 504, *range(520, 528), 530]

DEFAULTS = {
    "auto_switch": False,
    "tunnel_b_url": "",
    "tunnel_b_api_key": "",
    "tunnel_b_proxy": "",
    "tunnel_b_accounts": "",
    "notify_exit_events": True,
    "playback_only": True,
    "fail_seconds": 30,
    "exits": [
        "Ashburn VA",
        "Washington DC",
        "New York NY",
        "Secaucus NJ",
        "Boston MA",
        "Raleigh NC",
        "Atlanta GA",
        "Detroit MI",
        "Chicago IL",
        "Miami FL",
        "Kansas City MO",
        "Houston TX",
        "Dallas TX",
        "McAllen TX",
        "Denver CO",
        "Salt Lake City UT",
        "Phoenix AZ",
        "Seattle WA",
        "Los Angeles CA",
        "San Jose CA",
        "San Francisco CA",
    ],
    "exit_countries": ["USA"],
    "blocked_countries": [],
    "blocked_cities": [],
    "blocked_exits": [],
    "blocked_exits_info": "",
    "vod_block_switch": True,
    "vod_check_minutes": 15,
    "exit_health": True,
    "slow_live_check": True,
    "slow_live_seconds": 90,
    "canary_after_move": True,
    "min_speed": 0.9,
    "window_seconds": 90,
    "cooldown_minutes": 5,
    "max_switches_per_hour": 3,
    "reject_retries": 3,
    "reject_window_minutes": 15,
    "reject_codes": ["403", "520", "521", "522", "523", "524", "525", "526", "527"],
    "probe_minutes": 5,
    "probe_refusals": 2,
    "probe_skip": [],
    "speedtest_minutes": 60,
    "speedtest_failures": 2,
    "min_download": 30,
    "slow_percent": 40,
    "min_upload": 0,
    "max_ping": 150,
    "provider_ping_factor": 2,
    "gluetun_url": "http://127.0.0.1:8000",
    "gluetun_api_key": "",
}
TICK_SECONDS = 10
BACKLOG_BYTES = 256 * 1024
STALE_CHUNK_SECONDS = 20
PCR_JUMP_SECONDS = 30
TS_PACKET = 188
JOURNAL_LINES = 500
HOUR = 3600
EXIT_CHECK_URL = "https://am.i.mullvad.net/json"
RELAYS_URL = "https://api.mullvad.net/www/relays/wireguard/"
RELAYS_MAX_AGE = 86400
MINUTES_BELOW = 600  # providers put minutes in the seconds field: 108, not 6493
PLAUSIBLE_MBPS = (0.3, 30)  # a real short episode implies a bitrate in this range
MIN_MOVIE_SECONDS = 2400  # shorter movie lengths are mostly placeholders like 00:20:00
ASSUMED_MOVIE_SECONDS = 10800  # too long only misses a slow stream; too short cuts healthy ones
PLUGIN_KEY = "gluetun_autoswitch"
SPEED_FIELD = "speedtest_last"
SPEED_HOST = "speed.cloudflare.com"
SPEED_DOWN_BYTES = 50_000_000  # Cloudflare answers 403 to 100 MB
SPEED_DOWN_SECONDS = 8
SPEED_UP_SECONDS = 5
SPEED_UP_BYTES = 10_000_000
SPEED_WARMUP_SECONDS = 1
SPEED_CHUNK = 65536
SPEED_RETEST_SECONDS = 300  # a failed test is confirmed soon, not an hour later
SPEED_SETTLE_SECONDS = 120  # a new exit gets its own test shortly after a switch
BASELINE_TESTS = 20
BASELINE_MINIMUM = 2
MOVE_HOLD_SECONDS = 6  # m3u-failover keeps new requests waiting this long at most
CLOSE_SETTLE_SECONDS = 0.5  # lets the close reach the provider before the tunnel goes
FEED_MEMORY_SECONDS = 1800  # a stream gets one exit change per this long
WORSE_SHARE = 0.5  # unless it runs under half its speed from before the move: then the new exit is to blame
WORSE_AFTER_SECONDS = 60  # a stream gets this long on the new exit before that comparison counts
EXIT_CHECK_SECONDS = 10  # after any move, the new exit gets a quick test once the tunnel is back
EXIT_CHECK_RETRY_SECONDS = 15  # one more try when the tunnel was not back yet
EXIT_CHECK_DOWN_SECONDS = 5  # short, because it runs while people may be watching
SEVERE_SHARE = 0.25  # a scheduled test under this share of the usual fails at once
SLOW_BLOCK_HOURS = 6  # an exit proven slow is skipped this long, not 30 days: slowness passes
SLOW_BLOCK_ACCOUNT = "slow speed"
SPEED_EVIDENCE_SECONDS = 3 * HOUR  # a speed test this old still speaks for the exit it ran on
VOD_PING_SECONDS = 120  # a provider ping taken for a slow VOD is reused this long
VOD_SLOW_MEMORY_SECONDS = 30 * 60  # a provider slow on an exit still counts against it this long
FAIL_SPEED = 0.6  # with playback_only, a stream must fall under this to count as failing
DROP_AFTER_SECONDS = 5  # time for the tunnel to come back before streams reconnect
LOG_PATH = "/data/logs/dispatcharr.log"
REFUSED_STATUSES = frozenset(range(520, 528))
BLOCK_PAGE_MARKER = b"Website Access Blocked"
BLOCK_CHECK_BYTES = 16384
MAX_BLOCK_CHECKS = 3
BLOCK_RECHECK_SECONDS = 120
BLOCK_FEED_SECONDS = 1800
LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
PROBE_TIMEOUT = 15
ACCOUNTS_REFRESH_SECONDS = 900
REPAIR_SECONDS = 60
MAX_REPAIRS = 5
# 1.9.7 design notes (keep when editing):
# - A refused local account starts a "hunt" (hunt.json): check, block the exit for it, move,
#   until it passes. Background/canary findings only queue; the hunt never cuts working playback.
# - "One VOD move per hour" (vod_move.json) limits slow VOD only, not refusals.
# - The watchdog repairs a dead tunnel however it died; before, only our own moves armed it.
# 1.10.0.1 design notes (HTTP 52x on login):
# - /__vod_check passes on 52x (not "missing", not 403), so the hunt also asks for the login:
#   52x there is a refusal. Before, a hunt "passed" while every login answered 520.
# - Login checks answering 52x probe_refusals times in a row start a hunt for that account.
#   The polite "login refused" cause never moves under playback_only; the hunt never cuts
#   working playback, so it is safe there.
# - 52x inside SLOT_HOLD_SECONDS of a move may be the provider still holding the old exit's
#   slot: no verdict, no strike, or one move would chain into the next.
# - A provider outage answers 52x on every exit and looks the same as a blocked one. So a
#   refusal that is only 52x (m3u-failover's "http52x" notice, or our own login strikes) blocks
#   the exit for HTTP52_BLOCK_HOURS, not 30 days, and moves at most HTTP52_MAX_MOVES times per
#   HTTP52_WINDOW_SECONDS; then the account leaves the hunt. The notice never moves by itself.
HTTP52_BLOCK_HOURS = 1
HTTP52_MAX_MOVES = 3
HTTP52_WINDOW_SECONDS = 2 * 3600
REPAIR_BACKOFF_SECONDS = 3600  # after MAX_REPAIRS moves without a tunnel, wait this long
DEAD_STRIKES = 2  # watchdog reads in a row with no tunnel before it moves
TUNNEL_PROBE = ("1.1.1.1", 443)  # second opinion: the exit check service alone may be down
HUNT_SPACING_SECONDS = 30  # between a hunt move and its verdict
HUNT_MAX_MOVES = 8  # hunt moves within HUNT_BACKOFF_SECONDS, then it waits
HUNT_BACKOFF_SECONDS = 3600
PROXY_FORBIDDEN = re.compile(r"\bHTTP 403 from (?P<url>\S+)")
STREAM_FORBIDDEN = re.compile(
    r"Stream process error for channel (?P<channel>[0-9a-f-]{36}): .*\bHTTP Error 403\b"
)
ATTEMPT = re.compile(
    r"Connection attempt \d+/\d+ for URL: (?P<url>\S+) for channel (?P<channel>[0-9a-f-]{36})"
)
Account = namedtuple("Account", "name server_url username password user_agent")
REJECTION_LINE = re.compile(
    r"\[(?:Failover-Manager|VOD-Failover)\] Marked \w+ on account (?P<account>.+?) as bad for \d+s "
    r"\(\w+\): Streaming error: (?P<code>\d{3}) "
)
# m3u-failover asks here when every server of an account refuses VOD on this exit.
# Everything in Gluetun's namespace shares 127.0.0.1, so only those containers reach it.
BLOCK_HOST = "127.0.0.1"
BLOCK_PORT = 9733
OPEN_LISTENERS = []
BLOCK_PATH = "/vod-blocked"
SLOW_PATH = "/vod-slow"  # Zapp: the VOD someone is watching stalls or runs under its bitrate
ACCOUNTS_PATH = "/vod-accounts"  # Zapp: GET, read-only: the accounts that will not serve a VOD now
VOD_MOVE_SECONDS = HOUR  # one VOD-driven move (slow or refused) per this long
VOD_MOVE_GRACE_SECONDS = 120  # stalls this soon after that move come from the move itself
REFUSED_CODES = frozenset({403, 458, 520})  # the account will not serve now
# A provider's connection limit says nothing about the exit: never a reason to move, even if picked.
LIMIT_CODES = frozenset({458, 460})
REFUSED_MEMORY_SECONDS = 30 * 60
BLOCK_DAYS = 30
BLOCKED_FIELD = "blocked_exits"
BLOCKED_INFO_FIELD = "blocked_exits_info"
LIST_VERSION = re.compile(r"List version (\d+)")
EXIT_WATCH_SECONDS = 60  # how often the current exit is compared with the rules
EXIT_CACHE_SECONDS = 60  # an exit read this recently is trusted for a block
VOD_END_GRACE_SECONDS = 180  # a player reconnects to seek and plays on from its buffer
RECENT_MOVE_SECONDS = 30  # a request this soon after a move rides on it instead of moving again
HEALTH_DAYS = 7  # an exit's record per account is forgotten after this long
SLOW_LIVE_SPEED = 0.5  # delivered media seconds per wall second: under half of the expected rate
STORM_CAP = 6  # urgent proofs (failed exit check, canary) skip the hourly limit, but never this one
CANARY_AFTER_MOVE_SECONDS = 10  # the new exit's VOD canary runs this long after a move
CANARY_RECHECK_SECONDS = 35  # second look: a later 403 pause, or an account that gave no verdict
SLOT_HOLD_SECONDS = 300  # a provider may hold a slot this long after a move: don't chain moves inside it
MAX_CANARY_CHAIN = 2  # canary-driven moves within one slot-hold window
LOG_EVERY = 50  # a long streak is logged on change, then once per this many rounds
VOD_CHECK_FIRST_SECONDS = 120  # the first background check after a start
DATA_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "_data", PLUGIN_KEY,
)


def last_pcr(data, pid=None):
    """(pid, seconds) of the newest PCR in an MPEG-TS chunk, or None."""
    size = len(data)
    if size < TS_PACKET * 2:
        return None
    start = next(
        (i for i in range(TS_PACKET) if data[i] == 0x47 and data[i + TS_PACKET] == 0x47),
        None,
    )
    if start is None:
        return None
    offset = start + ((size - start) // TS_PACKET - 1) * TS_PACKET
    while offset >= start:
        p = data[offset:offset + TS_PACKET]
        offset -= TS_PACKET
        if p[0] != 0x47 or not p[3] & 0x20 or p[4] < 7 or not p[5] & 0x10:
            continue
        packet_pid = ((p[1] & 0x1F) << 8) | p[2]
        if pid is not None and packet_pid != pid:
            continue
        base = (p[6] << 25) | (p[7] << 17) | (p[8] << 9) | (p[9] << 1) | (p[10] >> 7)
        extension = ((p[10] & 1) << 8) | p[11]
        return packet_pid, (base * 300 + extension) / 27_000_000
    return None


class LiveTracker:
    """Media seconds per wall second over the window."""

    def __init__(self):
        self.samples = deque()
        self.pid = None

    def add(self, wall, pcr, window):
        if self.samples:
            last_wall, last = self.samples[-1]
            # Ad-break resets and the 26-hour PCR wrap are not speed changes.
            if pcr < last or pcr - last > (wall - last_wall) + PCR_JUMP_SECONDS:
                self.samples.clear()
        self.samples.append((wall, pcr))
        while len(self.samples) > 2 and wall - self.samples[1][0] >= window:
            self.samples.popleft()

    def speed(self, window):
        if len(self.samples) < 2:
            return None
        first_wall, first = self.samples[0]
        last_wall, last = self.samples[-1]
        if last_wall - first_wall < window:
            return None
        return (last - first) / (last_wall - first_wall)


class VodTracker:
    """Delivered bytes against the bytes per second the title needs."""

    def __init__(self):
        self.samples = deque()

    def add(self, wall, sent, backlogged, window):
        if self.samples and sent < self.samples[-1][1]:
            self.samples.clear()  # a seek opens a new request and restarts the count
        self.samples.append((wall, sent, backlogged))
        while len(self.samples) > 2 and wall - self.samples[1][0] >= window:
            self.samples.popleft()

    def speed(self, required, window):
        if required <= 0 or len(self.samples) < 2:
            return None
        first_wall, first, _ = self.samples[0]
        last_wall, last, _ = self.samples[-1]
        if last_wall - first_wall < window:
            return None
        if any(sample[2] for sample in self.samples):
            return None
        return (last - first) / (last_wall - first_wall) / required


def _items(value):
    """The entries of a multi-select list, or of comma-separated text."""
    return value if isinstance(value, (list, tuple)) else str(value or "").split(",")


def parse_codes(text):
    """{403, 520, 521} from '403, 520-521' or ['403', '520', '521']."""
    codes = set()
    for part in _items(text):
        match = re.fullmatch(r"\s*(\d{3})(?:\s*-\s*(\d{3}))?\s*", part)
        if match:
            codes.update(range(int(match[1]), int(match[2] or match[1]) + 1))
    return codes


def parse_rejection(line, codes):
    """(account, status) when a log line is a VOD attempt refused with one of the codes."""
    match = REJECTION_LINE.search(line)
    if match and int(match["code"]) in codes:
        return match["account"], int(match["code"])
    return None


def refused_urls(lines):
    """Stream URLs answered with a 403, oldest first and without repeats."""
    attempted, refused = {}, {}
    for line in lines:
        attempt = ATTEMPT.search(line)
        if attempt:
            attempted[attempt["channel"]] = attempt["url"]
            continue
        found = STREAM_FORBIDDEN.search(line)
        if found and found["channel"] in attempted:
            refused[attempted[found["channel"]]] = None
            continue
        proxied = PROXY_FORBIDDEN.search(line)
        if proxied:
            refused[proxied["url"]] = None
    return list(refused)


def feed_of(url):
    """The last part of a stream URL: never journal the rest, it holds credentials."""
    return urllib.parse.urlparse(url).path.rsplit("/", 1)[-1]


# ---------------------------------------------------------------- extra tunnel (1.10)
# DESIGN (wiki second-tunnel-plan): the main Gluetun ("gluetun-a") serves every account except
# those listed for the extra one ("gluetun-b", a second instance with its own exit). The extra
# tunnel is a TunnelService: a second Service with its own Store folder (switches, blocked list,
# health, hunt, VOD move, speed are all per tunnel; the old files stay the main tunnel's), its
# own Gluetun control URL and key, and every measurement of that exit sent through that
# Gluetun's HTTP proxy. The proxy is held per thread (routed) so the measuring functions keep
# their signatures. NEVER add a fallback that drops the proxy: the reading would then describe
# the other tunnel and move the wrong one. m3u-failover, Gluetun control servers and Mullvad's
# server list are local or tunnel independent and are asked directly.
TUNNEL_NAME = "gluetun-b"
_ROUTE = threading.local()


def route_proxy():
    return getattr(_ROUTE, "proxy", "")


@contextlib.contextmanager
def routed(proxy):
    old = route_proxy()
    _ROUTE.proxy = proxy
    try:
        yield
    finally:
        _ROUTE.proxy = old


def open_url(request, timeout):
    """urlopen through this thread's tunnel. Local addresses are never proxied."""
    proxy = route_proxy()
    url = request if isinstance(request, str) else request.full_url
    if not proxy or urllib.parse.urlsplit(url).hostname in LOCAL_HOSTS:
        return urllib.request.urlopen(request, timeout=timeout)
    handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    return urllib.request.build_opener(handler).open(request, timeout=timeout)


def tunnel_connection(host, port, timeout, https=False):
    kind = http.client.HTTPSConnection if https else http.client.HTTPConnection
    proxy = route_proxy()
    if not proxy:
        return kind(host, port, timeout=timeout)
    parts = urllib.parse.urlsplit(proxy)
    connection = kind(parts.hostname, parts.port, timeout=timeout)
    headers = {}
    if parts.username:
        login = f"{urllib.parse.unquote(parts.username)}:{urllib.parse.unquote(parts.password or '')}"
        headers["Proxy-Authorization"] = "Basic " + base64.b64encode(login.encode()).decode()
    connection.set_tunnel(host, port or (443 if https else 80), headers=headers)
    return connection


def tunnel_config(settings):
    """The extra tunnel's settings, or None while any of them is missing: then every account
    stays with the main tunnel, as before 1.10."""
    url = str(settings.get("tunnel_b_url") or "").strip()
    proxy = str(settings.get("tunnel_b_proxy") or "").strip()
    accounts = frozenset(parse_exits(settings.get("tunnel_b_accounts")))
    if not (url and proxy and accounts):
        return None
    try:
        parts = urllib.parse.urlsplit(proxy)
        if parts.scheme != "http" or not parts.hostname or not parts.port:
            return None
    except ValueError:
        return None
    return {"url": url, "proxy": proxy, "accounts": accounts,
            "api_key": str(settings.get("tunnel_b_api_key") or "").strip()}


def tunnel_dir(data_dir, name=TUNNEL_NAME):
    path = os.path.join(data_dir, "tunnels", name)
    os.makedirs(path, exist_ok=True)
    return path


def fetch_status(url, agent):
    """(status, start of an error body). The stream is closed unread if it opens."""
    request = urllib.request.Request(url, headers={"User-Agent": agent} if agent else {})
    try:
        with open_url(request, PROBE_TIMEOUT) as response:
            return response.status, b""
    except urllib.error.HTTPError as error:
        return error.code, error.read(BLOCK_CHECK_BYTES) or b""
    except Exception:
        return None, b""


def direct_url(url, proxy_status):
    """The same stream on the proxy's real upstream, or None if that is unknown."""
    upstreams = proxy_status.get("upstreams") or [""]
    host = str(proxy_status.get("preferred") or upstreams[0]).split(" ")[0]
    if not host:
        return None
    return urllib.parse.urlsplit(url)._replace(scheme="http", netloc=host).geturl()


def read_proxy_status(server_url):
    try:
        with urllib.request.urlopen(f"{server_url.rstrip('/')}/__status", timeout=5) as response:
            return json.loads(response.read())
    except Exception:
        return None


def check_target(url):
    """The URL to re-check a 403 on. Through m3u-failover a repeat 403 would pause the
    whole account (measured on a real provider), so go around it to the provider; the request
    still leaves through the tunnel. None when the real address is unknown."""
    parts = urllib.parse.urlsplit(url)
    if parts.hostname not in LOCAL_HOSTS:
        return url
    status = read_proxy_status(f"{parts.scheme}://{parts.netloc}")
    return direct_url(url, status) if status else None


def probe_url(account):
    query = urllib.parse.urlencode({"username": account.username, "password": account.password})
    return f"{account.server_url.rstrip('/')}/player_api.php?{query}"


def clean_seconds(value, size=0):
    """A stored or provider length in seconds. A small number may be minutes, and the file
    size tells them apart: 198 "seconds" of a 4 GB file would be 161 Mbps. When unsure
    it reads as minutes, the safe error: too long can only hide a slow stream."""
    try:
        seconds = int(float(value or 0))
    except (TypeError, ValueError):
        return 0
    if seconds <= 0:
        return 0
    if seconds >= MINUTES_BELOW:
        return seconds
    if size > 0 and PLAUSIBLE_MBPS[0] <= size * 8 / seconds / 1_000_000 <= PLAUSIBLE_MBPS[1]:
        return seconds
    return seconds * 60


def provider_seconds(info):
    """Length from get_vod_info. HH:MM:SS is the reliable field, duration_secs often is not."""
    match = re.fullmatch(r"(\d+):(\d{2}):(\d{2})", str(info.get("duration") or "").strip())
    if match:
        seconds = int(match[1]) * 3600 + int(match[2]) * 60 + int(match[3])
        if seconds:
            return seconds
    return clean_seconds(info.get("duration_secs"))


def movie_seconds(stored, ask_provider, size=0):
    """(seconds, where it came from). Only asks the provider when Dispatcharr can't say."""
    seconds = clean_seconds(stored, size)
    if seconds >= MIN_MOVIE_SECONDS:
        return seconds, "stored"
    seconds = ask_provider()
    if seconds >= MIN_MOVIE_SECONDS:
        return seconds, "provider"
    return ASSUMED_MOVIE_SECONDS, "assumed"


def lookup_movie_seconds(movie, profile_id):
    """One small API call for the movie being played, with no stream connection."""
    from apps.m3u.models import M3UAccountProfile
    from apps.vod.models import M3UMovieRelation
    relations = M3UMovieRelation.objects.filter(
        movie=movie, m3u_account__is_active=True, m3u_account__account_type="XC",
    ).select_related("m3u_account")
    profile = M3UAccountProfile.objects.filter(id=profile_id).first() if profile_id else None
    relation = profile and relations.filter(m3u_account_id=profile.m3u_account_id).first()
    relation = relation or relations.first()
    if relation is None:
        return 0
    account = relation.m3u_account
    query = urllib.parse.urlencode({
        "username": account.username, "password": account.password,
        "action": "get_vod_info", "vod_id": relation.stream_id,
    })
    request = urllib.request.Request(
        f"{account.server_url.rstrip('/')}/player_api.php?{query}",
        headers={"User-Agent": account.get_user_agent_string()},
    )
    try:
        with urllib.request.urlopen(request, timeout=PROBE_TIMEOUT) as response:
            return provider_seconds(json.loads(response.read()).get("info") or {})
    except Exception:
        return 0


def load_accounts():
    from django.db import close_old_connections
    from apps.m3u.models import M3UAccount
    close_old_connections()
    try:
        return [
            Account(row.name, row.server_url, row.username, row.password, row.get_user_agent_string())
            for row in M3UAccount.objects.filter(account_type="XC", is_active=True)
            if row.server_url and row.username and row.password
        ]
    finally:
        close_old_connections()


def probe_accounts_for(accounts, skip):
    """The accounts to login-check: all but those named in the skip setting (case-insensitive)."""
    skipped = set(parse_exits(skip))
    return [a for a in accounts if a.name.strip().lower() not in skipped]


def route(urgent, polite, watching):
    """('act' or 'hold' or '', causes). Polite causes wait until nobody is watching."""
    if urgent:
        return "act", urgent + polite
    if polite:
        return ("hold" if watching else "act"), polite
    return "", []


def fail_seconds(settings):
    """How long a stream must stay under FAIL_SPEED, on top of the averaging window.
    A blank or broken box falls back to the default instead of stopping the monitor."""
    try:
        return max(float(settings.get("fail_seconds")), 0.0)
    except (TypeError, ValueError):
        return float(DEFAULTS["fail_seconds"])


def waits_for_playback(action, urgent, settings):
    """Whether a move from polite causes alone must wait. Speed tests, login refusals and
    block pages can be passing trouble, and a move can land somewhere worse, so with
    playback_only they only move together with a playback failure."""
    return action == "act" and not urgent and bool(settings["playback_only"])


class RejectionTracker:
    """Refused attempts per account on the current exit."""

    def __init__(self):
        self.seen = {}

    def add(self, account, now):
        self.seen.setdefault(account, []).append(now)

    def counts(self, now, window):
        self.seen = {
            account: kept
            for account, moments in self.seen.items()
            if (kept := [moment for moment in moments if now - moment < window])
        }
        return {account: len(moments) for account, moments in self.seen.items()}

    def clear(self):
        self.seen = {}


class LogTail:
    """New lines of a log that gets rotated. Starts at the end: old lines are history."""

    def __init__(self, path):
        self.path = path
        self.inode = None
        self.offset = 0

    def read(self):
        try:
            info = os.stat(self.path)
        except OSError:
            return []
        if self.inode is None:
            self.inode, self.offset = info.st_ino, info.st_size
            return []
        if info.st_ino != self.inode or info.st_size < self.offset:
            self.inode, self.offset = info.st_ino, 0
        with open(self.path, "rb") as handle:
            handle.seek(self.offset)
            data = handle.read()
        complete = data.rfind(b"\n") + 1  # leave a half-written line for the next read
        self.offset += complete
        return data[:complete].decode("utf-8", "replace").splitlines()


def parse_exits(text):
    return [str(city).strip().lower() for city in _items(text) if str(city).strip()]


def next_exit(current, exits):
    """The allowed exit after the current one, or None when there is nowhere to go."""
    current = [city.strip().lower() for city in current or []]
    if not exits:
        return None
    position = min((exits.index(city) for city in current if city in exits), default=-1)
    ordered = exits[position + 1:] + exits[:position + 1]
    for city in ordered:
        if city not in current:
            return city
    return None


def needs_relays(countries, cities, blocked_countries, blocked_cities):
    """Whether a block can only be honoured by knowing which city is in which country."""
    return bool(blocked_countries and cities) or bool(blocked_cities and not cities and countries)


def plan_move(current_countries, current_cities, countries, cities,
              blocked_countries=(), blocked_cities=(), relays=None, choose=random.choice):
    """(countries, cities, label) to send to Gluetun, or None when there is nowhere to go.

    Listed cities win and clear the country filter: Gluetun accepts a city and country
    that match no server, then has no tunnel at all. With no cities it picks a random
    server: a new country when there are several, else the same one again, in other
    capitals because Gluetun ignores identical settings. Gluetun cannot exclude a city,
    so a blocked city makes the plugin pick the country's city itself from relays.
    """
    if cities:
        banned = set(blocked_cities)
        for country in blocked_countries:
            banned.update((relays or {}).get(country, []))
        allowed = [city for city in cities if city not in banned]
        city = next_exit(current_cities, allowed)
        return ([], [city], city) if city else None
    current = [city.strip().lower() for city in current_cities or []]
    allowed = [country for country in countries if country not in blocked_countries]
    if not allowed:
        return None
    if blocked_cities:
        here = list(current_countries or []) or [
            country for country, names in (relays or {}).items() if set(names) & set(current)
        ]
        first = next_exit(here, allowed)
        ordered = [first] * bool(first) + [c for c in allowed if c != first]
        for country in ordered:
            names = [
                city for city in (relays or {}).get(country, [])
                if city not in blocked_cities and city not in current
            ]
            if names:
                city = choose(sorted(names))
                return [], [city], city
        return None
    existing = list(current_countries or [])
    country = next_exit(existing, allowed) or allowed[0]
    return ([country.upper()] if existing == [country] else [country]), [], country


def held_back(switches, now, cooldown_seconds, per_hour, proven=False):
    """Why a switch must wait, or '' when it may go ahead. A proven bad exit (failed exit
    check or canary) skips the hourly limit, but never the storm cap."""
    recent = [moment for moment in switches if now - moment < HOUR]
    if recent and now - max(recent) < cooldown_seconds:
        return "cooling down after the last switch"
    if proven:
        if len(recent) >= max(per_hour, STORM_CAP):
            return "storm cap reached: too many switches in an hour even for a proven bad exit"
        return ""
    if len(recent) >= per_hour:
        return "hourly limit reached: the provider may be the problem, not the exit"
    return ""


def record_health(entries, account, host, ok, now, city=None, days=HEALTH_DAYS):
    """The health entries with one more result for this account on this exit. Entries older
    than the memory are dropped. Keys are made from names read at run time."""
    entries = {k: dict(v) for k, v in (entries or {}).items() if now - float(v.get("at") or 0) < days * 86400}
    if not account or not host:
        return entries
    key = f"{account}|{host}"
    old = entries.get(key, {})
    entries[key] = {
        "account": account, "host": host, "city": city or old.get("city"), "ok": bool(ok), "at": now,
        "good": int(old.get("good") or 0) + (1 if ok else 0),
        "bad": int(old.get("bad") or 0) + (0 if ok else 1),
    }
    return entries


def proven_exits(entries, now, days=HEALTH_DAYS, account=None):
    """Hosts where every provider on record passed its latest check, and no check failed.
    With an account: the hosts where that account's latest check passed."""
    if account:
        return {
            e["host"] for e in (entries or {}).values()
            if e.get("account") == account and e.get("ok") and e.get("host")
            and now - float(e.get("at") or 0) < days * 86400
        }
    hosts, providers = {}, set()
    for entry in (entries or {}).values():
        if now - float(entry.get("at") or 0) >= days * 86400 or not entry.get("host"):
            continue
        hosts.setdefault(entry["host"], {})[entry.get("account")] = bool(entry.get("ok"))
        if entry.get("account") != "exit check":
            providers.add(entry.get("account"))
    return {h for h, seen in hosts.items() if providers and providers <= seen.keys() and all(seen.values())}


def exit_scores(entries, now, days=HEALTH_DAYS):
    """host -> score from the latest result of each account there: +1 worked, -2 failed."""
    scores = {}
    for entry in (entries or {}).values():
        if now - float(entry.get("at") or 0) >= days * 86400 or not entry.get("host"):
            continue
        scores[entry["host"]] = scores.get(entry["host"], 0) + (1 if entry.get("ok") else -2)
    return scores


def slow_live_accounts(readings, names):
    """Accounts whose measured live channels are all under SLOW_LIVE_SPEED. names maps a
    reading's profile to an account name. One healthy channel of the account clears it."""
    slow, fine = set(), set()
    for r in readings:
        if r.get("kind") != "live" or r.get("speed") is None:
            continue
        account = names(r.get("profile"))
        if not account:
            continue
        (slow if r["speed"] < SLOW_LIVE_SPEED else fine).add(account)
    return slow - fine


def another_exit_may_work(entries, account, host, now, days=HEALTH_DAYS):
    """False only when this account has results on other exits and every one failed:
    moving would have nowhere better to go. Unknown exits count as maybe."""
    others = [
        e for e in (entries or {}).values()
        if e.get("account") == account and e.get("host") != host and now - float(e.get("at") or 0) < days * 86400
    ]
    return not others or any(e.get("ok") for e in others)


def render_health(entries, now, limit=20):
    """Short lines for the status action, newest first."""
    live = [e for e in (entries or {}).values() if now - float(e.get("at") or 0) < HEALTH_DAYS * 86400]
    live.sort(key=lambda e: -float(e.get("at") or 0))
    return [
        f"{e.get('account')} on {e.get('city') or ''} {e.get('host')}: {'ok' if e.get('ok') else 'FAILED'} "
        f"{int((now - float(e.get('at') or 0)) // 3600)}h ago (ok {e.get('good', 0)}, failed {e.get('bad', 0)})".replace("  ", " ")
        for e in live[:limit]
    ]


def backlog_from_proc(text):
    """Largest unread or unsent queue on an open socket, from /proc/net/tcp."""
    largest = 0
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 5 or fields[3] not in ("01", "08"):  # ESTABLISHED, CLOSE_WAIT
            continue
        tx_queue, rx_queue = (int(value, 16) for value in fields[4].split(":"))
        address = socket.inet_ntoa(struct.pack("<I", int(fields[2].split(":")[0], 16)))
        ip = ipaddress.ip_address(address)
        client_facing = ip.is_private and not ip.is_loopback
        largest = max(largest, rx_queue, tx_queue if client_facing else 0)
    return largest


def read_backlog():
    try:
        with open("/proc/net/tcp", encoding="ascii") as handle:
            return backlog_from_proc(handle.read())
    except OSError:
        return BACKLOG_BYTES  # unknown: assume the player is fine rather than switch


def _text(value):
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


AUTH_HELP = ("check the Gluetun API key, and that its role in Gluetun's auth config "
             "lists GET and PUT /v1/vpn/settings")


class Gluetun:
    def __init__(self, base_url, api_key=""):
        self.base_url = str(base_url).rstrip("/")
        self.api_key = str(api_key or "").strip()

    def _request(self, method, body=None):
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        request = urllib.request.Request(
            f"{self.base_url}/v1/vpn/settings",
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            if error.code in (401, 403):
                raise RuntimeError(f"Gluetun answered {error.code}: {AUTH_HELP}") from None
            detail = error.read(300).decode("utf-8", "replace")
            raise RuntimeError(f"Gluetun answered {error.code}: {detail}") from None

    def settings(self):
        return json.loads(self._request("GET"))

    def selection(self):
        """(countries, cities, hostnames) Gluetun is set to."""
        selection = self.settings()["provider"]["server_selection"]
        return (selection.get("countries") or [], selection.get("cities") or [],
                selection.get("hostnames") or [])

    def move_to(self, countries, cities, hostnames=None):
        """hostnames None leaves Gluetun's server names as they are; [] clears them."""
        settings = self.settings()
        selection = settings["provider"]["server_selection"]
        selection["countries"] = countries
        selection["cities"] = cities
        if hostnames is not None:
            selection["hostnames"] = hostnames
        answer = self._request("PUT", settings)
        if b"unchanged" in answer:
            raise RuntimeError("Gluetun left its settings unchanged and did not reconnect")
        if answer.strip() == b"crashed":
            raise RuntimeError("Gluetun found no server for this selection")


def parse_relays(rows):
    """{country: [cities]} in Gluetun's spelling, which only drops Mullvad's comma."""
    relays = {}
    for row in rows:
        if row.get("active", True):
            cities = relays.setdefault(str(row["country_name"]).lower(), [])
            city = str(row["city_name"]).replace(",", "").lower()
            if city not in cities:
                cities.append(city)
    return relays


def load_relays(store):
    """Mullvad's cities per country, from a daily cache; a stale copy beats none."""
    cached = store.relays()
    if cached.get("relays") and time.time() - float(cached.get("at") or 0) < RELAYS_MAX_AGE:
        return cached["relays"]
    try:
        with urllib.request.urlopen(RELAYS_URL, timeout=15) as response:
            relays = parse_relays(json.loads(response.read()))
        store.set_relays({"at": time.time(), "relays": relays})
        return relays
    except Exception:
        return cached.get("relays")


class RateMeter:
    """Mbps after a warm-up, because TLS and TCP slow start would drag the average down."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.start = clock()
        self.began = None
        self.counted = 0
        self.last = self.start

    def add(self, size):
        self.last = self.clock()
        if self.began is None:
            if self.last - self.start >= SPEED_WARMUP_SECONDS:
                self.began = self.last
        else:
            self.counted += size

    def elapsed(self):
        return self.clock() - self.start

    def mbps(self):
        if self.began is None or self.last <= self.began:
            return None
        return self.counted * 8 / (self.last - self.began) / 1_000_000


def measure_download(seconds=SPEED_DOWN_SECONDS):
    """One connection on purpose: a stream gets one, so this is the speed it can reach."""
    url = f"https://{SPEED_HOST}/__down?bytes={SPEED_DOWN_BYTES}"
    request = urllib.request.Request(url, headers={"User-Agent": "gluetun-autoswitch"})
    meter = RateMeter()
    try:
        while meter.elapsed() < seconds:
            with open_url(request, 15) as response:
                while meter.elapsed() < seconds:
                    chunk = response.read(SPEED_CHUNK)
                    if not chunk:
                        break
                    meter.add(len(chunk))
    except Exception as error:  # a dropped connection still leaves what was measured
        logger.warning("Gluetun AutoSwitch: download test stopped: %s", error)
    return meter.mbps()


def upload_mbps(rounds):
    """Mbps from (bytes, seconds) rounds, leaving out the slow first one when there are more."""
    counted = rounds[1:] or rounds
    seconds = sum(taken for _, taken in counted)
    return sum(size for size, _ in counted) * 8 / seconds / 1_000_000 if seconds > 0 else None


def measure_upload():
    """Times each upload to the server's reply. Timing send() alone reads about twice the
    real speed (measured), because it only proves the data reached a local buffer."""
    connection = tunnel_connection(SPEED_HOST, 443, 15, https=True)
    body = b"0" * SPEED_UP_BYTES
    headers = {"User-Agent": "gluetun-autoswitch", "Content-Type": "application/octet-stream"}
    rounds = []
    started = time.monotonic()
    try:
        while time.monotonic() - started < SPEED_UP_SECONDS:
            begun = time.monotonic()
            connection.request("POST", "/__up", body=body, headers=headers)
            response = connection.getresponse()
            response.read()
            if response.status != 200:
                raise RuntimeError(f"HTTP {response.status}")
            rounds.append((SPEED_UP_BYTES, time.monotonic() - begun))
    except Exception as error:
        logger.warning("Gluetun AutoSwitch: upload test stopped: %s", error)
    finally:
        connection.close()
    return upload_mbps(rounds) if rounds else None


def connect_ms(host, port, tries=3):
    """Best TCP handshake time. No login and no stream, so it uses no provider slot."""
    best = None
    for _ in range(tries):
        started = time.monotonic()
        try:
            if route_proxy():  # through the extra tunnel: time until its proxy reaches the host
                connection = tunnel_connection(host, port, 5)
                try:
                    connection.connect()
                finally:
                    connection.close()
            else:
                socket.create_connection((host, port), timeout=5).close()
        except (OSError, http.client.HTTPException):
            continue
        taken = (time.monotonic() - started) * 1000
        best = taken if best is None else min(best, taken)
    return best


def provider_target(server_url, proxy_status):
    """(host, port) of the real provider behind an account's server URL."""
    parts = urllib.parse.urlsplit(server_url)
    if parts.hostname in LOCAL_HOSTS:
        upstreams = (proxy_status or {}).get("upstreams") or [""]
        name = str((proxy_status or {}).get("preferred") or upstreams[0]).split(" ")[0]
        if not name:
            return None
        parts = urllib.parse.urlsplit(f"//{name}")
    return parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


def provider_pings(accounts):
    """({account: ping}, {account: 'host:port'}). The host matters: m3u-failover can move an
    account to another mirror, and a ping only compares with pings of the same host."""
    pings, hosts = {}, {}
    for account in accounts:
        local = urllib.parse.urlsplit(account.server_url).hostname in LOCAL_HOSTS
        target = provider_target(
            account.server_url, read_proxy_status(account.server_url) if local else None,
        )
        pings[account.name] = connect_ms(*target) if target else None
        hosts[account.name] = f"{target[0]}:{target[1]}" if target else None
    return pings, hosts


def ask_vod_check(server_url, forget=False):
    """m3u-failover's answer to /__vod_check, or {} when it can't be asked."""
    url = f"{server_url.rstrip('/')}/__vod_check" + ("?forget=1" if forget else "")
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            return json.loads(response.read())
    except Exception:
        return {}


def refusal_pause(server_url):
    """m3u-failover's reason while it pauses an account over an HTTP 403, else ''. Real
    requests can trip it while /__vod_check does not report a refusal, and M3U Failover
    before 1.5.1 never counts a 403 there."""
    status = read_proxy_status(server_url) or {}
    reason = str(status.get("pause_reason") or "")
    return reason if status.get("paused_seconds") and "HTTP 403 from" in reason else ""


def drop_live(accounts):
    """Live connections through m3u-failover, closed after an exit change. They died with the
    old exit, and Dispatcharr would otherwise wait out its read timeout before reconnecting."""
    dropped = 0
    for url in {account.server_url.rstrip("/") for account in accounts}:
        if urllib.parse.urlsplit(url).hostname not in LOCAL_HOSTS:
            continue
        try:
            with urllib.request.urlopen(f"{url}/__drop_live", timeout=3) as response:
                dropped += int(json.loads(response.read()).get("dropped") or 0)
        except Exception as error:
            logger.warning("Gluetun AutoSwitch: could not drop live streams at %s: %s", url, error)
    return dropped


def close_streams(accounts):
    """Every stream through m3u-failover, closed while the old exit still works. A provider
    that never sees a connection end keeps counting it, and with one connection allowed it
    then refuses everything. An exit change cuts these streams either way."""
    closed = 0
    for url in {account.server_url.rstrip("/") for account in accounts}:
        if urllib.parse.urlsplit(url).hostname not in LOCAL_HOSTS:
            continue
        try:
            with urllib.request.urlopen(f"{url}/__before_move?hold={MOVE_HOLD_SECONDS}", timeout=2) as response:
                closed += int(json.loads(response.read()).get("dropped") or 0)
        except Exception as error:
            logger.warning("Gluetun AutoSwitch: could not close streams at %s: %s", url, error)
    return closed


def close_before_move(store):
    """Never stands in the way of the move itself."""
    try:
        keeps = getattr(store, "keeps", None)  # a move closes only its own tunnel's streams
        accounts = [a for a in load_accounts() if keeps is None or keeps(a.name)]
        # A 403 pause that began on the old exit says nothing about the next one.
        store.set_paused_before({
            a.server_url: refusal_pause(a.server_url) for a in accounts
            if urllib.parse.urlsplit(a.server_url).hostname in LOCAL_HOSTS
        })
        closed = close_streams(accounts)
    except Exception as error:
        logger.warning("Gluetun AutoSwitch: closing streams before the move failed: %s", error)
        return
    if closed:
        store.log("closed_streams", streams=closed)
        time.sleep(CLOSE_SETTLE_SECONDS)


def exit_suspects(readings, minimum):
    """Slow streams an exit could explain. Another stream of the same kind keeping up on the
    same tunnel means the exit is fine and that feed is the problem."""
    measured = [r for r in readings if r["speed"] is not None]
    healthy = {r["kind"] for r in measured if r["speed"] >= minimum}
    return [r for r in measured if r["speed"] < minimum and r["kind"] not in healthy]


def exit_wide_problems(result, accounts):
    """Speed test problems that blame the exit for these accounts' streams: download,
    upload or ping, or one of these providers' pings. Another provider's ping is not."""
    names = tuple(f"{name} ping " for name in accounts if name)
    return [
        problem for problem in (result.get("problems") or [])
        if str(problem).startswith(("download ", "upload ", "ping ") + names)
    ]


def local_stamp():
    try:
        from datetime import datetime
        from zoneinfo import ZoneInfo
        from core.models import CoreSettings
        now = datetime.now(ZoneInfo(CoreSettings.get_system_time_zone()))
    except Exception:
        now = None
    return (now.strftime("%b %-d, %-I:%M %p") if now else time.strftime("%b %-d, %-I:%M %p"))


def format_speed(result):
    def mbps(value):
        return "failed" if value is None else f"{value:.0f} Mbps"

    def ms(value):
        return "failed" if value is None else f"{value:.0f} ms"

    where = result.get("city") or "unknown exit"
    if result.get("ip"):
        where = f"{where} ({result['ip']})"
    lines = [
        f"{result['when']} - {where}",
        f"Download {mbps(result.get('download'))} - Upload {mbps(result.get('upload'))}"
        f" - Ping {ms(result.get('ping'))}",
    ]
    if result.get("providers"):
        lines.append("Providers: " + ", ".join(
            f"{name} {ms(value)}" for name, value in sorted(result["providers"].items())
        ))
    if result.get("streams"):
        lines.append(f"{result['streams']} stream(s) were playing, so speeds may read low.")
    if "problems" in result:
        problems = result["problems"]
        lines.append("Below minimum: " + "; ".join(problems) if problems else "Health: good")
    return "\n".join(lines)


def judge(result, settings, usual, usual_speed=None):
    """What in a speed test falls short. A failed measurement is no verdict, and a provider
    that can't be reached is its own problem: no exit fixes that."""
    problems = []
    for key, name, limit in (("download", "download", "min_download"), ("upload", "upload", "min_upload")):
        minimum, value = float(settings[limit]), result.get(key)
        if minimum > 0 and value is not None and value < minimum:
            problems.append(f"{name} {value:.0f} Mbps (minimum {minimum:.0f})")
    percent, download = float(settings["slow_percent"]), result.get("download")
    if percent > 0 and usual_speed and download is not None and not problems \
            and download < usual_speed * percent / 100:
        problems.append(f"download {download:.0f} Mbps (usually {usual_speed:.0f})")
    most, ping = float(settings["max_ping"]), result.get("ping")
    if most > 0 and ping is not None and ping > most:
        problems.append(f"ping {ping:.0f} ms (limit {most:.0f})")
    factor = float(settings["provider_ping_factor"])
    if factor > 0:
        for name, value in sorted((result.get("providers") or {}).items()):
            limit = usual.get(name, 0) * factor
            if value is not None and limit and value > limit:
                problems.append(f"{name} ping {value:.0f} ms (usually {usual[name]:.0f})")
    return problems


def usual_pings(entries, hosts=None):
    """Median provider ping over recent healthy tests, from journal entries oldest first.
    A test with problems is left out, so a bad exit can't raise its own limit. With hosts,
    only tests of each account's current host count. A rise seen from two different exits
    came from the provider, not the exit, so those readings become the new usual."""
    samples, streaks = {}, {}
    for entry in entries:
        if entry.get("event") != "speed_test":
            continue
        problems = entry.get("problems") or []
        for name, value in (entry.get("providers") or {}).items():
            if value is None:
                continue
            if hosts is not None and (entry.get("provider_hosts") or {}).get(name) != hosts.get(name):
                continue
            if any(str(problem).startswith(f"{name} ping ") for problem in problems):
                streak = streaks.setdefault(name, [])
                streak.append((entry.get("city"), value))
                if len({city for city, _ in streak}) >= 2:
                    samples[name] = [reading for _, reading in streak]
                continue
            streaks.pop(name, None)
            if not problems:
                samples.setdefault(name, []).append(value)
    usual = {}
    for name, values in samples.items():
        recent = sorted(values[-BASELINE_TESTS:])
        if len(recent) >= BASELINE_MINIMUM:
            usual[name] = recent[len(recent) // 2]
    return usual


def usual_download(entries):
    """Median download of recent tests with nobody watching, from journal entries oldest
    first. Failed tests count too, so the usual follows reality and can't freeze high."""
    values = [
        entry["download"] for entry in entries
        if entry.get("event") == "speed_test" and entry.get("download") is not None
        and not entry.get("streams")
    ]
    recent = sorted(values[-BASELINE_TESTS:])
    return recent[len(recent) // 2] if len(recent) >= BASELINE_MINIMUM else None


def run_speed_test(store, accounts, settings):
    info = exit_info()
    pings, hosts = provider_pings(accounts)
    result = {
        "when": local_stamp(),
        "city": info.get("city"),
        "ip": info.get("ip"),
        "ping": connect_ms(SPEED_HOST, 443, tries=5),
        "download": measure_download(),
        "upload": measure_upload(),
        "providers": pings,
        "provider_hosts": hosts,
        "streams": len(store.status().get("streams", [])),
    }
    entries = store.entries()
    result["usual_download"] = usual_download(entries)
    result["problems"] = judge(result, settings, usual_pings(entries, hosts), result["usual_download"])
    result["unclear"] = result["download"] is None or result["ping"] is None
    result["text"] = format_speed(result)
    store.set_speed({"at": time.time(), "text": result["text"], "result": result})
    store.log("speed_test", **{k: v for k, v in result.items() if k not in ("when", "text")})
    return result


def severe_download(result, settings):
    """A download so far under the usual, or under half the minimum, that one test is
    proof enough: waiting 5 minutes for a second one only keeps playback down."""
    download, usual = result.get("download"), result.get("usual_download")
    if download is None:
        return False
    minimum = float(settings["min_download"])
    return bool((usual and download < usual * SEVERE_SHARE) or (minimum > 0 and download < minimum / 2))


def exit_check_problem(download, settings, usual):
    """Why a new exit's quick download test fails, or ''. Only the download limits count:
    streams reconnecting at the same moment make ping and provider pings unreliable."""
    if download is None:
        return ""
    minimum = float(settings["min_download"])
    if minimum > 0 and download < minimum:
        return f"download {download:.0f} Mbps (minimum {minimum:.0f})"
    percent = float(settings["slow_percent"])
    if percent > 0 and usual and download < usual * percent / 100:
        return f"download {download:.0f} Mbps (usually {usual:.0f})"
    return ""


def publish_speed(text):
    """Show the result in the plugin form. update() skips the save hooks, and the row
    lock keeps a settings save from another worker from being lost."""
    from django.db import close_old_connections, transaction
    from apps.plugins.models import PluginConfig
    close_old_connections()
    try:
        with transaction.atomic():
            config = PluginConfig.objects.select_for_update().filter(key=PLUGIN_KEY).first()
            if config:
                settings = {**(config.settings or {}), SPEED_FIELD: text}
                PluginConfig.objects.filter(pk=config.pk).update(settings=settings)
    finally:
        close_old_connections()


def exit_info(timeout=10):
    """The exit as Mullvad sees it. The hostname is the server's name in Gluetun's list,
    while the address differs from the server addresses listed there."""
    try:
        with open_url(EXIT_CHECK_URL, timeout) as response:
            data = json.loads(response.read())
        return {
            "ip": data.get("ip"), "city": data.get("city"), "mullvad": data.get("mullvad_exit_ip"),
            "hostname": data.get("mullvad_exit_ip_hostname"),
        }
    except Exception as error:
        return {"error": type(error).__name__}


def read_server_rows(path=SERVERS_FILE):
    """[{hostname, city, country}] of the WireGuard servers in Gluetun's list, or []."""
    try:
        with open(path, encoding="utf-8") as handle:
            servers = json.load(handle)["servers"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    return [
        {"hostname": s["hostname"], "city": s["city"], "country": s["country"]}
        for s in servers
        if s.get("hostname") and s.get("city") and s.get("country")
        and s.get("vpn", "wireguard") == "wireguard"
    ]


def rotate(values, current):
    """The values after the current one first, the current one last."""
    values = list(values)
    if current in values:
        position = values.index(current)
        return values[position + 1:] + values[:position + 1]
    return values


def locate(hostname, servers):
    """The server row for a hostname, or {} when it isn't in Gluetun's list."""
    return next((s for s in servers if s["hostname"] == hostname), {}) if hostname else {}


def plan_server(servers, here, countries, cities, blocked_countries=(), blocked_cities=(),
                blocked_hosts=(), choose=None, scores=None, proven=()):
    """A server row to move to, or None when every allowed server is excluded.

    Gluetun can't exclude a server, so with blocked exits the plugin names one itself.
    Cities are tried in the order picked, starting after the current one; with countries
    only, the next country, then the current one. Any server but the current one will do,
    including another in the same city, because a provider refuses addresses, not places.
    """
    blocked_countries = {c.lower() for c in blocked_countries}
    blocked_cities = {c.lower() for c in blocked_cities}
    usable = [
        s for s in servers
        if s["country"].lower() not in blocked_countries and s["city"].lower() not in blocked_cities
        and s["hostname"] not in blocked_hosts and s["hostname"] != here.get("hostname")
    ]
    if cities:
        key, order = "city", rotate(cities, str(here.get("city") or "").lower())
    else:
        key, order = "country", rotate(countries, str(here.get("country") or "").lower())
    # An exit every provider passed beats an unknown one, within the places picked.
    usable = [s for s in usable if s["hostname"] in proven and s[key].lower() in order] or usable
    fallback = None
    for value in order:
        pool = sorted(s["hostname"] for s in usable if s[key].lower() == value)
        if not pool:
            continue
        if scores:
            best = max(scores.get(h, 0) for h in pool)
            pool = [h for h in pool if scores.get(h, 0) == best]
            if best < 0:
                fallback = fallback or pool  # every server here failed lately: try other places first
                continue
        return locate((choose or random.choice)(pool), usable)
    if fallback:
        return locate((choose or random.choice)(fallback), usable)
    return None


def exit_rules(settings, rows):
    """(countries, cities, blocked countries, blocked cities) in force. A city only counts
    while its country is allowed, so with no country no city is read, and with nowhere
    allowed the exit stays where it is rather than risking the tunnel."""
    countries, cities = parse_exits(settings["exit_countries"]), parse_exits(settings["exits"])
    places = {}
    for row in rows:
        places.setdefault(row["city"].lower(), set()).add(row["country"].lower())
    cities = [
        city for city in cities if countries and (city not in places or places[city] & set(countries))
    ]
    return countries, cities, parse_exits(settings["blocked_countries"]), parse_exits(settings["blocked_cities"])


def rule_problem(row, countries, cities, blocked_countries, blocked_cities):
    """Why a server breaks the rules, or '' when it is fine."""
    country, city = row["country"].lower(), row["city"].lower()
    if country in blocked_countries:
        return f"{row['country']} is blocked"
    if city in blocked_cities:
        return f"{row['city']} is blocked"
    if cities:
        return "" if city in cities else f"{row['city']} is not in Allowed cities"
    if countries and country not in countries:
        return f"{row['country']} is not in Allowed countries"
    return ""


def active_blocks(entries, now):
    """Blocked exits that have not expired yet, keyed by server name."""
    return {host: entry for host, entry in (entries or {}).items() if float(entry.get("expires") or 0) > now}


def add_block(entries, here, account, now, days=BLOCK_DAYS):
    """The entries with this exit blocked by the account. A repeat adds the account and
    starts the days again, but never shortens a longer block already there."""
    key = here.get("hostname") or here.get("ip")
    entries = {host: dict(entry) for host, entry in (entries or {}).items()}
    entry = entries.get(key, {})
    accounts = list(dict.fromkeys([*(entry.get("accounts") or []), account]))
    entries[key] = {
        "hostname": here.get("hostname") or entry.get("hostname"),
        "ip": here.get("ip") or entry.get("ip"),
        "city": here.get("city") or entry.get("city"),
        "accounts": accounts,
        "at": now,
        "expires": max(float(entry.get("expires") or 0), now + days * 86400),
    }
    return entries


def day_stamp(moment):
    return time.strftime("%b %-d", time.localtime(moment))


def render_blocks(entries, version):
    """The details box: one line per blocked exit, then the list version that tells a Save
    from an up-to-date page apart from one opened before the list last changed."""
    lines = []
    for host, entry in sorted(entries.items(), key=lambda item: item[1].get("at") or 0):
        place = ", ".join(str(part) for part in (entry.get("hostname") or host, entry.get("city")) if part)
        lines.append(
            f"{entry.get('ip') or 'address unknown'} - {place} - blocked by "
            f"{', '.join(entry.get('accounts') or ['?'])} on {day_stamp(entry.get('at') or 0)}"
            f" - expires {day_stamp(entry.get('expires') or 0)}"
        )
    lines.append(f"List version {version}." + (" No exit is blocked." if not entries else ""))
    return "\n".join(lines)


def reconcile(entries, version, selected, posted, servers, now, days=BLOCK_DAYS):
    """(entries, version) after the user's last Save. Only a Save from a page showing the
    current list version counts: an older page never showed the newest entries, so their
    absence there is no request to unblock them. A server picked by hand is blocked as 'you'."""
    found = LIST_VERSION.search(str(posted or ""))
    if not found or int(found[1]) != version:
        return entries, version
    selected = [str(host) for host in selected or []]
    kept = {host: entry for host, entry in entries.items() if host in selected}
    for host in selected:
        if host not in kept:
            row = locate(host, servers)
            kept[host] = {
                "hostname": host, "ip": None, "city": row.get("city"), "accounts": ["you"],
                "at": now, "expires": now + days * 86400,
            }
    if kept.keys() == entries.keys():
        return entries, version
    return kept, version + 1


def publish_blocked(hosts, text):
    """The blocked list into the form, like publish_speed: no save hooks, row locked."""
    from django.db import close_old_connections, transaction
    from apps.plugins.models import PluginConfig
    close_old_connections()
    try:
        with transaction.atomic():
            config = PluginConfig.objects.select_for_update().filter(key=PLUGIN_KEY).first()
            if config:
                settings = {**(config.settings or {}), BLOCKED_FIELD: list(hosts), BLOCKED_INFO_FIELD: text}
                PluginConfig.objects.filter(pk=config.pk).update(settings=settings)
    finally:
        close_old_connections()


def generic_cause(cause):
    """A short, plain reason for a toast: no addresses, accounts or provider names."""
    text = " ".join(cause) if isinstance(cause, (list, tuple)) else str(cause or "")
    low = text.lower()
    if "manual" in low:
        return "manual"
    if "vod" in low and "slow" not in low:
        return "VOD refused"
    if "slow" in low or "speed" in low or "0.6x" in low:
        return "slow"
    if "tunnel" in low:
        return "tunnel down"
    if "same address" in low:
        return "same address"
    if "login" in low or "rejected" in low or "refused" in low:
        return "provider refused"
    if "block" in low or "rule" in low or "allowed" in low:
        return "exit rules"
    return "playback failing"


def exit_toast(event, details):
    """(title, message) for the web UI, or None when the event has no toast."""
    if event == "switched":
        left = details.get("left") or {}
        before = details.get("before") or {}
        old = left.get("city") or next(iter(before.get("cities") or []), None) or "previous exit"
        new = str(details.get("after") or "new exit").split(" (")[0]
        return "VPN exit changed", f"VPN exit changed: {old} -> {new} ({generic_cause(details.get('cause'))})"
    if event == "vod_gave_up":
        return "VOD still failing", "VOD still failing after one VPN exit change: no more changes this hour"
    if event == "slow_live":
        return "Provider slow", f"{details.get('account') or 'A provider'} live streams slow on {details.get('city') or 'this exit'}"
    if event == "blocked_exit":
        accounts = details.get("accounts") or []
        if SLOW_BLOCK_ACCOUNT in accounts:
            why = "slow"
        elif accounts == ["you"]:
            why = "blocked by you"
        else:
            why = "VOD refused"
        return "VPN exit blocked", f"VPN exit blocked: {details.get('city') or 'an exit'} ({why})"
    return None


def send_exit_toast(title, message):
    """A Dispatcharr system_notification over the websocket: shows a toast for admins."""
    from core.utils import send_websocket_update
    now = time.time()
    send_websocket_update("updates", "update", {
        "type": "system_notification",
        "notification": {
            "id": -int(now * 1000) % 2000000000 - 1,
            "notification_key": f"gluetun_autoswitch_{int(now * 1000)}",
            "notification_type": "info",
            "priority": "high",
            "title": title,
            "message": message,
            "action_data": None,
            "is_active": True,
            "admin_only": True,
            "source": PLUGIN_KEY,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now)),
        },
    })


class Store:
    """The journal and switch times, shared by the service and the action buttons."""

    notify = True
    label = ""  # set for the extra tunnel; shown in its toasts
    keeps = None  # account name -> is it this tunnel's; None means every account

    def __init__(self, data_dir):
        self.journal_path = os.path.join(data_dir, "journal.jsonl")
        self.state_path = os.path.join(data_dir, "state.json")
        self.status_path = os.path.join(data_dir, "status.json")
        self.relays_path = os.path.join(data_dir, "relays.json")
        self.speed_path = os.path.join(data_dir, "speedtest.json")
        self.blocked_path = os.path.join(data_dir, "blocked.json")
        self.blocked_lock = threading.Lock()
        self.health_path = os.path.join(data_dir, "health.json")
        self.paused_path = os.path.join(data_dir, "paused.json")
        self.vod_move_path = os.path.join(data_dir, "vod_move.json")
        self.hunt_path = os.path.join(data_dir, "hunt.json")
        self.health_lock = threading.Lock()

    def health(self):
        return dict(self._read_json(self.health_path).get("entries") or {})

    def note_health(self, account, host, ok, now, city=None):
        with self.health_lock:
            self._write_json(self.health_path, {"entries": record_health(self.health(), account, host, ok, now, city)})

    def vod_move(self):
        """The last VOD-driven move: {"at", "told"}, or {}."""
        return self._read_json(self.vod_move_path)

    def set_vod_move(self, value):
        self._write_json(self.vod_move_path, value)

    def hunt(self):
        """The search for an unblocked exit: {"accounts", "moves", "next_at", "waiting"}, or {}."""
        return self._read_json(self.hunt_path)

    def set_hunt(self, value):
        self._write_json(self.hunt_path, value)

    def paused_before(self):
        return dict(self._read_json(self.paused_path).get("entries") or {})

    def set_paused_before(self, entries):
        self._write_json(self.paused_path, {"entries": entries})

    def blocked(self):
        """(entries, version) of the blocked exits, expired ones included."""
        data = self._read_json(self.blocked_path)
        return dict(data.get("entries") or {}), int(data.get("version") or 0)

    def set_blocked(self, entries, version):
        self._write_json(self.blocked_path, {"version": version, "entries": entries})

    def _read_json(self, path):
        try:
            with open(path, encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return {}

    def _write_json(self, path, value):
        temporary = f"{path}.tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(value, handle)
        os.replace(temporary, path)

    def switches(self):
        return [float(moment) for moment in self._read_json(self.state_path).get("switches", [])]

    def add_switch(self, moment):
        recent = [value for value in self.switches() if moment - value < HOUR] + [moment]
        self._write_json(self.state_path, {"switches": recent})

    def speed_text(self):
        return self._read_json(self.speed_path).get("text", "")

    def speed_at(self):
        return float(self._read_json(self.speed_path).get("at") or 0)

    def entries(self):
        found = []
        for line in self.recent(JOURNAL_LINES):
            try:
                found.append(json.loads(line))
            except ValueError:
                continue
        return found

    def speed_result(self):
        """(when, result) of the last speed test."""
        data = self._read_json(self.speed_path)
        return float(data.get("at") or 0), data.get("result") or {}

    def set_speed(self, value):
        self._write_json(self.speed_path, value)

    def relays(self):
        return self._read_json(self.relays_path)

    def set_relays(self, value):
        self._write_json(self.relays_path, value)

    def status(self):
        return self._read_json(self.status_path)

    def set_status(self, value):
        self._write_json(self.status_path, value)

    def log(self, event, **details):
        entry = {"at": time.strftime("%Y-%m-%d %H:%M:%S"), "event": event, **details}
        logger.warning("Gluetun AutoSwitch: %s", entry)
        try:
            with open(self.journal_path, encoding="utf-8") as handle:
                lines = handle.readlines()[-(JOURNAL_LINES - 1):]
        except OSError:
            lines = []
        lines.append(json.dumps(entry) + "\n")
        temporary = f"{self.journal_path}.tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            handle.writelines(lines)
        os.replace(temporary, self.journal_path)
        if self.notify:
            try:
                toast = exit_toast(event, details)
                if toast:
                    title = f"{toast[0]} ({self.label})" if self.label else toast[0]
                    send_exit_toast(title, toast[1])
            except Exception as error:  # a toast must never break switching
                logger.warning("Gluetun AutoSwitch: toast failed: %s", error)

    def recent(self, count=10):
        try:
            with open(self.journal_path, encoding="utf-8") as handle:
                return [line.strip() for line in handle.readlines()[-count:]]
        except OSError:
            return []


def switch_exit(settings, store, cause, left=None, account=None):
    """Move to the next allowed exit, preferring one proven for account. Returns the city,
    or None if nothing moved."""
    gluetun = Gluetun(settings["gluetun_url"], settings.get("gluetun_api_key"))
    try:
        store.notify = bool(settings.get("notify_exit_events", True))
    except Exception:
        pass
    countries, cities, hostnames = gluetun.selection()
    servers = read_server_rows()
    allowed_countries, allowed_cities, blocked_countries, blocked_cities = exit_rules(settings, servers)
    blocked_hosts = set(active_blocks(store.blocked()[0], time.time()))
    scores, proven = {}, set()
    if settings.get("exit_health", True):
        try:
            health = store.health()
            scores, proven = exit_scores(health, time.time()), proven_exits(health, time.time())
            if account:
                proven = proven_exits(health, time.time(), account=account) or proven
        except Exception:
            scores, proven = {}, set()
    if blocked_hosts or hostnames or (scores and servers):
        # Only a named server can avoid a blocked one. Once Gluetun holds a name, later
        # moves name one too, so the old name can't linger beside a city or country.
        if not servers:
            store.log("no_exit", detail="could not read Gluetun's server list to avoid blocked exits")
            return None
        here = locate((left or {}).get("hostname"), servers) or locate(
            hostnames[0] if len(hostnames) == 1 else None, servers,
        )
        server = plan_server(
            servers, here, allowed_countries, allowed_cities,
            blocked_countries, blocked_cities, blocked_hosts, scores=scores, proven=proven,
        )
        if server is None:
            store.log("no_exit", detail="every allowed server is blocked or excluded",
                      blocked=len(blocked_hosts))
            return None
        label = f"{server['city']} ({server['hostname']})"
        store.add_switch(time.time())
        close_before_move(store)
        try:
            gluetun.move_to([], [], [server["hostname"]])
        except Exception as error:
            store.log("failed", target=label, detail=str(error)[:300])
            return None
        store.log(
            "switched", cause=cause,
            before={"countries": countries, "cities": cities, "hostnames": hostnames},
            after=label, left=left,
        )
        return label
    relays = None
    if needs_relays(allowed_countries, allowed_cities, blocked_countries, blocked_cities):
        relays = load_relays(store)
        if not relays:
            # Moving blind could land on an exit the user blocked.
            store.log("no_exit", detail="could not read Mullvad's city list to honour the blocks")
            return None
    plan = plan_move(
        countries, cities, allowed_countries, allowed_cities,
        blocked_countries, blocked_cities, relays,
    )
    if plan is None:
        store.log("no_exit", detail="no other allowed exit", countries=countries, cities=cities)
        return None
    new_countries, new_cities, label = plan
    store.add_switch(time.time())  # a failed attempt still counts towards the limits
    close_before_move(store)
    try:
        gluetun.move_to(new_countries, new_cities)
    except Exception as error:
        store.log("failed", target=label, detail=str(error)[:300])
        return None
    store.log(
        "switched", cause=cause, before={"countries": countries, "cities": cities},
        after=label, left=left,
    )
    return label


class Service:
    """The monitor of one tunnel. On its own it is the main tunnel and every account; see
    TunnelService for the extra one."""

    proxy = ""  # this tunnel's HTTP proxy; the main tunnel needs none
    parent = None

    def __init__(self, context):
        self.context = context
        self.store = Store(context["data_dir"])
        self.live = {}
        self.vod = {}
        self.required = {}
        self.length_source = {}
        self.rejections = RejectionTracker()
        self.log_tail = LogTail(LOG_PATH)
        self.announced = ""
        self.accounts = []
        self.accounts_at = 0.0
        self.probe_at = 0.0
        self.login_strikes = {}  # account name: login checks in a row that answered 52x
        self.only_52x = set()  # accounts whose last hunt verdict was a 52x login and nothing worse
        self.refused_streak = 0
        self.blocked = {}
        self.block_check_at = 0.0
        self.block_seen = {}
        self.repairs = None
        self.repair_at = 0.0
        self.speed_due = None
        self.speed_streak = 0
        self.speed_cause = []
        self.slow_now = []
        self.worse_now = []
        self.slow_live_since, self.slow_live_noted = {}, set()  # account -> first slow time; accounts logged this streak
        self.slow_since = {}  # stream name -> when it first read below the minimum
        self.moved_for = {}  # stream name -> (moved at, its speed before the move)
        self.move_seen = max(self.store.switches(), default=0.0)
        self.check_at = None
        self.feeds_noted = set()
        self.vod_ignored = set()
        self.vod_accounts = {}  # m3u profile id -> account name
        self.vod_pings = {}  # account name -> (when, ping trouble or "")
        self.vod_slow_seen = {}  # exit ip -> {account name: last seen slow}
        self.switch_lock = threading.Lock()  # the monitor and m3u-failover's requests take turns
        self.exit_seen, self.exit_seen_at = {}, 0.0
        self.moved_at = 0.0
        self.vod_seen_at = 0.0
        self.listener = None
        self.stop_event = None
        self.vod_check_at = time.time() + VOD_CHECK_FIRST_SECONDS
        self.vod_check_last = {}
        self.canary_at = None
        self.canary_pending = None  # None: first look; a set: the second, with accounts still unjudged
        self.check_retried = False
        self.canary_chain, self.canary_chain_at = 0, 0.0
        self.canary_failed = set()  # accounts whose VOD canary or refusal failed on this exit
        self.refused_names, self.probed = [], 0
        self.refused_at = {}  # account -> last time it answered a VOD with a refusal; kept over moves
        self.busy = False  # playback that works is open: a hunt waits
        self.dead_strikes, self.watchdog_at, self.quiet_until = 0, 0.0, 0.0
        self.tunnels = {}  # name -> TunnelService; only the main one has any
        self.tunnel_cfg = None
        self.store.keeps = self.mine

    # ---- which accounts are this tunnel's

    def mine(self, name):
        name = str(name or "").strip().lower()
        return not any(name in tunnel.names for tunnel in self.tunnels.values())

    def partitioned(self):
        return bool(self.tunnels or self.parent)

    def mine_profile(self, profile):
        """A playing stream counts for the tunnel its account uses; unknown ones for the main."""
        if not self.partitioned():
            return True
        name = self.vod_account(profile)
        return self.parent is None if name is None else self.mine(name)

    def mine_url(self, url):
        if not self.partitioned():
            return True
        return any(url.startswith(a.server_url.rstrip("/") + "/") for a in self.current_accounts(time.time()))

    def tunnel_for(self, name):
        """The Service of the tunnel that account name uses."""
        root = self.parent or self
        return next((t for t in root.tunnels.values() if t.mine(name)), root)

    def owner_of(self, request):
        """Which tunnel a request on the listener is about: by m3u-failover port, else by name."""
        if not self.tunnels:
            return self
        port = str(request.get("port") or "")
        name = str(request.get("account") or "")
        self.current_accounts(time.time())
        for account in self.accounts:
            parts = urllib.parse.urlsplit(account.server_url)
            if parts.hostname in LOCAL_HOSTS and port and str(parts.port or "") == port:
                return self.tunnel_for(account.name)
        return next((t for t in self.tunnels.values() if t.mine(name) or
                     any(n[:80] == name for n in t.names)), self)

    def sync_tunnels(self, settings):
        """Starts, replaces or stops the extra tunnel's monitor to match the settings."""
        config = tunnel_config(settings)
        if config == self.tunnel_cfg:
            return
        self.stop_tunnels()
        self.tunnel_cfg = config
        if not config:
            return
        tunnel = TunnelService(self, TUNNEL_NAME, config)
        self.tunnels = {TUNNEL_NAME: tunnel}
        tunnel.thread = threading.Thread(target=tunnel.run, args=(tunnel.stop_event,),
                                         name=f"gluetun_autoswitch_{TUNNEL_NAME}", daemon=True)
        tunnel.thread.start()
        self.store.log("tunnel_on", tunnel=TUNNEL_NAME, accounts=sorted(config["accounts"]))

    def stop_tunnels(self):
        for tunnel in self.tunnels.values():
            tunnel.stop_event.set()
        self.tunnels, self.tunnel_cfg = {}, None

    def note_health(self, settings, account, here, ok, now):
        """One result for this account on this exit, kept HEALTH_DAYS to rank later picks."""
        if not settings.get("exit_health", True):
            return
        host = here.get("hostname") or here.get("ip")
        try:
            self.store.note_health(account, host, ok, now, here.get("city"))
        except Exception:
            logger.exception("Gluetun AutoSwitch: saving exit health failed")

    def settings(self):
        getter = self.context.get("get_settings")
        stored = getter() if callable(getter) else self.context.get("settings")
        merged = {**DEFAULTS, **(stored or {})}
        self.store.notify = bool(merged.get("notify_exit_events", True))
        return merged

    def run(self, stop_event):
        self.stop_event = stop_event
        self.store.log("started")
        while not stop_event.is_set():
            try:
                # Before listening: a request must never reach the wrong tunnel.
                self.sync_tunnels(self.settings())
                self.listen()
                self.tick(stop_event)
            except Exception:
                logger.exception("Gluetun AutoSwitch tick failed")
            stop_event.wait(TICK_SECONDS)
        self.stop_tunnels()
        if self.listener:
            self.listener.shutdown()
            self.listener.server_close()
            OPEN_LISTENERS.remove(self.listener)
            self.listener = None
        self.store.log("stopped")

    def listen(self):
        """Opens the port m3u-failover asks on. During a reload the old service may hold it
        for a moment, so a failed bind is simply tried again on the next tick."""
        if self.listener:
            return
        try:
            server = http.server.ThreadingHTTPServer((BLOCK_HOST, BLOCK_PORT), block_handler(self))
        except OSError as error:
            logger.warning("Gluetun AutoSwitch: port %s not available yet: %s", BLOCK_PORT, error)
            return
        OPEN_LISTENERS.append(server)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, name="gluetun_autoswitch_listener", daemon=True).start()
        self.listener = server

    def current_exit(self, now, max_age=EXIT_CACHE_SECONDS):
        """The exit as last read, asking Mullvad again when the reading is older than max_age."""
        if not self.exit_seen.get("ip") or now - self.exit_seen_at >= max_age:
            info = exit_info(timeout=3)
            if info.get("ip"):
                self.exit_seen, self.exit_seen_at = info, now
            return info
        return self.exit_seen

    def sync_blocked(self, settings, now):
        """Drops expired entries, applies the user's last Save, and shows the result."""
        with self.store.blocked_lock:
            entries, stored = self.store.blocked()
            active, version = active_blocks(entries, now), stored
            if active.keys() != entries.keys():
                self.store.log("unblocked", exits=sorted(set(entries) - set(active)), detail="30 days passed")
                version += 1
            selected = settings.get(BLOCKED_FIELD) or []
            kept, version = reconcile(
                active, version, selected, settings.get(BLOCKED_INFO_FIELD),
                read_server_rows() if set(selected) - set(active) else [], now,
            )
            removed, added = sorted(set(active) - set(kept)), sorted(set(kept) - set(active))
            if removed:
                self.store.log("unblocked", exits=removed, detail="removed by the user")
            if added:
                self.store.log("blocked_exit", exits=added, accounts=["you"],
                               city=(kept.get(added[0]) or {}).get("city"))
            if version != stored:
                self.store.set_blocked(kept, version)
        hosts, text = sorted(kept), render_blocks(kept, version)
        if sorted(settings.get(BLOCKED_FIELD) or []) != hosts or settings.get(BLOCKED_INFO_FIELD) != text:
            publish_blocked(hosts, text)
        return kept

    def watch_exit(self, blocked, now, settings=None):
        """Urgent causes when the exit is on the blocked list or breaks the allowed and
        blocked places, as after Gluetun restarts and picks from its own compose setting."""
        if now - self.exit_seen_at < EXIT_WATCH_SECONDS:
            return []
        rows = read_server_rows() if settings else []
        rules = exit_rules(settings, rows) if rows else None
        if not blocked and not (rules and any(rules)):
            return []
        here = self.current_exit(now, max_age=0)
        entry = blocked.get(here.get("hostname")) or next(
            (e for e in blocked.values() if here.get("ip") and e.get("ip") == here.get("ip")), None,
        )
        if entry:
            return [f"exit {here.get('ip')} ({here.get('hostname')}) is blocked by {', '.join(entry.get('accounts') or [])}"]
        row = locate(here.get("hostname"), rows)
        problem = rule_problem(row, *rules) if row and rules else ""
        return [f"exit {here.get('hostname')}: {problem}"] if problem else []

    def vod_blocked(self, request):
        """m3u-failover found an account refusing VOD on this exit. Blocks the exit and moves,
        waiting for the new tunnel within the time m3u-failover can hold the player."""
        started = time.monotonic()
        budget = min(max(float(request.get("budget") or 0), 0.5), 20)
        account = self.account_name(request) or "unknown account"
        title = str(request.get("title") or "")[:80]
        settings = self.settings()
        self.refused_at[account] = time.time()  # known refusing, whether or not anything moves
        if request.get("kind") == "http52x":
            return self.http52x_notice(account, settings)
        if not settings["vod_block_switch"] and not request.get("background"):
            return {"moved": False, "detail": "Switch at the first blocked VOD is off"}
        found = self.local_account(account)
        # Background and canary findings never move from here: the hunt confirms them and moves
        # once nothing that works would be cut. So does anything during a hunt that would cut it.
        quiet = bool(request.get("background") or request.get("canary"))
        if found and settings["auto_switch"]:
            hunt = self.store.hunt()
            active = bool(hunt.get("accounts"))
            waiting = float(hunt.get("next_at") or 0) - time.time()
            self.hunt_add(account)
            if quiet:
                return {"moved": False, "detail": "hunting for an exit that is not blocked"}
            if active and (self.busy or waiting > HUNT_SPACING_SECONDS
                           or len(self.hunt_moves(time.time())) >= HUNT_MAX_MOVES):
                return {"moved": False, "detail": "the hunt for an unblocked exit is waiting"}
        elif request.get("background") and settings["playback_only"]:
            self.store.log("would_switch", causes=[f"{account} refused VOD in the background check"],
                           detail="playback is not failing: Only switch when playback fails is on")
            return {"moved": False, "detail": "Only switch when playback fails is on"}
        else:
            active = False
        if not self.switch_lock.acquire(timeout=budget):
            return {"moved": False, "detail": "another switch is still running"}
        try:
            now = time.time()
            # The canary judges the exit just moved to, so a recent move is no answer for it.
            if now - self.moved_at < RECENT_MOVE_SECONDS and not request.get("canary"):
                return {"moved": True, "ready": True, "detail": "the exit moved moments ago"}
            here = self.current_exit(now)
            if not here.get("ip"):
                return {"moved": False, "detail": "the current exit could not be read"}
            cause = f"{account} refused VOD on {here['ip']} ({title})"
            if not settings["auto_switch"]:
                self.store.log("would_switch", causes=[cause], exit=here)
                return {"moved": False, "detail": "Auto switch is off"}
            if not request.get("background"):
                self.note_health(settings, account, here, False, now)
            self.canary_failed.add(account)
            # A hunt already running has its own bound.
            reason = "" if active else held_back(
                self.store.switches(), now, 0, int(settings["max_switches_per_hour"]),
                proven=bool(request.get("canary")))
            if reason:
                self.store.log("held_back", reason=reason, causes=[cause])
                return {"moved": False, "detail": reason}
            with self.store.blocked_lock:
                entries, version = self.store.blocked()
                self.store.set_blocked(add_block(active_blocks(entries, now), here, account, now), version + 1)
            self.store.log("blocked_exit", exits=[here.get("hostname") or here["ip"]], ip=here["ip"],
                           accounts=[account], title=title, city=here.get("city"))
            if not switch_exit(settings, self.store, cause=[cause], left=here):
                return {"moved": False, "detail": "no other exit to move to"}
            self.store.set_vod_move({"at": time.time()})
            self.after_move(now)
            if found:
                self.hunt_moved(time.time())
            arrived = {}
            while time.monotonic() - started < budget:
                arrived = exit_info(timeout=1.5)
                if arrived.get("ip") and arrived["ip"] != here["ip"]:
                    self.exit_seen, self.exit_seen_at = arrived, time.time()
                    self.store.log("exit", **arrived)
                    return {"moved": True, "ready": True, "exit": arrived.get("city")}
                time.sleep(0.3)
            return {"moved": True, "ready": False, "detail": "the tunnel was not back in time"}
        finally:
            self.switch_lock.release()

    def http52x_notice(self, account, settings):
        """m3u-failover confirmed every server of the account answering 52x. Queue a hunt:
        it checks the login itself and never cuts working playback."""
        if not settings["auto_switch"]:
            self.store.log("would_switch", causes=[f"{account}: HTTP 52x on every server"])
            return {"moved": False, "detail": "Auto switch is off"}
        if not self.local_account(account):
            return {"moved": False, "detail": "unknown account"}
        if len(self.http52x_moves(account, time.time())) >= HTTP52_MAX_MOVES:
            return {"moved": False, "detail": "still 52x after several exits: likely a provider outage"}
        self.hunt_add(account)
        return {"moved": False, "detail": "hunting for an exit that is not blocked"}

    def http52x_moves(self, name, now):
        """When this account's 52x answers last moved the exit, inside the window."""
        moves = (self.store.hunt().get("moves_52x") or {}).get(name) or []
        return [t for t in moves if now - t < HTTP52_WINDOW_SECONDS]

    def local_account(self, name):
        """The account of that name when it goes through m3u-failover, so it can be checked."""
        return next((a for a in self.current_accounts(time.time())
                     if a.name == name and urllib.parse.urlsplit(a.server_url).hostname in LOCAL_HOSTS), None)

    def hunt_add(self, name):
        hunt = self.store.hunt()
        accounts = list(hunt.get("accounts") or [])
        if name in accounts:
            return
        if not accounts:
            self.store.log("hunt_started", account=name,
                           detail="moving until this account is no longer refused")
            hunt["next_at"] = max(float(hunt.get("next_at") or 0), 0)
        self.store.set_hunt({**hunt, "accounts": accounts + [name]})

    def hunt_moves(self, now):
        return [t for t in self.store.hunt().get("moves") or [] if now - t < HUNT_BACKOFF_SECONDS]

    def hunt_moved(self, now):
        self.store.set_hunt({**self.store.hunt(), "moves": self.hunt_moves(now) + [now],
                             "next_at": now + HUNT_SPACING_SECONDS, "waiting": ""})

    def hunt_wait(self, now, why, seconds=HUNT_SPACING_SECONDS, event="hunt_waiting"):
        hunt = self.store.hunt()
        if hunt.get("waiting") != why:
            self.store.log(event, accounts=hunt.get("accounts"), reason=why)
        self.store.set_hunt({**hunt, "next_at": now + seconds, "waiting": why})

    def verdict(self, account):
        """True when the account passes on this exit, False when refused, None when unknown."""
        self.only_52x.discard(account.name)
        answer = ask_vod_check(account.server_url)
        pause = refusal_pause(account.server_url)
        if answer.get("refused") or (pause and pause != self.store.paused_before().get(account.server_url)):
            return False
        if not answer or answer.get("detail") == "streaming now":
            if not answer.get("checked"):
                return None
        status = fetch_status(probe_url(account), account.user_agent)[0]
        if status in REFUSED_STATUSES:  # titles can "pass" on 52x, so the login decides
            if time.time() - self.moved_at < SLOT_HOLD_SECONDS:
                return None
            self.only_52x.add(account.name)
            return False
        if answer.get("checked"):
            return None if status in (None, 503) else True
        if status == 403:  # no title to ask: the login is all there is
            return False
        return True if status == 200 else None

    def working_playback(self, readings, watching):
        """Playback an exit change would cut while it works, here or through m3u-failover."""
        if watching and (not readings or any(r["speed"] is None or r["speed"] >= FAIL_SPEED for r in readings)):
            return True
        for account in self.current_accounts(time.time()):
            if urllib.parse.urlsplit(account.server_url).hostname in LOCAL_HOSTS:
                if (read_proxy_status(account.server_url) or {}).get("active_streams"):
                    return True
        return False

    def hunt_step(self, settings, now):
        """A refused account: check it on this exit, and move (blocking the exit) until it passes."""
        hunt = self.store.hunt()
        if not hunt.get("accounts") or now < float(hunt.get("next_at") or 0):
            return
        if not settings["auto_switch"] or now - self.moved_at < HUNT_SPACING_SECONDS:
            return
        if not self.switch_lock.acquire(blocking=False):
            return
        try:
            here = self.current_exit(now, max_age=0)
            if not here.get("ip"):
                return self.hunt_wait(now, "the tunnel is down")
            refused, unknown, left = [], [], []
            for name in hunt["accounts"]:
                account = self.local_account(name)
                if account is None:
                    continue
                result = self.verdict(account)
                if result is True:
                    self.note_health(settings, name, here, True, now)
                    self.refused_at.pop(name, None)
                    self.store.log("hunt_passed", account=name, exit=here.get("hostname"), city=here.get("city"))
                    continue
                left.append(name)
                (refused if result is False else unknown).append(name)
            for name in [n for n in refused if n in self.only_52x
                         and len(self.http52x_moves(n, now)) >= HTTP52_MAX_MOVES]:
                refused.remove(name)
                left.remove(name)
                self.store.log("hunt_gave_up", account=name,
                               reason="still 52x after several exits: likely a provider outage")
            hunt = {**self.store.hunt(), "accounts": left}
            self.store.set_hunt(hunt)
            if not refused:
                if unknown:
                    self.hunt_wait(now, "no verdict yet")
                return
            for name in refused:
                self.note_health(settings, name, here, False, now)
                self.refused_at[name] = now
                self.canary_failed.add(name)
            if self.busy:
                return self.hunt_wait(now, "something is playing")
            if len(self.hunt_moves(now)) >= HUNT_MAX_MOVES:
                return self.hunt_wait(now, f"{HUNT_MAX_MOVES} exits tried", HUNT_BACKOFF_SECONDS, "hunt_backoff")
            with self.store.blocked_lock:
                entries, version = self.store.blocked()
                entries = active_blocks(entries, now)
                for name in refused:
                    days = HTTP52_BLOCK_HOURS / 24 if name in self.only_52x else BLOCK_DAYS
                    entries = add_block(entries, here, name, now, days=days)
                self.store.set_blocked(entries, version + 1)
            self.store.log("blocked_exit", exits=[here.get("hostname") or here["ip"]], ip=here["ip"],
                           accounts=refused, city=here.get("city"))
            cause = [f"{name} refused on {here['ip']}" for name in refused]
            if not switch_exit(settings, self.store, cause=cause, left=here, account=refused[0]):
                return self.hunt_wait(now, "no other exit to move to", HUNT_BACKOFF_SECONDS, "hunt_backoff")
            self.after_move(now)
            self.hunt_moved(now)
            counted = dict(self.store.hunt().get("moves_52x") or {})
            for name in refused:
                if name in self.only_52x:
                    counted[name] = self.http52x_moves(name, now) + [now]
            self.store.set_hunt({**self.store.hunt(), "moves_52x": counted})
            self.stop_event and self.stop_event.wait(DROP_AFTER_SECONDS)
            self.drop_streams(time.time())
            self.sync_blocked(settings, time.time())
        finally:
            self.switch_lock.release()

    def watch_tunnel(self, settings, now):
        """Any dead tunnel, whatever moved it (or nothing did), starts the repair moves."""
        if self.repairs is not None or now < self.watchdog_at or now < self.quiet_until:
            return
        self.watchdog_at = now + REPAIR_SECONDS
        if not settings["auto_switch"] or exit_info().get("ip") or connect_ms(*TUNNEL_PROBE) is not None:
            self.dead_strikes = 0
            return
        self.dead_strikes += 1
        if self.dead_strikes >= DEAD_STRIKES:
            self.dead_strikes = 0
            self.store.log("tunnel_dead", detail="no connection through the exit")
            self.repairs, self.repair_at = 0, now

    def dead_exit(self, settings):
        """The server Gluetun is stuck on, as `left` for switch_exit."""
        try:
            hosts = Gluetun(settings["gluetun_url"], settings.get("gluetun_api_key")).selection()[2]
        except Exception:
            return None
        return {"hostname": hosts[0]} if len(hosts) == 1 else None

    def vod_give_up(self, account, title, why):
        """The one VOD move of this hour was used and the VOD still fails: say so once."""
        last = self.store.vod_move()
        if not last.get("told"):
            self.store.set_vod_move({**last, "told": True})
            self.store.log("vod_gave_up", account=account, title=title,
                           detail=f"still {why} after one exit change; no more this hour")
        return {"moved": False, "detail": "one VOD exit change per hour"}

    def refusing(self, account, now):
        """This account refused (403, 458, 520) lately, or M3U Failover holds it for that."""
        if now - self.refused_at.get(account.name, 0) < REFUSED_MEMORY_SECONDS:
            return True
        local = urllib.parse.urlsplit(account.server_url).hostname in LOCAL_HOSTS
        return bool(local and refusal_pause(account.server_url))

    def usable_others(self, names, here, now):
        """The named accounts that can still serve: not refusing and not the reason this exit
        was blocked. A name not known here counts as usable (when in doubt, no move). Zapp cuts
        names at 80 characters."""
        known = {a.name[:80]: a for a in self.current_accounts(now)}
        blocked = set()
        for entry in active_blocks(self.store.blocked()[0], now).values():
            if here.get("ip") and entry.get("ip") == here["ip"]:
                blocked.update(entry.get("accounts") or ())
        usable = []
        for name in names[:20]:
            owner = self.tunnel_for(str(name)) if self.partitioned() else self
            if owner is not self:  # another tunnel's account: judged on that tunnel's exit
                with routed(owner.proxy):
                    usable.extend(owner.usable_others([name], owner.current_exit(now), now))
                continue
            account = known.get(str(name)[:80])
            if account is None or (account.name not in blocked and not self.refusing(account, now)):
                usable.append(name)
        return usable

    def refused_accounts(self):
        """Names of the accounts refusing lately or that the current exit is blocked for. Reads what
        is already known: no provider request, no exit lookup."""
        now = time.time()
        here = self.exit_seen
        blocked = set()
        for entry in active_blocks(self.store.blocked()[0], now).values():
            if here.get("ip") and entry.get("ip") == here["ip"]:
                blocked.update(entry.get("accounts") or ())
        names = [a.name[:80] for a in self.current_accounts(now)
                 if a.name in blocked or self.refusing(a, now)]
        for tunnel in self.tunnels.values():
            with routed(tunnel.proxy):
                names += tunnel.refused_accounts()
        return names

    def vod_slow(self, request):
        """Zapp's watched VOD is stalling or runs under its bitrate. Moves once, and only
        when this title has no other usable source, no exit moved in the last hour and the
        account is not refusing (moving cannot fix those). "others" names the title's other
        accounts Zapp would still use; the ones refusing or blocked here are discounted.
        Without it "sources" (a count) decides."""
        account = str(request.get("account") or "")[:80]
        title = str(request.get("title") or "")[:80]
        vod = str(request.get("vod") or "")[:20]

        def skip(reason):
            self.store.log("vod_slow_skip", account=account, title=title, vod=vod, reason=reason)
            return {"moved": False, "detail": reason}

        settings = self.settings()
        if not self.switch_lock.acquire(timeout=5):
            return skip("another switch is still running")
        try:
            now = time.time()
            last = float(self.store.vod_move().get("at") or 0)
            if now - last < VOD_MOVE_SECONDS:
                if now - last < VOD_MOVE_GRACE_SECONDS:
                    return skip("the exit moved moments ago")
                return self.vod_give_up(account, title, "slow")
            others = request.get("others")
            if not isinstance(others, list):
                others = None
                if request.get("sources") != 1:
                    return skip("another source has this title")
            if any(now - moment < HOUR for moment in self.store.switches()):
                return skip("an exit moved in the last hour")
            found = next((a for a in self.current_accounts(now) if a.name == account), None)
            if found is None:
                return skip("unknown account")
            if self.refusing(found, now) or request.get("refused") in REFUSED_CODES:
                return skip("the account refused recently")
            here = self.current_exit(now)
            if not here.get("ip"):
                return skip("the current exit could not be read")
            if others and self.usable_others(others, here, now):
                return skip("another source has this title")
            cause = f"{account} VOD slow on {here['ip']} ({title})"
            if not settings["auto_switch"]:
                self.store.log("would_switch", causes=[cause], exit=here)
                return {"moved": False, "detail": "Auto switch is off"}
            download = measure_download(EXIT_CHECK_DOWN_SECONDS)
            ping = provider_pings([found])[0].get(account)
            self.store.log("vod_slow_check", account=account, title=title, vod=vod, ip=here.get("ip"),
                           city=here.get("city"), hostname=here.get("hostname"),
                           download=None if download is None else round(download, 1),
                           ping=None if ping is None else round(ping))
            self.note_health(settings, account, here, False, now)
            if not switch_exit(settings, self.store, cause=[cause], left=here, account=account):
                return {"moved": False, "detail": "no other exit to move to"}
            self.store.set_vod_move({"at": time.time()})
            self.after_move(now)
            return {"moved": True, "ready": False}
        finally:
            self.switch_lock.release()

    def vod_check(self, settings, now, watching):
        """Silent background check while nobody is watching: m3u-failover asks one byte of
        titles that played before. Nothing is logged unless they are refused; then the exit
        is blocked and moves, and the check runs again on the new exit."""
        minutes = float(settings["vod_check_minutes"] or 0)
        if minutes <= 0 or watching or now < self.vod_check_at:
            return
        self.vod_check_at = now + minutes * 60
        self.vod_check_last = {"at": now, "refused": []}
        for account in self.current_accounts(now):
            parts = urllib.parse.urlsplit(account.server_url)
            if parts.hostname not in LOCAL_HOSTS:
                continue
            answer = ask_vod_check(account.server_url)
            if (answer and answer.get("checked") is not False and not answer.get("refused")
                    and not refusal_pause(account.server_url)):
                self.note_health(settings, account.name, self.current_exit(now), True, now)
            if not answer.get("refused"):
                continue
            self.note_health(settings, account.name, self.current_exit(now), False, now)
            self.canary_failed.add(account.name)
            self.vod_check_last["refused"].append(account.name)
            answer = self.vod_blocked({"port": parts.port, "title": "background check", "budget": 20,
                                       "background": True})
            self.after_reply(answer)
            if answer.get("moved") and answer.get("ready"):
                again = ask_vod_check(account.server_url, forget=True)
                if again.get("refused"):
                    self.store.log("vod_check_unclear", account=account.name,
                                   detail="still refused on the new exit: those titles may be gone; forgot them")
            return  # one move per check is enough: the next check sees the new exit

    def canary_after_move(self, settings, now):
        """Shortly after any move, ask each active account's VOD canary through its
        m3u-failover port. One tunnel can't test a candidate without moving to it, so a bad
        pick is caught here, right after arriving, and the next best exit (ranked by the
        health record) is tried at once. A second look catches a 403 pause that started
        later and asks again for accounts that gave no verdict. Chained moves are limited
        inside a provider's slot hold window, because every move restarts that hold."""
        if self.canary_at is None or now < self.canary_at:
            return
        self.canary_at = None
        pending, self.canary_pending = self.canary_pending, None
        if not settings.get("canary_after_move", True):
            return
        here = self.current_exit(now, max_age=0)
        if not here.get("ip"):
            if pending is None:  # the tunnel is not back: every account is still unjudged
                self.canary_pending = {a.name for a in self.current_accounts(now)}
                self.canary_at = now + CANARY_RECHECK_SECONDS
            return
        if now - self.canary_chain_at > SLOT_HOLD_SECONDS:
            self.canary_chain = 0
        paused_before = self.store.paused_before()
        unjudged = set()
        for account in self.current_accounts(now):
            parts = urllib.parse.urlsplit(account.server_url)
            if parts.hostname not in LOCAL_HOSTS:
                continue
            answer = ask_vod_check(account.server_url) if pending is None or account.name in pending else {}
            pause = refusal_pause(account.server_url)
            if pause == paused_before.get(account.server_url):
                pause = ""
            if not pause and not answer.get("refused"):
                if answer and answer.get("checked") is not False:
                    self.note_health(settings, account.name, here, True, now)
                elif pending is None:
                    unjudged.add(account.name)
                continue
            self.note_health(settings, account.name, here, False, now)
            self.canary_failed.add(account.name)
            self.store.log("canary_after_move", account=account.name, exit=here.get("hostname"),
                           city=here.get("city"), chained=self.canary_chain,
                           **({"pause": pause} if pause else {}))
            if self.canary_chain >= MAX_CANARY_CHAIN:
                self.store.log("held_back", reason="slot hold: too many canary moves in a row",
                               causes=[f"{account.name} canary failed on {here.get('hostname')}"])
                return
            # A pause means real requests were refused, so it is not a background finding.
            moved = self.vod_blocked({"port": parts.port, "title": "canary after move", "budget": 20,
                                      "background": not pause, "canary": True})
            self.after_reply(moved)
            if moved.get("moved"):
                if self.canary_chain == 0:
                    self.canary_chain_at = now
                self.canary_chain += 1
            return
        if pending is None:
            self.canary_pending = unjudged
            self.canary_at = now + CANARY_RECHECK_SECONDS

    def after_reply(self, answer):
        """Work that must not keep the player waiting: closing the live streams that died
        with the old exit, and showing the new block in the form."""
        if not answer.get("moved") or answer.get("detail") == "the exit moved moments ago":
            return
        if not answer.get("ready"):
            for _ in range(20):
                if exit_info(timeout=2).get("ip"):
                    break
                time.sleep(1)
            self.store.log("exit", **exit_info())
        self.drop_streams(time.time())
        try:
            self.sync_blocked(self.settings(), time.time())
        except Exception:
            logger.exception("Gluetun AutoSwitch: showing the blocked exits failed")

    def account_name(self, request):
        """Dispatcharr's name for the account behind an m3u-failover port."""
        port = str(request.get("port") or "")
        for account in self.current_accounts(time.time()):
            parts = urllib.parse.urlsplit(account.server_url)
            if parts.hostname in LOCAL_HOSTS and str(parts.port or "") == port:
                return account.name
        return str(request.get("account") or "") or None

    def after_move(self, now):
        """Forget what was measured on the old exit."""
        self.moved_at = time.time()
        self.exit_seen, self.exit_seen_at = {}, 0.0
        self.live.clear()
        self.vod.clear()
        self.rejections.clear()
        self.blocked.clear()
        self.refused_streak = 0
        self.refused_names = []
        self.canary_failed.clear()
        self.probe_at = now
        self.speed_streak, self.speed_cause = 0, []
        self.speed_due = now + SPEED_SETTLE_SECONDS
        self.moved_for.update({name: (now, speed) for name, speed in self.slow_now})

    def notice_moves(self, now):
        """Any move, by this monitor, a button or m3u-failover's request, gets the new exit
        a quick test, and a speed-test verdict about the old exit no longer counts."""
        latest = max(self.store.switches(), default=0.0)
        if latest <= self.move_seen:
            return
        self.move_seen = latest
        self.speed_streak, self.speed_cause = 0, []
        self.check_at = latest + EXIT_CHECK_SECONDS
        self.canary_at = latest + CANARY_AFTER_MOVE_SECONDS
        self.canary_pending, self.check_retried = None, False

    def exit_check(self, settings, now):
        """Urgent causes from the quick test of a new exit. It runs even while people watch,
        because a random pick can land on an exit too slow to play anything, and the
        stream check alone would wait for streams to prove it. A second read confirms a
        failure, since reconnecting streams share the tunnel for a moment."""
        if self.check_at is None or now < self.check_at:
            return []
        self.check_at = None
        if float(settings["min_download"]) <= 0 and float(settings["slow_percent"]) <= 0:
            return []
        here = self.current_exit(now, max_age=0)
        if not here.get("ip"):
            if not self.check_retried:
                self.check_at, self.check_retried = now + EXIT_CHECK_RETRY_SECONDS, True
            return []
        usual = usual_download(self.store.entries())
        speeds, problem = [], ""
        for _ in range(2):
            speed = measure_download(EXIT_CHECK_DOWN_SECONDS)
            speeds.append(None if speed is None else round(speed, 1))
            problem = exit_check_problem(speed, settings, usual)
            if not problem:
                break
        self.store.log("exit_check", ip=here.get("ip"), city=here.get("city"), hostname=here.get("hostname"),
                       download=speeds, usual=None if usual is None else round(usual), problem=problem or None)
        self.note_health(settings, "exit check", here, not problem, now)
        if not problem:
            return []
        if settings["auto_switch"]:
            self.block_slow(here, now, problem)
        return [f"new exit {here.get('city') or here.get('ip')} too slow: {problem}"]

    def block_slow(self, here, now, why):
        """A few hours off the list for an exit proven slow, so the next random pick can't
        land on it again tonight."""
        key = here.get("hostname") or here.get("ip")
        with self.store.blocked_lock:
            entries, version = self.store.blocked()
            if SLOW_BLOCK_ACCOUNT in (active_blocks(entries, now).get(key) or {}).get("accounts", []):
                return  # already blocked for this; a held-back move would repeat it every tick
            self.store.set_blocked(
                add_block(active_blocks(entries, now), here, SLOW_BLOCK_ACCOUNT, now, days=SLOW_BLOCK_HOURS / 24),
                version + 1,
            )
        self.store.log("blocked_exit", exits=[here.get("hostname") or here.get("ip")], ip=here.get("ip"),
                       accounts=[SLOW_BLOCK_ACCOUNT], hours=SLOW_BLOCK_HOURS, detail=why,
                       city=here.get("city"))

    def tick(self, stop_event):
        from core.utils import RedisClient
        settings = self.settings()
        window = float(settings["window_seconds"])
        now = time.time()
        readings = self.read_live(RedisClient.get_buffer(), now, window)
        readings += self.read_vod(RedisClient.get_client(), now, window)
        minimum, sustain = float(settings["min_speed"]), 0
        if settings["playback_only"]:
            # Mild slowness is usually the feed: only a stream that is really failing moves.
            minimum, sustain = min(minimum, FAIL_SPEED), fail_seconds(settings)
        self.watch_tunnel(settings, now)
        self.check_tunnel(settings, now)
        self.sync_speed(settings)
        self.notice_moves(now)
        slow = self.exit_wide(self.slow_streams(readings, minimum, now, sustain), now, settings)
        self.slow_now = [(r["name"], r["speed"]) for r in slow]
        urgent = [self.slow_cause(r) for r in slow]
        if self.worse_now and settings["auto_switch"]:
            here = self.current_exit(now)
            if here.get("ip"):
                self.block_slow(here, now, f"{', '.join(self.worse_now)} slower than before the move")
        checked = self.exit_check(settings, now)
        urgent += checked
        urgent += self.slow_live(settings, readings, now)
        lines = self.log_tail.read()
        counts = self.read_rejections(settings, now, lines)
        retries = max(int(settings["reject_retries"]), 1)
        urgent += [
            f"{account} rejected {count} times"
            for account, count in counts.items() if count >= retries
        ]
        blocked_exits = self.sync_blocked(settings, now)
        urgent += self.watch_exit(blocked_exits, now, settings)
        polite = self.check_blocked(lines, now) + self.probe_accounts(settings, now)
        watching = self.someone_watching(readings, now)
        polite += self.speed_health(settings, now, watching)
        self.busy = self.working_playback(readings, watching)
        self.vod_check(settings, now, watching)
        self.canary_after_move(settings, now)
        self.hunt_step(settings, now)
        self.store.set_status({
            "at": now, "streams": readings, "rejections": counts,
            "login_refusal_rounds": self.refused_streak,
            "failed_speed_tests": self.speed_streak,
            "blocked_sources": [feed_of(url) for url in self.blocked],
            "blocked_exits": sorted(blocked_exits),
            "listening": bool(self.listener),
            "last_vod_check": self.vod_check_last,
            "hunting": self.store.hunt().get("accounts") or [],
            "auto_switch": bool(settings["auto_switch"]),
        })
        action, causes = route(urgent, polite, watching)
        if waits_for_playback(action, urgent, settings):
            action = ""
            self.announce("playback_ok", "would_switch", causes=causes,
                          detail="playback is not failing: Only switch when playback fails is on")
        elif action == "act":
            # A proven slow exit can't wait out the cooldown: playback is already down.
            self.act(settings, causes, now, stop_event, cooldown=not checked)
        elif action == "hold":
            self.announce("viewers", "held_back", reason="someone is watching", causes=causes)
        else:
            self.announced = ""

    def slow_live(self, settings, readings, now):
        """Urgent causes from a provider whose live channels stay slow on this exit. One
        provider slow while the others keep up is that provider's trouble on this exit: it
        is recorded in exit health and moves, unless every other exit it tried also failed."""
        if not settings.get("slow_live_check", True):
            self.slow_live_since, self.slow_live_noted = {}, set()
            return []
        try:
            wait = max(float(settings.get("slow_live_seconds")), 0.0)
        except (TypeError, ValueError):
            wait = float(DEFAULTS["slow_live_seconds"])
        slow = slow_live_accounts(readings, self.vod_account)
        self.slow_live_since = {a: self.slow_live_since.get(a, now) for a in slow}
        self.slow_live_noted &= slow
        causes = []
        for account in sorted(slow):
            if now - self.slow_live_since[account] < wait or now - self.moved_at < SLOT_HOLD_SECONDS:
                continue
            here = self.current_exit(now)
            host = here.get("hostname") or here.get("ip")
            if not host:
                continue
            if account not in self.slow_live_noted:
                self.slow_live_noted.add(account)
                self.note_health(settings, account, here, False, now)
                self.store.log("slow_live", account=account, exit=host, city=here.get("city"),
                               detail=f"live channels under {SLOW_LIVE_SPEED:.1f}x for {wait:.0f}s")
            if settings.get("exit_health", True) and not another_exit_may_work(self.store.health(), account, host, now):
                continue
            causes.append(f"{account} live slow on {host}")
        return causes

    def someone_watching(self, readings, now):
        """Open streams, or a VOD open moments ago. A VOD connection closes for a seek and
        once the player has buffered ahead, while the viewer is still watching, and an exit
        change then can cost the next request its provider slot."""
        if any(r["kind"] == "vod" for r in readings):
            self.vod_seen_at = now
        return bool(readings) or now - self.vod_seen_at < VOD_END_GRACE_SECONDS

    def slow_streams(self, readings, minimum, now, sustain=0):
        """Slow streams worth an exit change. A stream still slow after one change is the
        feed's problem: moving again would only interrupt everyone else. Unless the move
        made it clearly worse: then the new exit is the problem, not the feed."""
        self.moved_for = {k: v for k, v in self.moved_for.items() if now - v[0] < FEED_MEMORY_SECONDS}
        suspects = exit_suspects(readings, minimum)
        below = {r["name"] for r in suspects}
        self.slow_since = {k: at for k, at in self.slow_since.items() if k in below}
        for name in below:
            self.slow_since.setdefault(name, now)
        waiting = {name for name in below if now - self.slow_since[name] < sustain}
        suspects = [r for r in suspects if r["name"] not in waiting]
        self.worse_now = [r["name"] for r in suspects if self.worse_after_move(r, now)]
        chosen = [r for r in suspects if r["name"] not in self.moved_for or r["name"] in self.worse_now]
        names = {r["name"] for r in chosen} | waiting
        feeds = {
            r["name"]: r for r in readings
            if r["speed"] is not None and r["speed"] < minimum and r["name"] not in names
        }
        for name in set(feeds) - self.feeds_noted:
            self.store.log("feed_slow", stream=name, speed=round(feeds[name]["speed"], 2),
                           detail="not moving: the exit does not look like the cause")
        self.feeds_noted = set(feeds)
        return chosen

    def exit_wide(self, slow, now, settings):
        """Slow streams left once slow VOD with no proof against the exit is dropped. A
        provider throttles one file or one account while the exit is fine (seen at 0.33x
        with 217 Mbps to the same provider), and a move then costs the slot for ~5 min.
        Proof: a slow live stream too, slow VOD from two providers, a recent speed test of
        this exit with problems, or a fresh ping to the provider far over its usual. A
        stream clearly worse since the last move already blames the new exit."""
        vods = [r for r in slow if r["kind"] == "vod" and r["name"] not in self.worse_now]
        if not vods:
            self.vod_ignored = set()
            return slow
        if any(r["kind"] == "live" for r in slow):
            return slow
        accounts = {r["name"]: self.vod_account(r.get("profile")) for r in vods}
        if len(self.slow_providers(accounts.values(), now)) >= 2 or self.exit_trouble(set(accounts.values()), now, settings):
            return slow
        for r in vods:
            if r["name"] not in self.vod_ignored:
                self.store.log("vod_slow_ignored", stream=r["name"], provider=accounts[r["name"]],
                               ratio=round(r["speed"], 2),
                               detail="not moving: no sign the exit is the cause, the provider is throttling")
        self.vod_ignored = {r["name"] for r in vods}
        return [r for r in slow if r not in vods]

    def slow_providers(self, names, now):
        """Providers slow on this exit now or in the last 30 min. A viewer trying one
        provider, then another, never has both slow in the same tick."""
        names = {n for n in names if n}
        ip = self.current_exit(now).get("ip")
        if not ip:
            return names
        cutoff = now - VOD_SLOW_MEMORY_SECONDS
        self.vod_slow_seen = {
            e: kept for e, seen in self.vod_slow_seen.items()
            if (kept := {n: at for n, at in seen.items() if at > cutoff})
        }
        seen = self.vod_slow_seen.setdefault(ip, {})
        for name in names:
            seen[name] = now
        return set(seen)

    def vod_account(self, profile):
        """Account name of a VOD's m3u profile, or None. Looked up once per profile."""
        if not profile:
            return None
        if profile not in self.vod_accounts:
            try:
                from apps.m3u.models import M3UAccountProfile
                found = M3UAccountProfile.objects.filter(id=profile).select_related("m3u_account").first()
                self.vod_accounts[profile] = found.m3u_account.name if found else None
            except Exception:
                return None
        return self.vod_accounts[profile]

    def exit_trouble(self, accounts, now, settings):
        """Why the current exit looks bad for these accounts, or []. The last speed test
        counts when it ran on this exit lately; without one, a quick ping to the provider."""
        here = self.current_exit(now)
        at, result = self.store.speed_result()
        if here.get("ip") and result.get("ip") == here.get("ip") and now - at < SPEED_EVIDENCE_SECONDS:
            return exit_wide_problems(result, accounts)
        return [trouble for name in sorted(n for n in accounts if n) if (trouble := self.ping_trouble(name, now, settings))]

    def ping_trouble(self, name, now, settings):
        """'<account> ping N ms (usually M)' when a fresh ping is far over its usual, else ''.
        A handshake only, no slot; cached so a slow stream doesn't ping every tick."""
        cached = self.vod_pings.get(name)
        if cached and now - cached[0] < VOD_PING_SECONDS:
            return cached[1]
        trouble, factor = "", float(settings["provider_ping_factor"])
        account = next((a for a in self.current_accounts(now) if a.name == name), None)
        if factor > 0 and account is not None:
            pings, hosts = provider_pings([account])
            value, usual = pings.get(name), usual_pings(self.store.entries(), hosts).get(name)
            if value is not None and usual and value > usual * factor:
                trouble = f"{name} ping {value:.0f} ms (usually {usual:.0f})"
        self.vod_pings[name] = (now, trouble)
        return trouble

    def worse_after_move(self, reading, now):
        moved = self.moved_for.get(reading["name"])
        if not moved:
            return False
        at, before = moved
        return bool(before) and now - at >= WORSE_AFTER_SECONDS and reading["speed"] < before * WORSE_SHARE

    def slow_cause(self, reading):
        cause = f"{reading['name']} at {reading['speed']:.2f}x"
        if reading["name"] in self.worse_now:
            cause += f", {self.moved_for[reading['name']][1]:.2f}x before the move"
        return cause

    def drop_streams(self, now):
        try:
            self.store.log("dropped_live", streams=drop_live(self.current_accounts(now)))
        except Exception:
            logger.exception("Gluetun AutoSwitch: dropping live streams failed")

    def speed_health(self, settings, now, watching):
        """Polite causes from the scheduled test, which only runs when nobody is watching:
        it competes with streams, and the slow-stream check covers active viewing."""
        minutes = float(settings["speedtest_minutes"])
        if minutes <= 0:
            self.speed_due, self.speed_streak, self.speed_cause = None, 0, []
            return []
        if self.speed_due is None:
            self.speed_due = self.store.speed_at() + minutes * 60
        if not watching and now >= self.speed_due:
            self.scheduled_test(settings, now, minutes)
        return list(self.speed_cause)

    def scheduled_test(self, settings, now, minutes):
        result = run_speed_test(self.store, self.current_accounts(now), settings)
        if result["unclear"]:
            self.speed_due = now + SPEED_RETEST_SECONDS
        elif result["problems"]:
            self.speed_streak += 1
            self.speed_due = now + SPEED_RETEST_SECONDS
            if severe_download(result, settings) or self.speed_streak >= max(int(settings["speedtest_failures"]), 1):
                self.speed_cause = [f"speed test failed: {'; '.join(result['problems'])}"]
        else:
            self.speed_streak, self.speed_cause = 0, []
            self.speed_due = now + minutes * 60

    def sync_speed(self, settings):
        """The box is editable and a Save from an open page can restore an old result."""
        text = self.store.speed_text()
        if text and settings.get(SPEED_FIELD) != text:
            publish_speed(text)

    def read_rejections(self, settings, now, lines):
        codes = parse_codes(settings["reject_codes"]) - LIMIT_CODES
        window = float(settings["reject_window_minutes"]) * 60
        for line in lines:
            refusal = parse_rejection(line, REFUSED_CODES)
            if refusal and self.mine(refusal[0]):
                self.refused_at[refusal[0]] = now
            found = parse_rejection(line, codes)
            if found and self.mine(found[0]):
                self.rejections.add(found[0], now)
                self.store.log("rejected", account=found[0], status=found[1])
        return self.rejections.counts(now, window)

    def current_accounts(self, now):
        if now - self.accounts_at >= ACCOUNTS_REFRESH_SECONDS:
            self.accounts = load_accounts()
            self.accounts_at = now
        if not self.partitioned():
            return self.accounts
        return [a for a in self.accounts if self.mine(a.name)]

    def probe_accounts(self, settings, now):
        """Polite causes from the login check, which costs no stream connection."""
        minutes = float(settings["probe_minutes"])
        needed = max(int(settings["probe_refusals"]), 1)
        if minutes <= 0:
            self.refused_streak = 0
            return []
        if now - self.probe_at >= minutes * 60:
            self.probe_at = now
            self.run_probe(probe_accounts_for(self.current_accounts(now), settings.get("probe_skip")))
            self.hunt_52x(settings, needed, now)
        if self.refused_streak >= needed:
            if len(self.refused_names) == 1 and self.probed > 1 and self.refused_names[0] not in self.canary_failed:
                # One provider refusing while the others log in is that provider's signal, not
                # the exit's: moving would cut every stream for nothing. The VOD canary or a
                # refused VOD on the same account is what makes it an exit problem.
                return []
            return [f"login refused in {self.refused_streak} checks in a row"]
        return []

    def hunt_52x(self, settings, needed, now):
        """Start a hunt for a local account whose login keeps answering 52x."""
        if not settings["auto_switch"]:
            return
        for name, strikes in list(self.login_strikes.items()):
            if (strikes >= needed and self.local_account(name)
                    and len(self.http52x_moves(name, now)) < HTTP52_MAX_MOVES):
                self.hunt_add(name)
                self.refused_at[name] = now
                del self.login_strikes[name]

    def run_probe(self, accounts):
        refused, names, unclear = [], [], False
        self.probed = len(accounts)
        for account in accounts:
            status = fetch_status(probe_url(account), account.user_agent)[0]
            if status in REFUSED_STATUSES:
                if time.time() - self.moved_at >= SLOT_HOLD_SECONDS:
                    self.login_strikes[account.name] = self.login_strikes.get(account.name, 0) + 1
            elif status not in (None, 503):
                self.login_strikes.pop(account.name, None)
            if status in REFUSED_STATUSES:
                refused.append(f"{account.name}: HTTP {status}")
                names.append(account.name)
            # m3u-failover answers 503 while an account is paused, which is no verdict.
            unclear = unclear or status is None or status == 503
        if refused:
            self.refused_streak += 1
            names.sort()
            changed = names != self.refused_names
            self.refused_names = names
            if changed or self.refused_streak == 1 or self.refused_streak % LOG_EVERY == 0:
                self.store.log("refused", streak=self.refused_streak, probes=refused,
                               scope="one provider" if len(names) == 1 and len(accounts) > 1 else "several")
        elif not unclear:
            if self.refused_streak:
                self.store.log("accepted", after_rounds=self.refused_streak)
            self.refused_streak = 0
            self.refused_names = []

    def check_blocked(self, lines, now):
        """Polite causes from 403s on our own accounts that carry Cloudflare's block page."""
        new = [url for url in refused_urls(lines) if url not in self.blocked and self.mine_url(url)]
        if new:
            self.store.log("forbidden", feeds=[feed_of(url) for url in new])
        self.block_seen = {u: t for u, t in self.block_seen.items() if now - t < BLOCK_FEED_SECONDS}
        new = [url for url in new if url not in self.block_seen]
        due = now - self.block_check_at >= BLOCK_RECHECK_SECONDS
        candidates = (list(self.blocked) if due else []) + new
        if candidates:
            accounts = self.current_accounts(now)
            if due:
                self.block_check_at = now
            for url in candidates[:MAX_BLOCK_CHECKS]:
                account = next((a for a in accounts if url.startswith(a.server_url.rstrip("/") + "/")), None)
                if account is None:
                    continue
                self.block_seen[url] = now
                target = check_target(url)
                if target is None:
                    continue
                status, body = fetch_status(target, account.user_agent)
                if status == 403 and BLOCK_PAGE_MARKER in body:
                    if url not in self.blocked:
                        self.store.log("blocked", account=account.name, feed=feed_of(url))
                    self.blocked[url] = account.name
                elif url in self.blocked:
                    del self.blocked[url]
                    self.store.log("unblocked", feed=feed_of(url), status=status)
        return [f"{name} blocked {feed_of(url)}" for url, name in self.blocked.items()]

    def check_tunnel(self, settings, now):
        """After a switch, bring back a tunnel that never returned. A settings change
        revives a stopped or crashed Gluetun, so no control-server key is needed."""
        if self.repairs is None or now < self.repair_at:
            return
        if exit_info().get("ip"):
            self.repairs = None
            return
        if self.repairs >= MAX_REPAIRS:
            self.store.log("repair_gave_up", attempts=self.repairs)
            self.repairs, self.quiet_until = None, now + REPAIR_BACKOFF_SECONDS
            return
        if not self.switch_lock.acquire(blocking=False):
            return
        try:
            self.repairs += 1
            self.repair_at = now + REPAIR_SECONDS
            left = self.dead_exit(settings)
            if left:
                self.note_health(settings, "exit check", left, False, now)
            switch_exit(settings, self.store, cause="the tunnel did not come back", left=left)
        finally:
            self.switch_lock.release()

    def read_live(self, redis, now, window):
        from apps.proxy.live_proxy.redis_keys import RedisKeys
        readings, seen = [], set()
        for key in redis.scan_iter("live:channel:*:metadata", count=200):
            channel = _text(key).split(":")[2]
            if self.partitioned() and not self.mine_profile(_text(redis.hget(key, "m3u_profile")) or None):
                continue
            seen.add(channel)
            if not redis.scard(RedisKeys.clients(channel)):
                self.live.pop(channel, None)
                continue
            index = redis.get(RedisKeys.buffer_index(channel))
            chunk = redis.get(RedisKeys.buffer_chunk(channel, int(index))) if index else None
            tracker = self.live.setdefault(channel, LiveTracker())
            found = last_pcr(chunk, tracker.pid) if chunk else None
            if found:
                tracker.pid = found[0]
                stamp = redis.zscore(RedisKeys.chunk_timestamps(channel), _text(index))
                # A chunk's own time keeps slow channels accurate; a stalled feed
                # has no new chunk, so real time has to keep moving instead.
                wall = stamp if stamp and now - stamp <= STALE_CHUNK_SECONDS else now
                tracker.add(wall, found[1], window)
            speed = tracker.speed(window)
            profile = None
            try:
                profile = _text(redis.hget(key, "m3u_profile")) or None
            except Exception:
                pass
            readings.append({"kind": "live", "name": f"channel {channel}", "speed": speed, "profile": profile})
        for channel in set(self.live) - seen:
            del self.live[channel]
        return readings

    def read_vod(self, redis, now, window):
        readings, seen = [], set()
        backlogged = read_backlog() >= BACKLOG_BYTES
        for key in redis.scan_iter("vod_persistent_connection:*", count=200):
            session = _text(key).split(":", 1)[1]
            state = {_text(a): _text(b) for a, b in redis.hgetall(key).items()}
            if int(state.get("active_streams") or 0) < 1:
                continue
            if not self.mine_profile(state.get("m3u_profile_id")):
                continue
            seen.add(session)
            required = self.required_rate(session, state)
            tracker = self.vod.setdefault(session, VodTracker())
            tracker.add(now, int(state.get("bytes_sent") or 0), backlogged, window)
            readings.append({
                "kind": "vod",
                "name": state.get("content_name") or session,
                "speed": tracker.speed(required, window),
                "length": self.length_source.get(session),
                "profile": state.get("m3u_profile_id"),
            })
        for session in set(self.vod) - seen:
            del self.vod[session]
            self.required.pop(session, None)
            self.length_source.pop(session, None)
        return readings

    def required_rate(self, session, state):
        if session in self.required:
            return self.required[session]
        from django.db import close_old_connections
        from apps.vod.models import Episode, Movie
        size = int(state.get("total_content_size") or 0) or int(state.get("content_length") or 0)
        is_episode = state.get("content_obj_type") == "episode"
        model = Episode if is_episode else Movie
        close_old_connections()
        try:
            item = model.objects.filter(uuid=state.get("content_uuid")).first()
            stored = getattr(item, "duration_secs", None)
            if is_episode:
                duration, source = clean_seconds(stored, size), "stored"
            else:
                duration, source = movie_seconds(
                    stored,
                    lambda: lookup_movie_seconds(item, state.get("m3u_profile_id")) if item else 0,
                    size,
                )
        finally:
            close_old_connections()
        self.required[session] = size / duration if duration > 0 else 0
        self.length_source[session] = source if duration > 0 else None
        return self.required[session]

    def act(self, settings, causes, now, stop_event, cooldown=True):
        if not self.switch_lock.acquire(blocking=False):
            return  # m3u-failover's request is moving the exit right now
        try:
            self.act_locked(settings, causes, now, stop_event, cooldown)
        finally:
            self.switch_lock.release()

    def act_locked(self, settings, causes, now, stop_event, cooldown=True):
        switches = self.store.switches()
        if max(switches, default=0.0) > self.move_seen:
            # Moved by hand while this tick measured: its causes were about the old exit.
            self.store.log("held_back", reason="the exit changed while this was checked", causes=causes)
            return
        reason = held_back(
            switches, now,
            float(settings["cooldown_minutes"]) * 60 if cooldown else 0, int(settings["max_switches_per_hour"]),
            proven=not cooldown,
        )
        if reason:
            self.announce(f"held:{reason}", "held_back", reason=reason, causes=causes)
            return
        if not settings["auto_switch"]:
            self.announce("observe", "would_switch", causes=causes, exit=exit_info())
            return
        self.announced = ""
        left = exit_info()
        moved = switch_exit(settings, self.store, cause=causes, left=left)
        self.repairs, self.repair_at = 0, now + REPAIR_SECONDS
        if moved:
            self.after_move(now)
            stop_event.wait(DROP_AFTER_SECONDS)
            self.drop_streams(now)
            stop_event.wait(20 - DROP_AFTER_SECONDS)
            arrived = exit_info()
            self.store.log("exit", **arrived)
            if arrived.get("ip") and arrived.get("ip") == left.get("ip"):
                # Gluetun picks at random, so it can land on the same server again.
                self.store.log("not_moved", detail="the exit address did not change")
                switch_exit(settings, self.store, cause="same address, trying once more", left=left)
                stop_event.wait(DROP_AFTER_SECONDS)
                self.drop_streams(now)
                stop_event.wait(20 - DROP_AFTER_SECONDS)
                self.store.log("exit", **exit_info())

    def announce(self, key, event, **details):
        if key != self.announced:  # one journal line per episode, not one per tick
            self.announced = key
            self.store.log(event, **details)


class TunnelService(Service):
    """The extra tunnel (gluetun-b). Same rules as the main one, over its own accounts, exit,
    state folder and Gluetun. It has no listener (the main one hands requests over) and no
    settings-form fields: its blocked exits show in Check status, not the multiselect."""

    def __init__(self, parent, name, config):
        context = {**parent.context, "data_dir": tunnel_dir(parent.context["data_dir"], name)}
        super().__init__(context)
        self.parent, self.name, self.config = parent, name, config
        self.proxy, self.names = config["proxy"], config["accounts"]
        self.store.label = name
        self.stop_event = threading.Event()
        self.thread = None
        self.accounts, self.accounts_at = [], 0.0

    def mine(self, name):
        return str(name or "").strip().lower() in self.names

    def settings(self):
        return {**super().settings(), "gluetun_url": self.config["url"],
                "gluetun_api_key": self.config["api_key"]}

    def run(self, stop_event):
        self.store.log("started", tunnel=self.name)
        while not stop_event.is_set():
            try:
                with routed(self.proxy):
                    self.tick(stop_event)
            except Exception:
                logger.exception("Gluetun AutoSwitch: %s tick failed", self.name)
            stop_event.wait(TICK_SECONDS)
        self.store.log("stopped", tunnel=self.name)

    def vod_blocked(self, request):
        with routed(self.proxy):
            return super().vod_blocked(request)

    def vod_slow(self, request):
        with routed(self.proxy):
            return super().vod_slow(request)

    def after_reply(self, answer):
        with routed(self.proxy):
            super().after_reply(answer)

    def sync_blocked(self, settings, now):
        with self.store.blocked_lock:
            entries, version = self.store.blocked()
            active = active_blocks(entries, now)
            if active.keys() != entries.keys():
                self.store.log("unblocked", exits=sorted(set(entries) - set(active)), detail="time is up")
                self.store.set_blocked(active, version + 1)
        return active

    def sync_speed(self, settings):
        pass  # the form's speed box shows the main tunnel


def close_in_child():
    """A worker forked while the port is open inherits it, keeps it after the service stops,
    and leaves m3u-failover connecting to a socket nobody answers."""
    for server in OPEN_LISTENERS:
        try:
            server.socket.close()
        except OSError:
            pass


os.register_at_fork(after_in_child=close_in_child)


def block_handler(service):
    """Requests from m3u-failover: POST /vod-blocked {"port", "account", "title", "budget"}, and from Zapp:
    POST /vod-slow {"account", "title", "vod", "sources", "refused"}; GET /vod-accounts -> {"refused": [names]}."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, answer):
            data = json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.wfile.flush()

        def do_GET(self):
            if self.path == ACCOUNTS_PATH:
                try:
                    return self.reply({"refused": service.refused_accounts()})
                except Exception:
                    logger.exception("Gluetun AutoSwitch: account list failed")
                    return self.reply({"refused": []})
            self.reply({"service": "gluetun_autoswitch", "path": BLOCK_PATH})

        def do_POST(self):
            target = service
            routes = {BLOCK_PATH: service.vod_blocked, SLOW_PATH: service.vod_slow}
            if self.path not in routes:
                return self.reply({"moved": False, "detail": "unknown path"})
            try:
                length = min(int(self.headers.get("Content-Length") or 0), 4096)
                request = json.loads(self.rfile.read(length) or b"{}")
                request = request if isinstance(request, dict) else {}
                owner = getattr(service, "owner_of", None)
                target = owner(request) if owner else service
                if target is not service:
                    routes = {BLOCK_PATH: target.vod_blocked, SLOW_PATH: target.vod_slow}
                answer = routes[self.path](request)
            except Exception as error:
                logger.exception("Gluetun AutoSwitch: VOD request failed")
                answer = {"moved": False, "detail": f"error: {type(error).__name__}"}
            try:
                self.reply(answer)
            finally:
                target.after_reply(answer)

    return Handler


def read_servers(path=SERVERS_FILE):
    """{country: [cities]} from Gluetun's server list, or {} when it can't be read."""
    try:
        with open(path, encoding="utf-8") as handle:
            servers = json.load(handle)["servers"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    found = {}
    for server in servers:
        if server.get("country") and server.get("city"):
            found.setdefault(server["country"], set()).add(server["city"])
    return {country: sorted(cities) for country, cities in found.items()}


def _options(values, saved):
    """Options for a list. Saved values stay offered even when they've left the list, as
    Dispatcharr refuses to save a multi-select holding a value it doesn't offer."""
    return [{"value": v, "label": v} for v in dict.fromkeys([*values, *saved])]


def city_options(servers, countries, saved):
    """Cities by country, labelled with it. The value stays the bare city, as Gluetun names it."""
    options = {}
    for country in sorted(countries, key=str.lower):
        for city in sorted(servers.get(country, [])):
            options.setdefault(city, f"{city} ({country})")
    for city in saved:
        options.setdefault(city, city)
    return [{"value": city, "label": label} for city, label in options.items()]


def exit_options(rows, countries, entries, saved):
    """Every server in the shown countries, so a new block never needs a reload: Dispatcharr
    only accepts values it offers, and options are fixed until the plugin reloads. Blocked
    ones come first and carry their address and accounts."""
    countries = {c.lower() for c in countries}
    shown = [r for r in rows if r["country"].lower() in countries or r["hostname"] in entries]
    by_host = {r["hostname"]: r for r in rows}
    options = []
    for host in sorted(entries, key=lambda h: entries[h].get("at") or 0):
        entry, row = entries[host], by_host.get(host, {})
        parts = [host, row.get("city") or entry.get("city"), entry.get("ip"),
                 f"blocked by {', '.join(entry.get('accounts') or [])}"]
        options.append({"value": host, "label": " - ".join(str(p) for p in parts if p)})
    for row in sorted(shown, key=lambda r: (r["city"], r["hostname"])):
        if row["hostname"] not in entries:
            options.append({"value": row["hostname"], "label": f"{row['hostname']} - {row['city']}"})
    offered = {o["value"] for o in options}
    options += [{"value": v, "label": v} for v in saved if v not in offered]
    return options


def build_fields(fields, servers, settings, rows=(), entries=None, accounts=()):
    """Fields with their lists filled. Cities follow the saved Allowed countries."""
    fields = json.loads(json.dumps(fields))
    saved = lambda field: settings.get(field["id"], field.get("default"))  # noqa: E731
    names = lambda field: [str(v).strip() for v in _items(saved(field)) if str(v).strip()]  # noqa: E731
    countries = sorted(servers)
    allowed = next(f for f in fields if f["id"] == "exit_countries")
    chosen = {c.lower() for c in names(allowed)}
    shown = [c for c in countries if c.lower() in chosen]
    for field in fields:
        if field["id"] in ("exit_countries", "blocked_countries"):
            field["options"] = _options(countries, names(field))
        elif field["id"] == "exits":
            field["options"] = city_options(servers, shown, names(field))
        elif field["id"] == "blocked_cities":
            field["options"] = city_options(servers, shown, names(field))
        elif field["id"] == BLOCKED_FIELD:
            field["options"] = exit_options(rows, shown, entries or {}, names(field))
        elif field["id"] == "probe_skip":
            field["options"] = _options(list(accounts), names(field))
        elif field["id"] == "reject_codes":
            codes = sorted(parse_codes(saved(field)) | set(REJECT_CODE_OPTIONS))
            field["options"] = _options([str(code) for code in codes], [])
    return fields


def _saved_settings():
    from apps.plugins.models import PluginConfig

    config = PluginConfig.objects.filter(key=PLUGIN_KEY).first()
    return (config.settings if config else None) or {}


def current_fields():
    """The fields with their lists filled from what is saved right now."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugin.json")
    with open(path, encoding="utf-8") as handle:
        fields = json.load(handle)["fields"]
    try:
        settings = _saved_settings()
    except Exception:
        logger.exception("Could not read the saved settings for the country and city lists")
        settings = {}
    try:
        entries = active_blocks(Store(DATA_DIR).blocked()[0], time.time())
    except Exception:
        logger.exception("Could not read the blocked exits")
        entries = {}
    try:
        accounts = sorted({a.name.strip() for a in load_accounts() if a.name.strip()}, key=str.lower)
    except Exception:
        logger.exception("Could not read the accounts for the login-check skip list")
        accounts = []
    settings = migrate_probe_skip(settings, accounts)
    return build_fields(
        fields, read_servers(), settings, read_server_rows(), entries, accounts,
    )


def migrate_probe_skip(settings, accounts):
    """The skip setting was typed text. Turn a saved text value into a list, using account
    spelling where one matches, and store it so the multi-select can show it."""
    value = settings.get("probe_skip")
    if not isinstance(value, str):
        return settings
    by_lower = {a.lower(): a for a in accounts}
    names = [by_lower.get(n, n) for n in dict.fromkeys(parse_exits(value))]
    try:
        from apps.plugins.models import PluginConfig

        config = PluginConfig.objects.filter(key=PLUGIN_KEY).first()
        if config:
            config.settings = {**(config.settings or {}), "probe_skip": names}
            config.save(update_fields=["settings"])
    except Exception:
        logger.exception("Could not store the skip list as a list")
    return {**settings, "probe_skip": names}


def refill_options(loaded, fresh):
    """Put the fresh lists into a loaded plugin's fields, leaving the rest of each field."""
    options = {field["id"]: field["options"] for field in fresh if "options" in field}
    for field in loaded:
        if field.get("id") in options:
            field["options"] = options[field["id"]]


def refresh_lists(sender=None, environ=None, **_):
    """Dispatcharr keeps a plugin's fields per web worker from when it loaded, so a saved
    country would need Reload Plugin, which also disturbs the other workers' services.
    Instead every worker refills its own lists when the page asks for them. A Save counts
    too: Dispatcharr refuses a value its worker's list doesn't offer."""
    if (environ or {}).get("PATH_INFO") not in LIST_PATHS:
        return
    try:
        from apps.plugins.loader import PluginManager

        loaded = PluginManager.get().get_plugin(PLUGIN_KEY)
        if loaded and loaded.fields:
            refill_options(loaded.fields, current_fields())
    except Exception:
        logger.exception("Could not refresh the country and city lists")


def settings_problem(settings):
    """Why these settings can't be saved, or ''. Page data leaves out fields never touched,
    which keep their default, so only an emptied list counts."""
    if "exit_countries" in settings and not parse_exits(settings["exit_countries"]):
        return "Pick at least one Allowed country. Nothing was saved."
    return ""


def guard_saves():
    """Dispatcharr has no required fields, so its save is wrapped; its API shows the error
    on the page. Other plugins pass straight through. A reload wraps the original again."""
    try:
        from apps.plugins.loader import PluginManager
    except ImportError:  # outside Dispatcharr, as in the tests
        return
    original = getattr(PluginManager, SAVE_ORIGINAL, None) or PluginManager.update_settings
    setattr(PluginManager, SAVE_ORIGINAL, original)

    def update_settings(self, key, settings):
        problem = settings_problem(settings or {}) if key == PLUGIN_KEY else ""
        if problem:
            raise ValueError(problem)
        return original(self, key, settings)

    PluginManager.update_settings = update_settings


def watch_requests():
    """Listen for page requests. A plugin reload replaces the old module's listener."""
    try:
        from django.core.signals import request_started
    except ImportError:  # outside Dispatcharr, as in the tests
        return
    request_started.disconnect(dispatch_uid=LIST_LISTENER)
    request_started.connect(refresh_lists, weak=False, dispatch_uid=LIST_LISTENER)


def tunnel_status(data_dir, config):
    """Check status for the extra tunnel: its monitor, exit (through its proxy) and blocks."""
    store = Store(tunnel_dir(data_dir))
    status = store.status()
    with routed(config["proxy"]):
        here = exit_info()
    entries, version = store.blocked()
    return {
        "running": time.time() - float(status.get("at") or 0) < 60,
        "accounts": sorted(config["accounts"]), "exit": here,
        "blocked_exits": render_blocks(active_blocks(entries, time.time()), version).splitlines(),
        "hunting": status.get("hunting", []), "streams": status.get("streams", []),
        "recent": store.recent(5),
    }


class Plugin:
    name = "Gluetun AutoSwitch"
    version = "1.10.0.1"
    description = "Moves Gluetun to another VPN exit when a stream stays too slow, a provider keeps rejecting VOD or refuses it on this exit, a login is refused, a live source shows Cloudflare's block page, a scheduled speed test falls below your minimums, or a new exit fails the quick test that follows every switch. Exits a provider refused are kept off for 30 days."

    @property
    def fields(self):
        return current_fields()

    def on_leader_acquired(self, context):
        service = Service(context)
        context["start_service"](service.run, name="gluetun_autoswitch")

    def run(self, action, params=None, context=None):
        context = context or {}
        settings = {**DEFAULTS, **(context.get("settings") or {})}
        store = Store(context["data_dir"])
        extra = tunnel_config(settings)
        if extra:  # the buttons act on the main tunnel
            store.keeps = lambda name: str(name).strip().lower() not in extra["accounts"]
        main_accounts = lambda: [a for a in load_accounts() if store.keeps is None or store.keeps(a.name)]
        if action == "status":
            status = store.status()
            countries, cities, hostnames = Gluetun(settings["gluetun_url"], settings.get("gluetun_api_key")).selection()
            entries, version = store.blocked()
            age = time.time() - float(status.get("at") or 0)
            return {
                "status": "ok",
                "message": "Monitor running." if age < 60 else "Monitor is NOT running.",
                "auto_switch": bool(settings["auto_switch"]),
                "exit": exit_info(),
                "gluetun_countries": countries,
                "gluetun_cities": cities,
                "gluetun_servers": hostnames,
                "blocked_exits": render_blocks(active_blocks(entries, time.time()), version).splitlines(),
                "listening_for_m3u_failover": bool(status.get("listening")),
                "streams": status.get("streams", []),
                "rejections": status.get("rejections", {}),
                "login_refusal_rounds": status.get("login_refusal_rounds", 0),
                "failed_speed_tests": status.get("failed_speed_tests", 0),
                "blocked_sources": status.get("blocked_sources", []),
                "exit_health": render_health(store.health(), time.time()),
                "recent": store.recent(),
                **({"tunnels": {TUNNEL_NAME: tunnel_status(context["data_dir"], extra)}} if extra else {}),
            }
        if action == "clear_blocked":
            with store.blocked_lock:
                entries, version = store.blocked()
                store.set_blocked({}, version + 1)
            publish_blocked([], render_blocks({}, version + 1))
            if extra:
                other = Store(tunnel_dir(context["data_dir"]))
                with other.blocked_lock:
                    other.set_blocked({}, other.blocked()[1] + 1)
            store.log("unblocked", exits=sorted(entries), detail="cleared by the user")
            return {"status": "ok", "message": f"Cleared {len(entries)} blocked exit(s). Refresh the page."}
        if action == "change_exit":
            left = exit_info()
            before = left.get("ip")
            target = switch_exit(settings, store, cause="manual", left=left)
            if not target:
                return {"status": "error", "message": "Did not move. See Check status."}
            now_at = {}
            for _ in range(10):
                time.sleep(2)
                now_at = exit_info()
                if now_at.get("ip") and now_at["ip"] != before:
                    store.log("exit", **now_at)
                    store.log("dropped_live", streams=drop_live(main_accounts()))
                    return {"status": "ok", "message": f"Moved to {now_at.get('city')} ({now_at['ip']})."}
            if now_at.get("ip"):
                store.log("not_moved", detail="the exit address did not change")
                return {"status": "error", "message": f"Reconnected to {target}, but on the same exit address. Press again."}
            return {"status": "error", "message": f"Asked for {target}, but the tunnel is not back yet. See Check status."}
        if action == "speed_test":
            text = run_speed_test(store, main_accounts(), settings)["text"]
            publish_speed(text)
            return {"status": "ok", "message": text}
        if action == "ask_provider":
            answers = {
                account.name: fetch_status(probe_url(account), account.user_agent)[0]
                for account in load_accounts()
            }
            return {"status": "ok", "message": "Asked every account. Nothing was moved.", "answers": answers}
        return {"status": "error", "message": f"Unknown action: {action}"}


watch_requests()
guard_saves()
