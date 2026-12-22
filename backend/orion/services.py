"""
Which service does a packet belong to, and what kind of traffic is it?

To add a service, add a line to SERVICES. The longest matching domain wins, so
"meet.google.com" is Google Meet even though "google.com" is Google.
"""

from functools import lru_cache

from .net import is_group, is_local

CATEGORIES = {
    "streaming": "Streaming", "social": "Social", "voip": "Video calls",
    "messaging": "Messaging", "gaming": "Gaming", "cloud": "Cloud and CDN",
    "browsing": "Web browsing", "system": "System", "dns": "DNS", "local": "Local network",
    "security": "Security and VPN", "database": "Database", "devtools": "Developer tools",
    "other": "Other",
}

# (name, category, domains)
SERVICES = [
    ("YouTube", "streaming", "youtube.com googlevideo.com ytimg.com yt3.ggpht.com youtu.be youtube-nocookie.com"),
    ("Netflix", "streaming", "netflix.com nflxvideo.net nflxso.net nflximg.net nflxext.com"),
    ("Spotify", "streaming", "spotify.com scdn.co spotifycdn.com"),
    ("TikTok", "streaming", "tiktok.com tiktokv.com tiktokcdn.com muscdn.com"),
    ("Twitch", "streaming", "twitch.tv jtvnw.net ttvnw.net twitchsvc.net"),
    ("Vimeo", "streaming", "vimeo.com vimeocdn.com"),
    ("Disney+", "streaming", "disneyplus.com bamgrid.com dssott.com"),
    ("Prime Video", "streaming", "primevideo.com aiv-cdn.net"),
    ("Max", "streaming", "hbomax.com max.com hbo.com"),
    ("Hulu", "streaming", "hulu.com hulustream.com"),
    ("Crunchyroll", "streaming", "crunchyroll.com"),
    ("SoundCloud", "streaming", "soundcloud.com sndcdn.com"),
    ("Deezer", "streaming", "deezer.com dzcdn.net"),
    ("Plex", "streaming", "plex.tv plexapp.com"),
    ("Dailymotion", "streaming", "dailymotion.com dmcdn.net"),
    ("Shahid", "streaming", "shahid.net mbc.net"),
    ("Anghami", "streaming", "anghami.com"),
    ("Google Meet", "voip", "meet.google.com hangouts.google.com"),
    ("Zoom", "voip", "zoom.us zoom.com"),
    ("Microsoft Teams", "voip", "teams.microsoft.com teams.live.com teams.cloud.microsoft"),
    ("Webex", "voip", "webex.com"),
    ("Skype", "voip", "skype.com"),
    ("Discord", "voip", "discord.com discord.gg discordapp.com discordapp.net discord.media"),
    ("BOTIM", "voip", "botim.me"),
    ("WhatsApp", "messaging", "whatsapp.com whatsapp.net wa.me"),
    ("Messenger", "messaging", "messenger.com"),
    ("Telegram", "messaging", "telegram.org t.me telegram.me"),
    ("Signal", "messaging", "signal.org"),
    ("Slack", "messaging", "slack.com slack-edge.com slack-msgs.com"),
    ("Gmail", "messaging", "gmail.com mail.google.com"),
    ("Outlook", "messaging", "outlook.com outlook.live.com outlook.office.com outlook.office365.com"),
    ("Facebook", "social", "facebook.com fb.com fbcdn.net facebook.net fbsbx.com"),
    ("Instagram", "social", "instagram.com cdninstagram.com"),
    ("Threads", "social", "threads.net threads.com"),
    ("X", "social", "twitter.com x.com t.co twimg.com"),
    ("LinkedIn", "social", "linkedin.com licdn.com"),
    ("Reddit", "social", "reddit.com redd.it redditmedia.com redditstatic.com"),
    ("Snapchat", "social", "snapchat.com sc-cdn.net"),
    ("Pinterest", "social", "pinterest.com pinimg.com"),
    ("Steam", "gaming", "steampowered.com steamcommunity.com steamcontent.com steamserver.net steamstatic.com"),
    ("Epic Games", "gaming", "epicgames.com epicgames.dev unrealengine.com"),
    ("PlayStation", "gaming", "playstation.com playstation.net sonyentertainmentnetwork.com"),
    ("Xbox", "gaming", "xbox.com xboxlive.com"),
    ("Roblox", "gaming", "roblox.com rbxcdn.com"),
    ("Riot Games", "gaming", "riotgames.com leagueoflegends.com pvp.net"),
    ("EA", "gaming", "ea.com origin.com"),
    ("Battle.net", "gaming", "battle.net blizzard.com"),
    ("Minecraft", "gaming", "minecraft.net mojang.com"),
    ("Google", "browsing", "google.com google.ae google.co.uk ggpht.com googleusercontent.com"),
    ("Bing", "browsing", "bing.com"),
    ("DuckDuckGo", "browsing", "duckduckgo.com"),
    ("Wikipedia", "browsing", "wikipedia.org wikimedia.org"),
    ("Amazon", "browsing", "amazon.com amazon.ae amazon.co.uk amazon.de media-amazon.com ssl-images-amazon.com"),
    ("Noon", "browsing", "noon.com"),
    ("Google APIs", "cloud", "googleapis.com gstatic.com 1e100.net gvt1.com gvt2.com"),
    ("Google Drive", "cloud", "drive.google.com"),
    ("Google Docs", "cloud", "docs.google.com sheets.google.com slides.google.com"),
    ("AWS", "cloud", "amazonaws.com awsstatic.com aws.amazon.com"),
    ("CloudFront", "cloud", "cloudfront.net"),
    ("Cloudflare", "cloud", "cloudflare.com cloudflareinsights.com cloudflare.net"),
    ("Azure", "cloud", "azure.com azureedge.net azurewebsites.net windows.net trafficmanager.net azurefd.net"),
    ("Akamai", "cloud", "akamai.com akamai.net akamaiedge.net akamaihd.net edgekey.net edgesuite.net akamaized.net akamaitechnologies.com"),
    ("Fastly", "cloud", "fastly.net fastly.com fastlylb.net"),
    ("jsDelivr", "cloud", "jsdelivr.net"),
    ("iCloud", "cloud", "icloud.com icloud-content.com"),
    ("Dropbox", "cloud", "dropbox.com dropboxstatic.com dropboxapi.com"),
    ("OneDrive", "cloud", "onedrive.com onedrive.live.com sharepoint.com"),
    ("Microsoft 365", "cloud", "office.com office365.com office.net microsoft365.com"),
    ("Microsoft", "system", "microsoft.com microsoftonline.com msftconnecttest.com msedge.net windows.com live.com msn.com msftncsi.com msauth.net"),
    ("Windows Update", "system", "windowsupdate.com update.microsoft.com delivery.mp.microsoft.com"),
    ("Apple", "system", "apple.com mzstatic.com aaplimg.com cdn-apple.com apple-dns.net"),
    ("Android", "system", "android.com"),
    ("Ubuntu", "system", "ubuntu.com canonical.com snapcraft.io"),
    ("Mozilla", "system", "mozilla.org mozilla.com mozilla.net firefox.com"),
    ("NTP", "system", "ntp.org time.windows.com time.apple.com time.google.com"),
    ("Google Analytics", "system", "google-analytics.com googletagmanager.com doubleclick.net googlesyndication.com googleadservices.com"),
    ("Sentry", "system", "sentry.io"),
    ("Certificate checks", "security", "digicert.com lencr.org letsencrypt.org pki.goog ocsp.apple.com crl.microsoft.com sectigo.com globalsign.com"),
    ("NordVPN", "security", "nordvpn.com"),
    ("ExpressVPN", "security", "expressvpn.com"),
    ("Surfshark", "security", "surfshark.com"),
    ("Proton", "security", "protonvpn.com proton.me protonmail.com"),
    ("Mullvad", "security", "mullvad.net"),
    ("GitHub", "devtools", "github.com githubusercontent.com githubassets.com github.io ghcr.io"),
    ("GitLab", "devtools", "gitlab.com"),
    ("Stack Overflow", "devtools", "stackoverflow.com stackexchange.com sstatic.net"),
    ("npm", "devtools", "npmjs.com npmjs.org"),
    ("PyPI", "devtools", "pypi.org pythonhosted.org python.org"),
    ("Docker", "devtools", "docker.com docker.io"),
    ("VS Code", "devtools", "visualstudio.com vscode.dev vscode-cdn.net"),
    ("Claude", "devtools", "anthropic.com claude.ai claude.com"),
    ("OpenAI", "devtools", "openai.com chatgpt.com oaistatic.com oaiusercontent.com"),
    ("Figma", "devtools", "figma.com"),
    ("Notion", "devtools", "notion.so notion.com"),
]
_DOMAINS = {d: (name, cat) for name, cat, ds in SERVICES for d in ds.split()}

_PORTS = {
    53: ("DNS", "dns"), 5353: ("mDNS", "local"), 5355: ("LLMNR", "local"),
    22: ("SSH", "devtools"), 21: ("FTP", "devtools"), 23: ("Telnet", "system"),
    25: ("Mail", "messaging"), 465: ("Mail", "messaging"), 587: ("Mail", "messaging"),
    110: ("Mail", "messaging"), 143: ("Mail", "messaging"), 993: ("Mail", "messaging"),
    995: ("Mail", "messaging"), 3306: ("MySQL", "database"), 5432: ("PostgreSQL", "database"),
    6379: ("Redis", "database"), 27017: ("MongoDB", "database"), 1433: ("SQL Server", "database"),
    3389: ("Remote Desktop", "system"), 5900: ("VNC", "system"), 67: ("DHCP", "system"),
    68: ("DHCP", "system"), 123: ("NTP", "system"), 161: ("SNMP", "system"),
    137: ("NetBIOS", "local"), 138: ("NetBIOS", "local"), 139: ("File sharing", "local"),
    445: ("File sharing", "local"), 1900: ("Device discovery", "local"),
    500: ("IPsec VPN", "security"), 4500: ("IPsec VPN", "security"),
    1194: ("OpenVPN", "security"), 51820: ("WireGuard", "security"),
}


@lru_cache(maxsize=8192)
def match_domain(host: str | None) -> tuple[str, str] | None:
    """Longest known suffix of host, as (service, category)."""
    if not host:
        return None
    parts = host.rstrip(".").lower().split(".")
    for i in range(len(parts)):
        hit = _DOMAINS.get(".".join(parts[i:]))
        if hit:
            return hit
    return None


def identify(pkt: dict, src_name: str | None, dst_name: str | None) -> tuple[str | None, str]:
    """Returns (service or None, category id)."""
    if pkt["transport"] == "ARP":
        return "ARP", "local"
    host = pkt["sni"] or pkt["http_host"]
    if pkt["dns_query"] and pkt["protocol"] == "DNS":
        hit = match_domain(pkt["dns_query"])
        return (hit[0] if hit else "DNS"), "dns"
    for name in (host, dst_name, src_name):
        hit = match_domain(name)
        if hit:
            return hit
    for port in (pkt["dst_port"], pkt["src_port"]):
        if port in _PORTS:
            return _PORTS[port]
    if host or dst_name or src_name:
        return host or dst_name or src_name, "browsing"
    if is_group(pkt["dst_ip"]) or (is_local(pkt["src_ip"]) and is_local(pkt["dst_ip"])):
        return None, "local"
    if pkt["transport"] in ("ICMP", "ICMPv6", "IGMP"):
        return None, "system"
    if pkt["protocol"] in ("HTTP", "HTTPS", "QUIC"):
        return None, "browsing"
    return None, "other"
