=== Growth Genie ===
Contributors: spiralsols
Tags: ai, ai crawlers, analytics, bots, traffic
Requires at least: 6.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 0.1.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Tracks AI traffic: reports AI crawler fetches and AI-referred visits on your WordPress site to Growth Genie. Cached and CDN requests aren't seen.

== Description ==

This plugin reports AI traffic on your WordPress site to [Growth Genie](https://growthgenie.so/): each time an AI crawler or AI assistant fetches one of your pages, and each time a person arrives from an AI assistant such as ChatGPT, Claude or Perplexity. Growth Genie then shows you which pages AI tools read and which ones send you visitors.

You need a Growth Genie account and a key for this site. Growth Genie is a paid service with a 7-day trial; see https://growthgenie.so/. The plugin contacts nothing, not even DNS, until an administrator saves a key. Nothing in the plugin is locked or limited. On Growth Genie's side, every plan counts up to 20,000 AI requests per site per day (UTC); past that, Growth Genie stops counting until the next day.

**Coverage is partial.** The plugin only sees requests that run WordPress. Pages served from a page cache or a CDN, static files, and anything else answered before WordPress loads are invisible to it. robots.txt, sitemaps and feeds are seen only when WordPress itself serves them. If you need every request, connect your CDN (for example Cloudflare) to Growth Genie instead.

**Delivery is best effort.** Each matching request makes one attempt to send one event, with no retries and no saved queue. A timeout, an outage, a PHP crash or a deactivated plugin can lose an event, so the counts are a lower bound, never a complete total.

What the plugin does:

* Checks each request against Growth Genie's list of AI agents (for example GPTBot, ChatGPT-User, ClaudeBot and PerplexityBot) and AI referrers (for example chatgpt.com, claude.ai and perplexity.ai). Ordinary visits do no network work at all.
* Sends a listed AI agent's request on any path WordPress handles, including the admin area, login, xmlrpc.php, the REST API, AJAX and files. Growth Genie counts the files AI crawlers fetch, and flags scanners that borrow an AI crawler's name to probe login and admin pages.
* For visits from AI referrers, skips the admin area, the REST API, AJAX, login, previews and asset files, and skips browser prefetch and preview requests. A person is never reported from the admin area.
* Never runs for WP-Cron or WP-CLI.
* Sends one small event per matching request to Growth Genie over verified HTTPS. Growth Genie checks and classifies it there.
* Never sets cookies, never adds scripts to your pages and never stores visitor data in your database.

Sending adds at most about 100 ms, at the end of the request, and only to AI requests. Ordinary visitors see no change.

Tested with WordPress 6.8.3 and 7.2.0: PHP 7.4 and 8.3 on Apache, PHP 8.3 on nginx with PHP-FPM, and PHP 8.2 on OpenLiteSpeed. Other hosts, caches and plugins can behave differently.

== Installation ==

1. In WordPress, open Plugins → Add Plugin, search for "Growth Genie", click Install Now, then Activate.
2. In Growth Genie, open AI traffic, choose Connect your site, then WordPress, and create a key for this site's exact hostname. A Manual setup key for the site works too. A Vercel key does not.
3. In WordPress, open Settings → Growth Genie, paste the key into "New ingest key" and click Save settings.
4. Leave "Trusted proxy CIDRs" empty unless your site sits behind a proxy or load balancer that overwrites X-Forwarded-For (see the FAQ).

Saving the key is what turns the plugin on. It queues a lookup of Growth Genie's server address in WP-Cron, and the settings page shows when it has run. Sending starts once the lookup succeeds.

On a multisite network, activate the plugin network-wide or per site, then save a separate key on each site. Sites never share a key or fall back to the main site's key.

== Frequently Asked Questions ==

= Why are some AI visits missing? =

The plugin only sees requests that reach WordPress. A page cache, a CDN or the web server can answer a request before WordPress runs, and then the plugin never sees it. Sending is also best effort: one attempt, no retries. For complete numbers, connect your CDN to Growth Genie.

= What does the plugin send, and when? =

Only after a key is saved, and only for requests from a listed AI agent or front-end visits from a listed AI referrer. See "External services" below for every field and what Growth Genie keeps.

= Does it cost anything? =

The plugin is free and has no locked features. Growth Genie itself is a paid service with a 7-day trial. Every plan counts up to 20,000 AI requests per site per day (UTC). Past that, Growth Genie stops counting until the next day; the plugin keeps working the same way.

= Does it slow down my site? =

Ordinary visits do no network work. For AI requests only, one bounded attempt at the end of the request adds up to about 100 ms. Neither visitor requests nor admin requests ever wait for a DNS lookup.

= How is my key stored? =

Encrypted with AES-256-GCM, using a key derived from your site's auth salt and blog ID, in a non-autoloaded option for that site. The settings page never shows it again, and it never appears in HTML, URLs or the REST API. If you change your salts, paste the key again. Administrators, other plugins and anyone with your database and salts are inside WordPress's trust boundary, so encryption can't protect the key from a compromised site. Revoke it in Growth Genie if you think it leaked.

= My host disables WP-Cron (DISABLE_WP_CRON). Will it work? =

Once a key is saved, the plugin refreshes Growth Genie's server address every hour in WP-Cron and only ever uses an address from the last hour. With DISABLE_WP_CRON set, you need an external cron runner, such as a system cron job that requests wp-cron.php or runs `wp cron event run --due-now`. Without one, sending stops an hour after the last successful lookup. Refresh now on the settings page asks your browser to run wp-cron.php once, which needs JavaScript and a host that allows wp-cron.php requests.

= Does it work behind a proxy, load balancer or Cloudflare? =

By default the visitor's IP address is REMOTE_ADDR, and X-Forwarded-For, Forwarded, CF-Connecting-IP and country headers are ignored. If your proxy overwrites X-Forwarded-For, list its address ranges under "Trusted proxy CIDRs" (up to 32), and the plugin walks the chain from right to left. Make sure your web server doesn't rewrite REMOTE_ADDR from untrusted headers (for example Apache mod_remoteip or nginx real_ip). Country is always sent as unknown.

If WordPress sends its own outgoing requests through an HTTP proxy (WP_PROXY_HOST and WP_PROXY_PORT), the plugin skips sending, unless the proxy is bypassed for auth.growthgenie.so, for example through WP_PROXY_BYPASS_HOSTS. The settings page says which case applies.

= Which hostname does it report? =

The host of your site's home URL (Settings → General), never the request's Host header. For an internationalised domain, create the Growth Genie key for its ASCII form (xn--…).

= What does it need from my server? =

PHP 7.4 or newer with OpenSSL, cURL 7.59 or newer, and Apache with mod_php, PHP-FPM or LiteSpeed (LSAPI). On anything else the settings page says "Reporting unavailable" and the plugin sends nothing.

= Do I need to tell my visitors? =

For AI-referred visits the plugin sends the visitor's IP address and browser user agent to Growth Genie. Growth Genie uses them to classify the visit and doesn't store them, but they still leave your site, so mention Growth Genie in your privacy policy and make sure you're allowed to share this data where you operate.

= How does it decide what counts as AI traffic? =

The list of AI agents and AI referrers is built into the plugin and matches Growth Genie's list ai-traffic/3. Growth Genie makes the final decision, including whether a crawler is genuine. A new AI agent needs a plugin update. The plugin never downloads code or lists.

= How is sending kept short and safe? =

One request through WordPress's HTTP API (wp_remote_post) with certificate verification, no redirects, no retries and no response decoding. Per-request cURL limits give the whole attempt one 100 ms deadline. The connection uses the address cached from the last WP-Cron lookup, while TLS still checks the hostname, so no DNS lookup can happen inside that deadline. These limits apply only to the plugin's own request.

= Can I change where events are sent? =

Not from the admin. For testing, PHP code can return another HTTPS URL from the `ggat_endpoint` filter. Never point it at a host you don't trust with your key.

= How do I remove it? =

Deactivating stops sending and clears the scheduled lookups but keeps your settings. Deleting the plugin removes all of its options and schedules on every site. Revoke the key in Growth Genie as well.

== External services ==

This plugin connects to Growth Genie (https://growthgenie.so/), a paid service that shows how AI assistants find and send people to your site. It needs a Growth Genie account, and the connection is what the plugin is for: it reports AI traffic on your site to your Growth Genie account, where it is classified and shown to you.

Where: an HTTPS POST to https://auth.growthgenie.so/v1/ai-traffic/events.

When: only after an administrator saves a Growth Genie key, and then only for requests from a listed AI agent (on any path WordPress handles, including the admin area, login, the REST API and files) or front-end visits from a listed AI referrer. Each matching request sends one event. Ordinary visits send nothing. Before a key is saved the plugin makes no request and no DNS lookup at all, including on activation and when the settings page loads.

What each event contains:

* your Growth Genie key, in the X-API-Key header
* a random event ID and the time of the request (UTC)
* your site's hostname, and the requested path without its query string or fragment
* the request method (GET or HEAD), and the response status code and content type when WordPress has sent them
* the visitor's user agent and IP address
* the hostname of the referring page, when the request has one
* country, always sent as unknown (the plugin does no geolocation)

Paths under /account, /reset-password, /password-reset and /verify-email are sent as /[redacted]. No cookies, page content, form data, query strings or other headers are sent.

What Growth Genie keeps: the path, the time, the method, the status code, which AI agent or AI assistant it was, whether the request came from that provider's published IP addresses, and, for visits referred by an AI assistant, the referring hostname. It uses the IP address and user agent only while processing the event, to identify the agent and check it against the provider's published IP ranges. It does not store the IP address or the user agent.

After a key is saved, the plugin also looks up the IP addresses of auth.growthgenie.so through your server's own DNS resolver, hourly in WP-Cron. That lookup sends nothing to Growth Genie.

Growth Genie terms of service: https://growthgenie.so/terms/
Growth Genie privacy policy: https://growthgenie.so/privacy/

== Changelog ==

= 0.1.0 =
* First release.
