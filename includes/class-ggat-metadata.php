<?php
/**
 * Bounded, local A0 candidate gate and proxy extraction.
 *
 * @package GrowthGenie
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** These are candidates only; the receiver owns all classification and verification. */
final class GGAT_Metadata {
	const CATALOG_VERSION = 'ai-traffic/3';
	const AGENTS          = array( 'ChatGPT-User', 'OAI-SearchBot', 'GPTBot', 'Claude-User', 'Claude-SearchBot', 'ClaudeBot', 'Perplexity-User', 'PerplexityBot', 'DuckAssistBot', 'MistralAI-User', 'MistralAI-Index', 'MistralAI-Training', 'Meta-ExternalFetcher', 'Meta-WebIndexer', 'Meta-ExternalAgent', 'facebookexternalhit', 'CCBot', 'GrowthGenieBot/1.0', 'OpenCode-User', 'opencode', 'Google-Gemini-CLI', 'Aider' );
	const REFERRERS       = array( 'chatgpt.com', 'chat.openai.com', 'perplexity.ai', 'claude.ai', 'gemini.google.com', 'copilot.microsoft.com', 'you.com', 'phind.com', 'meta.ai', 'grok.com', 'chat.mistral.ai', 'chat.deepseek.com', 'poe.com' );

	/**
	 * Reject invalid UTF-8, controls, formatting controls and backslashes.
	 *
	 * @param mixed $value Observed request value.
	 * @param int   $max Maximum byte length.
	 */
	public static function clean( $value, $max ) {
		return is_string( $value ) && strlen( $value ) <= $max && 0 === preg_match( '/[\p{Cc}\p{Cf}\\\\]/u', $value );
	}

	/**
	 * Normalize before any in-memory capture, never retain a query or fragment.
	 *
	 * @param string $uri Original request target.
	 */
	public static function path( $uri ) {
		if ( ! is_string( $uri ) || strlen( $uri ) > 16384 ) {
			return null;
		}
		$path    = preg_split( '/[?#]/', $uri, 2 )[0];
		$decoded = rawurldecode( $path );
		if ( ! self::clean( $path, 2048 ) || ! self::clean( $decoded, 8192 ) || '/' !== substr( $path, 0, 1 ) || '//' === substr( $decoded, 0, 2 ) || preg_match( '/%(?![a-f0-9]{2})/i', $path ) || preg_match( '~(?:^|/)\.{1,2}(?:/|$)~', $decoded ) ) {
			return null;
		}
		return $path;
	}

	/**
	 * Match A0's literal token boundary rules, including the explicitly excluded ads bot.
	 *
	 * @param string $ua Bounded user agent.
	 * @param string $token Reviewed literal catalog token.
	 */
	private static function token( $ua, $token ) {
		return 1 === preg_match( '~(?:^|[\s;(])' . preg_quote( $token, '~' ) . '(?=$|[\s;)/])~i', $ua );
	}

	/**
	 * Referrals must come from the original HTTP_REFERER, reduced to a host.
	 *
	 * @param string $raw Original HTTP_REFERER.
	 */
	public static function referrer( $raw ) {
		if ( ! self::clean( $raw, 8192 ) ) {
			return null;
		}
		$parts = wp_parse_url( $raw );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || ! in_array( strtolower( $parts['scheme'] ?? '' ), array( 'http', 'https' ), true ) || isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return null;
		}
		return self::hostname( $parts['host'] );
	}

	/**
	 * WordPress's configured site supplies the host, never the public Host header.
	 *
	 * @param string $host Configured or parsed hostname.
	 */
	public static function hostname( $host ) {
		if ( ! is_string( $host ) ) {
			return null;
		}
		$host = strtolower( rtrim( $host, '.' ) );
		if ( strlen( $host ) > 253 || ! preg_match( '/^[a-z0-9.-]+$/D', $host ) ) {
			return null;
		}
		foreach ( explode( '.', $host ) as $label ) {
			if ( ! preg_match( '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $label ) ) {
				return null;
			}
		}
		return $host;
	}

	/**
	 * A lightweight mirror of A0. A GET or HEAD that names a catalog AI crawler is a candidate on any path: since catalog
	 * ai-traffic/3 the receiver counts a crawler's files and calls scanners probing wp-login.php, xmlrpc.php or /.env fake
	 * bots. Referrals keep A0's exclusions plus WordPress's private routes.
	 *
	 * @param string      $ua Bounded user agent.
	 * @param string|null $referrer Referrer hostname.
	 * @param string      $path Normalized path.
	 * @param string      $method Observed HTTP method.
	 */
	public static function candidate( $ua, $referrer, $path, $method ) {
		if ( self::token( $ua, 'OAI-AdsBot' ) ) {
			return false;
		}
		if ( self::agent( $ua, $method ) ) {
			return true;
		}
		$decoded = strtolower( rawurldecode( $path ) );
		if ( preg_match( '~^/(?:api|_next|_nuxt|_astro|_vercel|_framework|cdn-cgi|wp-json|wp-admin|graphql)(?:/|$)|^/wp-(?:login|signup|activate|cron|comments-post)\.php(?:/|$)|\.(?:avif|bmp|css|csv|eot|gif|ico|jpe?g|js|json|map|mjs|mp[34]|ogg|otf|pdf|png|svg|ttf|webm|webp|woff2?|zip)$~i', $decoded ) ) {
			return false;
		}
		if ( 'GET' === $method && $referrer ) {
			foreach ( self::REFERRERS as $host ) {
				if ( $host === $referrer || substr( $referrer, -strlen( '.' . $host ) ) === '.' . $host ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * A GET or HEAD naming an included catalog AI crawler (never the excluded ads bot): sent on any path.
	 *
	 * @param string $ua Bounded user agent.
	 * @param string $method Observed HTTP method.
	 */
	public static function agent( $ua, $method ) {
		if ( ! in_array( $method, array( 'GET', 'HEAD' ), true ) || ! is_string( $ua ) || self::token( $ua, 'OAI-AdsBot' ) ) {
			return false;
		}
		foreach ( self::AGENTS as $agent ) {
			if ( self::token( $ua, $agent ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Validate literal IPv4/IPv6 CIDRs (including host addresses).
	 *
	 * @param string $raw Configured proxy CIDR.
	 */
	public static function cidr( $raw ) {
		$parts = explode( '/', $raw );
		$ip    = filter_var( $parts[0], FILTER_VALIDATE_IP );
		if ( ! $ip || count( $parts ) > 2 ) {
			return false;
		}
		$bits = strlen( inet_pton( $ip ) ) * 8;
		return 1 === count( $parts ) || ( ctype_digit( $parts[1] ) && (int) $parts[1] <= $bits );
	}

	/**
	 * Compare binary addresses so IPv6 and IPv4 cannot cross-match.
	 *
	 * @param string   $ip Validated IP address.
	 * @param string[] $cidrs Administrator-configured proxy networks.
	 */
	private static function trusted( $ip, $cidrs ) {
		$address = inet_pton( $ip );
		foreach ( $cidrs as $cidr ) {
			if ( ! self::cidr( $cidr ) ) {
				continue;
			}
			$parts   = explode( '/', $cidr );
			$network = inet_pton( $parts[0] );
			$bits    = isset( $parts[1] ) ? (int) $parts[1] : strlen( $network ) * 8;
			$bytes   = intdiv( $bits, 8 );
			$remain  = $bits % 8;
			if ( strlen( $address ) === strlen( $network ) && substr( $address, 0, $bytes ) === substr( $network, 0, $bytes ) && ( 0 === $remain || ( ord( $address[ $bytes ] ) & ( 255 << ( 8 - $remain ) ) ) === ( ord( $network[ $bytes ] ) & ( 255 << ( 8 - $remain ) ) ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Walk XFF right to left only behind a configured trusted peer. Invalid chains fail closed.
	 *
	 * @param string   $peer Original REMOTE_ADDR.
	 * @param string   $xff Original X-Forwarded-For.
	 * @param string[] $cidrs Administrator-configured proxy networks.
	 */
	public static function client_ip( $peer, $xff, $cidrs ) {
		if ( ! filter_var( $peer, FILTER_VALIDATE_IP ) ) {
			return null;
		}
		if ( ! self::trusted( $peer, $cidrs ) || '' === $xff ) {
			return $peer;
		}
		if ( ! self::clean( $xff, 1024 ) ) {
			return null;
		}
		$chain = array_map( 'trim', explode( ',', $xff ) );
		if ( count( $chain ) > 16 ) {
			return null;
		}
		foreach ( $chain as $ip ) {
			if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
				return null;
			}
		}
		$current = $peer;
		foreach ( array_reverse( $chain ) as $ip ) {
			if ( ! self::trusted( $current, $cidrs ) ) {
				break;
			}
			$current = $ip;
		}
		return $current;
	}
}
