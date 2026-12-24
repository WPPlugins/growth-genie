<?php
/**
 * Request lifecycle and bounded transport.
 *
 * @package GrowthGenie
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** One original request, one in-memory event, no persistent queue or delivery log. */
final class GGAT_Plugin {
	const PROXIES  = 'ggat_trusted_proxies';
	const ENDPOINT = 'https://auth.growthgenie.so/v1/ai-traffic/events';
	/**
	 * At most one transient event and site-bound credential.
	 *
	 * @var array|null
	 */
	private static $pending;

	/**
	 * Capture after WordPress resolves request context, before template redirects. A catalog crawler's request is captured
	 * at the end of `init` instead: wp-admin, admin-ajax, the REST API, wp-login.php and xmlrpc.php never reach `wp`, and
	 * since catalog ai-traffic/3 the receiver counts those requests (most are scanners wearing a crawler's name).
	 */
	public static function boot() {
		add_action( 'init', array( __CLASS__, 'capture_agent' ), PHP_INT_MAX );
		add_action( 'wp', array( __CLASS__, 'capture' ) );
		add_action( GGAT_DNS::REFRESH, array( 'GGAT_DNS', 'refresh' ) );
		add_action( GGAT_DNS::LOOKUP, array( 'GGAT_DNS', 'refresh' ) );
		add_action( 'shutdown', array( __CLASS__, 'schedule_flush' ), PHP_INT_MAX );
	}

	/** Clear endpoint refresh work; preserve settings until uninstall. */
	public static function deactivate() {
		self::$pending = null;
		GGAT_DNS::clear();
		remove_action( 'init', array( __CLASS__, 'capture_agent' ), PHP_INT_MAX );
		remove_action( 'wp', array( __CLASS__, 'capture' ) );
		remove_action( 'shutdown', array( __CLASS__, 'schedule_flush' ), PHP_INT_MAX );
	}

	/**
	 * One header-like server variable, unslashed and sanitized. Each is validated again before use
	 * (user agent, IP addresses, referrer host, method).
	 *
	 * @param string $name Whitelisted server variable name.
	 */
	private static function server( $name ) {
		return isset( $_SERVER[ $name ] ) && is_string( $_SERVER[ $name ] ) ? sanitize_text_field( wp_unslash( $_SERVER[ $name ] ) ) : '';
	}

	/**
	 * The request target, sanitized as a URL. sanitize_url() removes characters a URL can't hold (such as < > and
	 * quotes) and keeps percent-escapes, which sanitize_text_field() would strip, changing the page path.
	 * GGAT_Metadata::path() then validates it and drops the query.
	 */
	private static function request_uri() {
		return isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? sanitize_url( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
	}

	/** At `init`: only a catalog crawler's request, in any context. */
	public static function capture_agent() {
		if ( GGAT_Metadata::agent( self::server( 'HTTP_USER_AGENT' ), self::server( 'REQUEST_METHOD' ) ) ) {
			self::capture();
		}
	}

	/** Drop excluded/noncandidate requests before decrypting a credential. A crawler is checked first: admin, AJAX and REST don't exclude it. */
	public static function capture() {
		if ( null !== self::$pending || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		if ( ! GGAT_Metadata::agent( self::server( 'HTTP_USER_AGENT' ), self::server( 'REQUEST_METHOD' ) ) && ( is_admin() || wp_doing_ajax() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || isset( $_GET['rest_route'] ) || is_preview() ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Exclusion only.
			return;
		}
		$method = self::server( 'REQUEST_METHOD' );
		$path   = GGAT_Metadata::path( self::request_uri() );
		$ua     = self::server( 'HTTP_USER_AGENT' );
		$ref    = GGAT_Metadata::referrer( self::server( 'HTTP_REFERER' ) );
		$host   = GGAT_Metadata::hostname( wp_parse_url( home_url(), PHP_URL_HOST ) );
		if ( null === $path || null === $host || ! GGAT_Metadata::clean( $ua, 512 ) || '' === trim( $ua ) || ! GGAT_Metadata::candidate( $ua, $ref, $path, $method ) ) {
			return;
		}
		// Match A0's case-insensitive substring rules, only for the referral branch.
		$purpose = strtolower( self::server( 'HTTP_PURPOSE' ) . ' ' . self::server( 'HTTP_SEC_PURPOSE' ) . ' ' . self::server( 'HTTP_X_PURPOSE' ) );
		if ( ( false !== strpos( $purpose, 'prefetch' ) || false !== strpos( $purpose, 'preview' ) ) && ! GGAT_Metadata::candidate( $ua, null, $path, $method ) ) {
			return;
		}
		$key = GGAT_Secret::load();
		if ( null === $key ) {
			return;
		}
		$proxies = get_option( self::PROXIES, array() );
		$proxies = is_array( $proxies ) ? array_slice( $proxies, 0, 32 ) : array();
		// Redact A0's standard sensitive prefixes before capturing the path.
		if ( preg_match( '~^/(?:account|reset-password|password-reset|verify-email)(?:/|$)~i', rawurldecode( $path ) ) ) {
			$path = '/[redacted]';
		}
		self::$pending = array(
			'key'   => $key,
			'event' => array(
				'schema_version' => 1,
				'event_id'       => wp_generate_uuid4(),
				'occurred_at'    => gmdate( 'Y-m-d\TH:i:s\Z' ),
				'hostname'       => $host,
				'path'           => $path,
				'method'         => $method,
				'status_code'    => null,
				'user_agent'     => $ua,
				'client_ip'      => GGAT_Metadata::client_ip( self::server( 'REMOTE_ADDR' ), self::server( 'HTTP_X_FORWARDED_FOR' ), $proxies ),
				'referrer'       => $ref,
				'country'        => null,
				'content_type'   => null,
			),
		);
	}

	/** HTTPS only, never credentials in URLs; endpoint customization is server-side only. */
	public static function endpoint() {
		$url   = apply_filters( 'ggat_endpoint', self::ENDPOINT );
		$parts = is_string( $url ) ? wp_parse_url( $url ) : false;
		if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? '' ) || empty( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['query'] ) || isset( $parts['fragment'] ) ) {
			return null;
		}
		return $url;
	}

	/**
	 * Send after every other shutdown action. A bounded attempt, never response
	 * finishing: later shutdown callbacks and destructors may still print output.
	 */
	public static function schedule_flush() {
		if ( null !== self::$pending ) {
			register_shutdown_function( array( __CLASS__, 'flush' ) );
		}
	}

	/** Detected capability, also used by the admin disclosure. */
	public static function delivery_mode() {
		if ( ! function_exists( 'curl_version' ) || ! defined( 'CURLOPT_RESOLVE' ) || curl_version()['version_number'] < 0x073b00 ) {
			return 'unsupported';
		}
		if ( 'fpm-fcgi' === PHP_SAPI && function_exists( 'fastcgi_finish_request' ) ) {
			return 'fpm';
		}
		if ( 'litespeed' === PHP_SAPI && function_exists( 'litespeed_finish_request' ) ) {
			return 'lsapi';
		}
		return 'apache2handler' === PHP_SAPI ? 'apache' : 'unsupported';
	}

	/**
	 * WordPress's own proxy decision, shared by delivery and the admin disclosure.
	 * Bypass comes from WP_PROXY_BYPASS_HOSTS, localhost, the site's own host or the
	 * pre_http_send_through_proxy filter.
	 *
	 * @param string $url Endpoint URL.
	 */
	public static function proxied( $url ) {
		$proxy = new WP_HTTP_Proxy();
		return $proxy->is_enabled() && $proxy->send_through_proxy( $url );
	}

	/**
	 * Capture response observations, serialize once and release the static buffer.
	 */
	public static function flush() {
		$pending       = self::$pending;
		self::$pending = null;
		if ( null === $pending || 'unsupported' === self::delivery_mode() ) {
			return;
		}
		$code                            = headers_sent() ? http_response_code() : null;
		$pending['event']['status_code'] = is_int( $code ) && $code >= 100 && $code <= 599 ? $code : null;
		foreach ( headers_sent() ? headers_list() : array() as $header ) {
			if ( 0 === stripos( $header, 'Content-Type:' ) ) {
				$mime = strtolower( trim( explode( ';', substr( $header, 13 ), 2 )[0] ) );
				if ( strlen( $mime ) <= 128 && preg_match( '~^[\w!#$&^_.+-]+/[\w!#$&^_.+-]+$~D', $mime ) ) {
					$pending['event']['content_type'] = $mime;
				}
			}
		}
		$event = wp_json_encode( $pending['event'], JSON_UNESCAPED_SLASHES );
		$url   = self::endpoint();
		if ( false === $event || strlen( $event ) > 8192 || null === $url ) {
			return;
		}
		self::deliver( $url, '[' . $event . ']', $pending['key'], 100 );
	}

	/**
	 * One attempt, bounded by cURL rather than WordPress's one-second timeout clamp.
	 *
	 * @param string $url HTTPS receiver URL.
	 * @param string $body Serialized v1 array.
	 * @param string $key Complete ingest credential.
	 */
	private static function deliver( $url, $body, $key ) {
		$budget = 100;
		if ( ! function_exists( 'curl_version' ) || ! defined( 'CURLOPT_RESOLVE' ) || curl_version()['version_number'] < 0x073b00 ) {
			return;
		}
		$deadline  = hrtime( true ) + $budget * 1000000;
		$addresses = GGAT_DNS::addresses( $url );
		if ( empty( $addresses ) ) {
			do_action( 'ggat_delivery_skipped', 'endpoint_cache_unavailable' );
			return;
		}
		$parts = wp_parse_url( $url );
		if ( self::proxied( $url ) ) {
			// A proxy could resolve either itself or our endpoint during this request.
			return;
		}
		$host          = $parts['host'];
		$port          = $parts['port'] ?? 443;
		$handle_sent   = null;
		$transport     = null;
		$identity      = wp_generate_uuid4();
		$bound         = static function ( $handle ) use ( $host, $port, $addresses, $deadline, &$handle_sent ) {
			$handle_sent = $handle;
			$remaining   = (int) floor( ( $deadline - hrtime( true ) ) / 1000000 );
			if ( $remaining < 1 ) {
				throw new \WpOrg\Requests\Exception( 'Delivery deadline elapsed.', 'ggat_deadline' );
			}
			$ips = array_map(
				static function ( $ip ) {
					return false !== strpos( $ip, ':' ) ? '[' . $ip . ']' : $ip;
				},
				$addresses
			);
			// phpcs:disable WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Requests must use cached addresses and a shared millisecond deadline.
			curl_setopt( $handle, CURLOPT_RESOLVE, array( $host . ':' . $port . ':' . implode( ',', $ips ) ) );
			curl_setopt( $handle, CURLOPT_PROXY, '' );
			curl_setopt( $handle, CURLOPT_FRESH_CONNECT, true );
			curl_setopt( $handle, CURLOPT_NOSIGNAL, true );
			curl_setopt( $handle, CURLOPT_CONNECTTIMEOUT_MS, min( 100, $remaining ) );
			curl_setopt( $handle, CURLOPT_TIMEOUT_MS, $remaining );
			curl_setopt( $handle, CURLOPT_ACCEPT_ENCODING, null );
			curl_setopt( $handle, CURLOPT_HTTP_CONTENT_DECODING, false );
			// phpcs:enable WordPress.WP.AlternativeFunctions.curl_curl_setopt
		};
		$reject_stream = static function () {
			throw new \WpOrg\Requests\Exception( 'Unsupported delivery transport.', 'ggat_transport' );
		};
		$no_replay     = static function () use ( &$handle_sent ) {
			// This callback belongs ONLY to this invocation's Requests hooks object.
			// phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_errno -- Stop Requests' internal replay before it can happen.
			if ( self::valid_handle( $handle_sent ) && 0 !== curl_errno( $handle_sent ) ) {
				throw new \WpOrg\Requests\Exception( 'Delivery failed; no replay.', 'ggat_no_replay' );
			}
		};
		$attach        = static function ( &$request_url, &$headers, &$data, &$type, &$options ) use ( $identity, $bound, $reject_stream, $no_replay, &$attach, &$transport ) {
			if ( $identity !== ( $headers['X-GGAT-Invocation'] ?? null ) ) { // phpcs:ignore WordPress.PHP.YodaConditions.NotYoda -- Compare the per-invocation token.
				return;
			}
			// WP replaces the public args' hooks. Attach to its per-invocation object
			// instead. The identity is internal and is removed before transmission.
			remove_action( 'requests-requests.before_request', $attach, PHP_INT_MAX );
			unset( $headers['X-GGAT-Invocation'] );
			// Our own cURL transport, held until cleanup (see finally).
			$transport            = new \WpOrg\Requests\Transport\Curl();
			$options['transport'] = $transport;
			$options['hooks']->register( 'curl.before_send', $bound, PHP_INT_MAX );
			$options['hooks']->register( 'curl.after_send', $no_replay );
			$options['hooks']->register( 'fsockopen.before_request', $reject_stream );
		};
		add_action( 'requests-requests.before_request', $attach, PHP_INT_MAX, 5 );
		try {
			wp_remote_post(
				$url,
				array(
					'headers'             => array(
						'Content-Type'      => 'application/json',
						'X-API-Key'         => $key,
						'X-GGAT-Invocation' => $identity,
					),
					'body'                => $body,
					'timeout'             => $budget / 1000,
					'redirection'         => 0,
					'sslverify'           => true,
					'blocking'            => true,
					'limit_response_size' => 1,
					'compress'            => false,
					'decompress'          => false,
					'cookies'             => array(),
					'data_format'         => 'body',
				)
			);
		} finally {
			// Always remove the bridge, even if a third-party error handler throws.
			remove_action( 'requests-requests.before_request', $attach, PHP_INT_MAX );
			// A failed transfer skips Requests' own callback reset, so the handle's
			// callbacks can be the last reference to the transport. Dropping them would
			// run its destructor, and PHP 7's curl_close() would free the handle inside
			// curl_setopt(). $transport keeps it alive until both resets are done.
			if ( self::valid_handle( $handle_sent ) ) {
				// phpcs:disable WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Break Requests' callback cycles on failed transfers too.
				curl_setopt( $handle_sent, CURLOPT_HEADERFUNCTION, null );
				curl_setopt( $handle_sent, CURLOPT_WRITEFUNCTION, null );
				// phpcs:enable WordPress.WP.AlternativeFunctions.curl_curl_setopt
			}
			// Destroy it here, while PHP can still run its destructor. $attach refers to
			// itself, so leaving it to that cycle would defer the destructor past
			// executor shutdown when delivery runs during shutdown (a fatal error).
			$transport = null;
		}
	}

	/**
	 * PHP 7 closed resources must never reach a cURL function.
	 *
	 * @param mixed $handle Captured Requests handle.
	 */
	private static function valid_handle( $handle ) {
		return ( is_resource( $handle ) && 'curl' === get_resource_type( $handle ) ) || $handle instanceof \CurlHandle;
	}
}
