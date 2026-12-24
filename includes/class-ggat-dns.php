<?php
/**
 * Background-only endpoint DNS; never resolve during visitor or admin requests.
 *
 * @package GrowthGenie
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Only endpoint addresses and expiry are persisted, never visitor information. */
final class GGAT_DNS {
	const OPTION  = 'ggat_endpoint_addresses';
	const REFRESH = 'ggat_refresh_endpoint';
	const LOOKUP  = 'ggat_lookup_endpoint';
	const STATUS  = 'ggat_endpoint_lookup';

	/** Keep one hourly refresh, with no synchronous cron spawn during delivery. */
	public static function schedule() {
		if ( ! wp_next_scheduled( self::REFRESH ) ) {
			wp_schedule_event( time() + 60, 'hourly', self::REFRESH );
		}
	}

	/**
	 * Queue one deduplicated WP-Cron lookup. No DNS, HTTP or cron spawn happens here,
	 * so admin requests stay fast even when the resolver never answers.
	 * Saving a key is the consent: without a readable key nothing is queued.
	 */
	public static function request_refresh() {
		if ( null === GGAT_Secret::load() ) {
			self::clear();
			return false;
		}
		self::schedule();
		$queued = wp_next_scheduled( self::LOOKUP ) || true === wp_schedule_single_event( time(), self::LOOKUP, array(), true );
		self::status( $queued ? 'pending' : 'failed' );
		return $queued;
	}

	/**
	 * Store only lookup state, endpoint and time; no resolver errors or credentials.
	 *
	 * @param string $state Pending, failed or ok.
	 */
	private static function status( $state ) {
		update_option(
			self::STATUS,
			array(
				'state' => $state,
				'time'  => time(),
				'host'  => wp_parse_url( GGAT_Plugin::endpoint() ?? '', PHP_URL_HOST ),
			),
			false
		);
	}

	/**
	 * Remove both background jobs, and optionally their per-site cache/status.
	 *
	 * @param bool $remove Also remove persisted cache/status.
	 */
	public static function clear( $remove = false ) {
		wp_clear_scheduled_hook( self::REFRESH );
		wp_clear_scheduled_hook( self::LOOKUP );
		if ( $remove ) {
			delete_option( self::OPTION );
			delete_option( self::STATUS );
		}
	}

	/** WP-Cron / CLI only. System resolution is confined to a background worker. */
	public static function refresh() {
		if ( ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) && 'cli' !== PHP_SAPI ) {
			return;
		}
		// No key, no lookup: a job left from an earlier key (removed, or unreadable after a salt change) unschedules itself.
		if ( null === GGAT_Secret::load() ) {
			self::clear();
			return;
		}
		self::schedule();
		$url = GGAT_Plugin::endpoint();
		if ( null === $url ) {
			self::status( 'failed' );
			return;
		}
		$host = trim( wp_parse_url( $url, PHP_URL_HOST ), '[]' );
		$ips  = array();
		if ( filter_var( $host, FILTER_VALIDATE_IP ) ) {
			$ips[] = $host;
		} else {
			// gethostbynamel honors /etc/hosts as well as DNS. AAAA supports IPv6.
			$ips = gethostbynamel( $host );
			$ips = is_array( $ips ) ? $ips : array();
			if ( function_exists( 'dns_get_record' ) ) {
				$records = dns_get_record( $host, DNS_AAAA );
				foreach ( is_array( $records ) ? $records : array() as $record ) {
					if ( isset( $record['ipv6'] ) ) {
						$ips[] = $record['ipv6'];
					}
				}
			}
		}
		$ips = array_values(
			array_unique(
				array_filter(
					$ips,
					static function ( $ip ) {
						return false !== filter_var( $ip, FILTER_VALIDATE_IP );
					}
				)
			)
		);
		// A failed lookup must neither erase nor extend the last good addresses.
		if ( empty( $ips ) ) {
			self::status( 'failed' );
			return;
		}
		update_option(
			self::OPTION,
			array(
				'host'    => $host,
				'ips'     => array_slice( $ips, 0, 8 ),
				'expires' => time() + HOUR_IN_SECONDS,
			),
			false
		);
		self::status( 'ok' );
	}

	/**
	 * Cache-only lookup, failing closed on missing, stale or endpoint-mismatched data.
	 *
	 * @param string $url Validated endpoint URL.
	 */
	public static function addresses( $url ) {
		$reason = self::cache_reason( $url );
		if ( '' !== $reason ) {
			self::schedule();
			return array();
		}
		return array_slice( get_option( self::OPTION )['ips'], 0, 8 );
	}

	/**
	 * Explain cache-only coverage without persisting a delivery log.
	 *
	 * @param string $url Validated endpoint URL.
	 */
	private static function cache_reason( $url ) {
		$cache = get_option( self::OPTION );
		if ( ! is_array( $cache ) ) {
			return __( 'Delivery skipped: endpoint address cache missing.', 'growth-genie' );
		}
		if ( ( $cache['host'] ?? null ) !== trim( wp_parse_url( $url, PHP_URL_HOST ), '[]' ) ) {
			return __( 'Delivery skipped: endpoint address cache belongs to another host.', 'growth-genie' );
		}
		if ( ( $cache['expires'] ?? 0 ) <= time() ) {
			return __( 'Delivery skipped: endpoint address cache stale.', 'growth-genie' );
		}
		if ( empty( $cache['ips'] ) ) {
			return __( 'Delivery skipped: endpoint DNS refresh returned no addresses.', 'growth-genie' );
		}
		if ( ( $cache['expires'] ?? 0 ) > time() + HOUR_IN_SECONDS || ! is_array( $cache['ips'] ) ) {
			return __( 'Delivery skipped: endpoint address cache invalid.', 'growth-genie' );
		}
		foreach ( array_slice( $cache['ips'], 0, 8 ) as $ip ) {
			if ( ! is_string( $ip ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
				return __( 'Delivery skipped: endpoint address cache invalid.', 'growth-genie' );
			}
		}
		return '';
	}

	/**
	 * Lookup state for the current endpoint host, or null when none is recorded.
	 *
	 * @param string $url Validated endpoint URL.
	 */
	public static function lookup_state( $url ) {
		$status = get_option( self::STATUS );
		if ( ! is_array( $status ) || ( $status['host'] ?? null ) !== wp_parse_url( $url, PHP_URL_HOST ) || ! isset( $status['state'], $status['time'] ) ) {
			return null;
		}
		return $status;
	}

	/**
	 * Coverage diagnostics, one sentence group per line, with no event or credential data.
	 *
	 * @return string[]
	 */
	public static function lines() {
		$url = GGAT_Plugin::endpoint();
		if ( null === $url ) {
			return array( __( 'Delivery skipped: invalid endpoint.', 'growth-genie' ) );
		}
		$reason  = self::cache_reason( $url );
		$cache   = get_option( self::OPTION );
		$expires = is_array( $cache ) && isset( $cache['expires'] ) && is_numeric( $cache['expires'] ) ? gmdate( 'Y-m-d H:i:s', (int) $cache['expires'] ) : null;
		if ( '' === $reason ) {
			/* translators: %s: UTC cache expiry date and time. */
			$lines = array( sprintf( __( 'Endpoint address cache ready until %s UTC. Visitor delivery uses only cached addresses and never resolves DNS.', 'growth-genie' ), $expires ) );
		} elseif ( null !== $expires ) {
			/* translators: 1: why delivery is skipped, 2: UTC cache expiry date and time. */
			$lines = array( sprintf( __( '%1$s Cache expiry: %2$s UTC. Expired addresses are never used.', 'growth-genie' ), $reason, $expires ) );
		} else {
			$lines = array( $reason );
		}
		$status = self::lookup_state( $url );
		$time   = null === $status ? '' : gmdate( 'Y-m-d H:i:s', (int) $status['time'] );
		if ( null === $status ) {
			$lines[] = __( 'Address lookup: none recorded for this endpoint.', 'growth-genie' );
		} elseif ( 'pending' === $status['state'] ) {
			/* translators: %s: UTC date and time the lookup was queued. */
			$lines[] = sprintf( __( 'Address lookup pending since %s UTC: queued for WP-Cron and not yet run. Queued work is not guaranteed to run.', 'growth-genie' ), $time );
		} elseif ( 'ok' === $status['state'] ) {
			/* translators: %s: UTC date and time of the successful lookup. */
			$lines[] = sprintf( __( 'Address lookup ok at %s UTC.', 'growth-genie' ), $time );
		} else {
			/* translators: %s: UTC date and time of the failed lookup. */
			$lines[] = sprintf( __( 'Address lookup failed at %s UTC. A failed lookup keeps the last good addresses until their own expiry and never extends it.', 'growth-genie' ), $time );
		}
		if ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) {
			// The constant only disables WordPress's own spawning; a system cron may still run wp-cron.php.
			$lines[] = __( 'WP-Cron is disabled on this site (DISABLE_WP_CRON), so WordPress never starts the hourly refresh itself. An external cron runner is required, for example a system cron job that requests wp-cron.php or runs "wp cron event run --due-now". This page cannot tell whether one is configured. Without one, delivery stops when the cache expires and stays stopped until a lookup succeeds.', 'growth-genie' );
		} else {
			$lines[] = __( 'Addresses refresh hourly through WP-Cron, which runs only when the site receives requests and WordPress can reach itself. If WP-Cron stops, delivery stops when the cache expires.', 'growth-genie' );
		}
		$lines[] = __( 'To recover, run WordPress cron externally, or use Refresh now: it queues a lookup and your browser then requests wp-cron.php to run it. If the lookup stays pending, wp-cron.php did not run (blocked by the host, or JavaScript is off); use an external cron runner. Saving settings also only queues a lookup. Neither admin request resolves DNS.', 'growth-genie' );
		return $lines;
	}

	/** All coverage diagnostics as one string. */
	public static function diagnostic() {
		return implode( ' ', self::lines() );
	}
}
