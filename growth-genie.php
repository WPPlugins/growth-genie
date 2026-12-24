<?php
/**
 * Plugin Name: Growth Genie
 * Description: Reports AI crawler fetches and AI-referred visits that reach WordPress to Growth Genie. Needs a Growth Genie key.
 * Version: 0.1.0
 * Requires at least: 6.8
 * Requires PHP: 7.4
 * Author: Growth Genie
 * Author URI: https://growthgenie.so/
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: growth-genie
 *
 * @package GrowthGenie
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once __DIR__ . '/includes/class-ggat-metadata.php';
require_once __DIR__ . '/includes/class-ggat-secret.php';
require_once __DIR__ . '/includes/class-ggat-dns.php';
require_once __DIR__ . '/includes/class-ggat-plugin.php';
require_once __DIR__ . '/includes/class-ggat-admin.php';

GGAT_Plugin::boot();
GGAT_Admin::boot();
register_deactivation_hook( __FILE__, array( 'GGAT_Plugin', 'deactivate' ) );
